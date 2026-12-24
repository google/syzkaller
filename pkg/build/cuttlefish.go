// Copyright 2022 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
)

const (
	kernelConfig = "common/build.config.gki_kasan.x86_64"
	moduleConfig = "common-modules/virtual-device/build.config.virtual_device_kasan.x86_64"
	bazelTarget  = "//common-modules/virtual-device:virtual_device_x86_64_dist"
)

type cuttlefish struct{}

func (c cuttlefish) runBuild(kernelDir, buildConfig string) error {
	cmd := osutil.Command("build/build.sh")
	cmd.Dir = kernelDir
	cmd.Env = append(cmd.Env, "OUT_DIR=out", "DIST_DIR=dist", fmt.Sprintf("BUILD_CONFIG=%s", buildConfig))

	_, err := osutil.Run(time.Hour, cmd)
	return err
}

func (c cuttlefish) runBazel(kernelDir string) error {
	cmd := osutil.Command("tools/bazel", "run", "--kasan", bazelTarget, "--", "--dist_dir=dist")
	cmd.Dir = kernelDir
	// Cuttlefish GKI Bazel checkouts vendor dependencies offline, and JVM/Bazel does not
	// support libcurl's socks5h:// Unix-socket proxy URL set by SandboxAllowNet anyway.
	// Mount .git and its alternates read-only so untrusted Bazel targets cannot modify
	// repository config, hooks, or alternates trusted by subsequent git commands.
	opts := []osutil.SandboxOption{osutil.SandboxMountRW(kernelDir)}
	if roDirs := vcs.GitReadOnlyDirs(kernelDir); len(roDirs) > 0 {
		opts = append(opts, osutil.SandboxMountRO(roDirs...))
	}
	if err := osutil.Sandbox(cmd, opts...); err != nil {
		return &InfraError{Title: fmt.Sprintf("failed to sandbox build command: %v", err)}
	}
	_, err := osutil.Run(time.Hour, cmd)
	return BwrapInfraError(err)
}

func (c cuttlefish) readCompiler(root *osutil.SandboxRoot, archivePath string) (string, error) {
	f, err := root.Open(archivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)

	h, err := tr.Next()
	for ; err == nil; h, err = tr.Next() {
		if filepath.Base(h.Name) == "compile.h" {
			bytes, err := io.ReadAll(tr)
			if err != nil {
				return "", err
			}
			result := linuxCompilerRegexp.FindSubmatch(bytes)
			if result == nil {
				return "", fmt.Errorf("include/generated/compile.h does not contain build information")
			}

			return string(result[1]), nil
		}
	}

	return "", fmt.Errorf("archive %s doesn't contain include/generated/compile.h", archivePath)
}

func (c cuttlefish) build(params Params) (ImageDetails, error) {
	var details ImageDetails

	if params.CmdlineFile != "" {
		return details, fmt.Errorf("cmdline file is not supported for android cuttlefish images")
	}
	if params.SysctlFile != "" {
		return details, fmt.Errorf("sysctl file is not supported for android cuttlefish images")
	}

	// The build writes into the kernel dir, so its contents are not trusted
	// (e.g. it may contain symlinks pointing outside of it).
	root, err := osutil.OpenSandboxRoot(params.KernelDir)
	if err != nil {
		return details, err
	}
	defer root.Close()

	var config string
	// Clean output directory if it exists.
	if err := os.RemoveAll(filepath.Join(params.KernelDir, "out")); err != nil {
		return details, fmt.Errorf("failed to clean before kernel build: %w", err)
	}
	// Default to build.sh if compiler is not specified.
	if params.Compiler == "bazel" {
		if err := c.runBazel(params.KernelDir); err != nil {
			return details, fmt.Errorf("failed to build kernel: %w", err)
		}
		// Find the .config file; it is placed in a temporary output directory during the build.
		cmd := osutil.Command("find", ".", "-regex", ".*virtual_device_x86_64_config.*/\\.config")
		cmd.Dir = params.KernelDir
		configBytes, err := osutil.Run(time.Minute, cmd)
		if err != nil {
			return details, fmt.Errorf("failed to find build config: %w", err)
		}
		config = filepath.Clean(filepath.FromSlash(strings.TrimSpace(string(configBytes))))
	} else {
		if err := c.runBuild(params.KernelDir, kernelConfig); err != nil {
			return details, fmt.Errorf("failed to build kernel: %w", err)
		}
		if err := c.runBuild(params.KernelDir, moduleConfig); err != nil {
			return details, fmt.Errorf("failed to build modules: %w", err)
		}
		config = filepath.Join("out", "common", ".config")
	}

	const buildDistDir = "dist"
	bzImage := filepath.Join(buildDistDir, "bzImage")
	initramfs := filepath.Join(buildDistDir, "initramfs.img")

	details.CompilerID, err = c.readCompiler(root, filepath.Join(buildDistDir, "kernel-headers.tar.gz"))
	if err != nil {
		return details, err
	}

	if err := embedFiles(params, func(mountDir string) error {
		homeDir := filepath.Join(mountDir, "root")

		if err := root.CopyFileTo(bzImage, filepath.Join(homeDir, "bzImage")); err != nil {
			return err
		}
		if err := root.CopyFileTo(filepath.Join(buildDistDir, "vmlinux"),
			filepath.Join(homeDir, "vmlinux")); err != nil {
			return err
		}
		if err := root.CopyFileTo(initramfs, filepath.Join(homeDir, "initramfs.img")); err != nil {
			return err
		}

		return nil
	}); err != nil {
		return details, err
	}

	// The rest of the code uses the copy of vmlinux rather than the original file.
	vmlinux := filepath.Join(params.OutputDir, "obj", "vmlinux")
	if err := root.CopyFileTo(filepath.Join(buildDistDir, "vmlinux"), vmlinux); err != nil {
		return details, err
	}
	if err := root.CopyFileTo(initramfs, filepath.Join(params.OutputDir, "obj", "initrd")); err != nil {
		return details, err
	}
	if err := root.CopyFileTo(config, filepath.Join(params.OutputDir, "kernel.config")); err != nil {
		return details, err
	}
	if err := copyModuleFiles(root, "out", params.OutputDir); err != nil {
		return details, err
	}

	details.Signature, err = elfBinarySignature(vmlinux, params.Tracer)
	if err != nil {
		return details, fmt.Errorf("failed to generate signature: %w", err)
	}

	return details, nil
}

func (c cuttlefish) clean(params Params) error {
	if err := os.RemoveAll(filepath.Join(params.KernelDir, "out")); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(params.KernelDir, "dist"))
}
