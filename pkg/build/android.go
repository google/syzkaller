// Copyright 2023 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"archive/tar"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/config"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
)

type android struct{}

const maxAndroidEmbedImageSize = 4 << 30 // 4 GiB per embedded image

type BuildParams struct {
	BuildScript      string   `json:"build_script"`
	EnvVars          []string `json:"env_vars"`
	Flags            []string `json:"flags"`
	AdditionalImages []string `json:"additional_images"`
	AutoconfPath     string   `json:"autoconf_path"`
	ConfigPath       string   `json:"config_path"`
}

var ccCompilerRegexp = regexp.MustCompile(`#define\s+CONFIG_CC_VERSION_TEXT\s+"(.*)"`)

func parseConfig(conf []byte) (*BuildParams, error) {
	buildCfg := new(BuildParams)
	if err := config.LoadData(conf, buildCfg); err != nil {
		return nil, fmt.Errorf("failed to parse build config: %w", err)
	}

	if buildCfg.BuildScript == "" {
		return nil, fmt.Errorf("build script not specified for Android build")
	}
	if !filepath.IsLocal(filepath.Clean(buildCfg.BuildScript)) {
		return nil, fmt.Errorf("invalid android build script path %q", buildCfg.BuildScript)
	}

	if buildCfg.ConfigPath == "" {
		return nil, fmt.Errorf("kernel config path not specified for Android build")
	}

	return buildCfg, nil
}

func (a android) readCompiler(root *osutil.SandboxRoot, relPath string) (string, error) {
	bytes, err := root.ReadFile(relPath)
	if err != nil {
		return "", err
	}
	result := ccCompilerRegexp.FindSubmatch(bytes)
	if result == nil {
		return "", fmt.Errorf("%s does not contain build information", relPath)
	}
	return string(result[1]), nil
}

func (a android) build(params Params) (ImageDetails, error) {
	var details ImageDetails
	if params.CmdlineFile != "" {
		return details, fmt.Errorf("cmdline file is not supported for android images")
	}
	if params.SysctlFile != "" {
		return details, fmt.Errorf("sysctl file is not supported for android images")
	}

	buildCfg, err := parseConfig(params.Build)
	if err != nil {
		return details, fmt.Errorf("error parsing android configs: %w", err)
	}

	// Build kernel inside sandbox with read-only .git mounts.
	cmd := osutil.Command(fmt.Sprintf("./%v", filepath.Clean(buildCfg.BuildScript)), buildCfg.Flags...)
	cmd.Dir = params.KernelDir
	opts := []osutil.SandboxOption{osutil.SandboxMountRW(params.KernelDir)}
	if roDirs := vcs.GitReadOnlyDirs(params.KernelDir); len(roDirs) > 0 {
		opts = append(opts, osutil.SandboxMountRO(roDirs...))
	}
	if len(buildCfg.EnvVars) > 0 {
		opts = append(opts, osutil.SandboxEnv(buildCfg.EnvVars...))
	}
	if err := osutil.Sandbox(cmd, opts...); err != nil {
		return details, &InfraError{Title: fmt.Sprintf("failed to sandbox android build: %v", err)}
	}
	if _, err := osutil.Run(time.Hour, cmd); err != nil {
		return details, fmt.Errorf("failed to build kernel: %w", BwrapInfraError(err))
	}

	root, err := osutil.OpenSandboxRoot(params.KernelDir)
	if err != nil {
		return details, err
	}
	defer root.Close()

	if buildCfg.AutoconfPath != "" {
		details.CompilerID, err = a.readCompiler(root, buildCfg.AutoconfPath)
		if err != nil {
			return details, fmt.Errorf("failed to read compiler: %w", err)
		}
	}

	outputVmlinux := filepath.Join(params.OutputDir, "obj", "vmlinux")
	if err := root.CopyFileTo(filepath.Join("dist", "vmlinux"), outputVmlinux); err != nil {
		return details, fmt.Errorf("failed to copy vmlinux: %w", err)
	}
	if err := root.CopyFileTo(buildCfg.ConfigPath,
		filepath.Join(params.OutputDir, "obj", "kernel.config")); err != nil {
		return details, fmt.Errorf("failed to copy kernel config: %w", err)
	}

	imageFile, err := os.Create(filepath.Join(params.OutputDir, "image"))
	if err != nil {
		return details, fmt.Errorf("failed to create output file: %w", err)
	}
	defer imageFile.Close()

	if err := copyModuleFiles(root, "out", params.OutputDir); err != nil {
		return details, fmt.Errorf("failed copying module files: %w", err)
	}

	images := append(slices.Clone(buildCfg.AdditionalImages), "boot.img")
	if err := a.embedImages(imageFile, root, "dist", images...); err != nil {
		return details, fmt.Errorf("failed to embed images: %w", err)
	}

	details.Signature, err = elfBinarySignature(outputVmlinux, params.Tracer)
	if err != nil {
		return details, fmt.Errorf("failed to generate signature: %w", err)
	}

	return details, nil
}

func copyModuleFiles(root *osutil.SandboxRoot, relDir, dstDir string) error {
	err := root.WalkDir(relDir,
		func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return fmt.Errorf("error walking out dir: %w", err)
			}
			// Staging directories contain stripped module object files.
			if strings.Contains(path, "staging") {
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if filepath.Ext(path) == ".ko" {
				if err := root.CopyFileTo(path, filepath.Join(dstDir, d.Name())); err != nil {
					return fmt.Errorf("error copying file: %w", err)
				}
			}
			return nil
		})
	if err != nil {
		return fmt.Errorf("failed to copy module objects: %w", err)
	}
	return nil
}

func (a android) embedImages(w io.Writer, root *osutil.SandboxRoot, relDir string, imageNames ...string) error {
	tw := tar.NewWriter(w)
	defer tw.Close()

	for _, name := range imageNames {
		if !filepath.IsLocal(filepath.Clean(name)) {
			return fmt.Errorf("invalid embedded image name %q", name)
		}
		f, err := root.Open(filepath.Join(relDir, name))
		if err != nil {
			return fmt.Errorf("failed to open %q: %w", name, err)
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return fmt.Errorf("failed to stat %q: %w", name, err)
		}
		if info.Size() > maxAndroidEmbedImageSize {
			f.Close()
			return fmt.Errorf("image %q exceeds maximum size of %d bytes", name, maxAndroidEmbedImageSize)
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0600,
			Size: info.Size(),
		}); err != nil {
			f.Close()
			return fmt.Errorf("failed to write header for %q: %w", name, err)
		}
		if _, err := io.CopyN(tw, f, info.Size()); err != nil {
			f.Close()
			return fmt.Errorf("failed to write data for %q: %w", name, err)
		}
		f.Close()
	}

	if err := tw.Close(); err != nil {
		return fmt.Errorf("close archive: %w", err)
	}

	return nil
}

func (a android) clean(params Params) error {
	if err := os.RemoveAll(filepath.Join(params.KernelDir, "out")); err != nil {
		return fmt.Errorf("failed to clean 'out' directory: %w", err)
	}
	if err := os.RemoveAll(filepath.Join(params.KernelDir, "dist")); err != nil {
		return fmt.Errorf("failed to clean 'dist' directory: %w", err)
	}
	return nil
}
