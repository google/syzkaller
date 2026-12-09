// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
	starnixVM "github.com/google/syzkaller/vm/starnix"
)

type starnix struct{}

// The location of the default ffx build config (a Fuchsia implementation detail),
// relative to the kernel build dir. Contains default relative paths of build
// artifacts.
const ffxBuildConfig = "ffx-config.json"

// The name of the Fuchsia assembly override defined in `overrideRule`.
const overrideName = "syzkaller_starnix"

// A Fuchsia assembly override definition adding a package containing fuzzing dependencies.
var overrideRule = fmt.Sprintf(`import("//build/assembly/developer_overrides.gni")

assembly_developer_overrides("%s") {
    testonly = true
    base_packages = [
        "//src/testing/fuzzing/syzkaller/starnix:syzkaller_starnix",
    ]
}
`, overrideName)

func (st starnix) build(params Params) (ImageDetails, error) {
	sysTarget := targets.Get(targets.Linux, params.TargetArch)
	arch := sysTarget.KernelArch
	if arch != "x86_64" {
		return ImageDetails{}, fmt.Errorf("unsupported starnix arch %v", arch)
	}
	arch = "x64"
	product := fmt.Sprintf("%s.%s", "workbench_eng", arch)

	root, err := osutil.OpenSandboxRoot(params.KernelDir)
	if err != nil {
		return ImageDetails{}, err
	}
	defer root.Close()

	if err := root.MkdirAll("local"); err != nil {
		return ImageDetails{}, err
	}
	if err := root.WriteFile(filepath.Join("local", "BUILD.gn"), []byte(overrideRule)); err != nil {
		return ImageDetails{}, err
	}

	if _, err := runSandboxed(
		30*time.Second,
		params.KernelDir,
		"scripts/fx", "build-profile", "disable",
	); err != nil {
		return ImageDetails{}, err
	}

	buildSubdir := "out/" + arch
	if _, err := runSandboxed(
		time.Hour,
		params.KernelDir,
		"scripts/fx", "--dir", buildSubdir,
		"set", product,
		"--debug",
		"--assembly-override", fmt.Sprintf("//products/workbench/*=//local:%s", overrideName),
	); err != nil {
		return ImageDetails{}, err
	}

	if _, err := runSandboxed(time.Hour*2, params.KernelDir, "scripts/fx", "build"); err != nil {
		return ImageDetails{}, err
	}
	ffxBinary, err := starnixVM.GetToolPath(params.KernelDir, "ffx")
	if err != nil {
		return ImageDetails{}, err
	}
	productBundlePathRaw, err := runSandboxedOffline(
		30*time.Second,
		params.KernelDir,
		nil,
		ffxBinary,
		"--no-environment",
		"-c", filepath.Join(params.KernelDir, buildSubdir, ffxBuildConfig),
		"-c", "log.enabled=false,ffx.analytics.disabled=true,daemon.autostart=false",
		"config", "get", "product.path",
	)
	if err != nil {
		return ImageDetails{}, err
	}
	productBundlePath := strings.Trim(string(productBundlePathRaw), "\"\n")
	fxfsPathRaw, err := runSandboxedOffline(
		30*time.Second,
		params.KernelDir,
		nil,
		ffxBinary,
		"--no-environment",
		"-c", "log.enabled=false,ffx.analytics.disabled=true,daemon.autostart=false",
		"product", "get-image-path", productBundlePath,
		"--slot", "a",
		"--image-type", "fxfs.fastboot",
	)
	if err != nil {
		return ImageDetails{}, err
	}
	fxfsPath := strings.Trim(string(fxfsPathRaw), "\"\n")
	fxfsRel, err := relPathInKernelDir(params.KernelDir, fxfsPath)
	if err != nil {
		return ImageDetails{}, fmt.Errorf("invalid fxfs image path %q: %w", fxfsPath, err)
	}
	if err := root.CopyFileTo(fxfsRel, filepath.Join(params.OutputDir, "image")); err != nil {
		return ImageDetails{}, err
	}
	kernelObjRel := filepath.Join("out", arch, "exe.unstripped", "starnix_kernel")
	if err := root.CopyFileTo(kernelObjRel, filepath.Join(params.OutputDir, "obj", "vmlinux")); err != nil {
		return ImageDetails{}, err
	}
	return ImageDetails{}, nil
}

func relPathInKernelDir(kernelDir, targetPath string) (string, error) {
	if targetPath == "" {
		return "", fmt.Errorf("empty path")
	}
	cleanTarget := filepath.Clean(targetPath)
	if !filepath.IsAbs(cleanTarget) {
		if !filepath.IsLocal(cleanTarget) {
			return "", fmt.Errorf("path escapes kernel dir")
		}
		return cleanTarget, nil
	}
	absKernelDir, err := filepath.Abs(kernelDir)
	if err != nil {
		return "", err
	}
	if rel, err := filepath.Rel(absKernelDir, cleanTarget); err == nil && filepath.IsLocal(rel) {
		return rel, nil
	}
	if resolvedKernelDir, err := filepath.EvalSymlinks(absKernelDir); err == nil {
		if rel, err := filepath.Rel(resolvedKernelDir, cleanTarget); err == nil && filepath.IsLocal(rel) {
			return rel, nil
		}
	}
	return "", fmt.Errorf("path is outside kernel dir %q", kernelDir)
}

func (st starnix) clean(params Params) error {
	_, err := runSandboxed(
		time.Hour,
		params.KernelDir,
		"scripts/fx", "--dir", "out/"+params.TargetArch,
		"clean",
	)
	return err
}
