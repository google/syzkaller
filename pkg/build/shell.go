// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
)

type shell struct {
	script string
}

func (s shell) build(params Params) (ImageDetails, error) {
	return s.run(params, "build")
}

func (s shell) clean(params Params) error {
	_, err := s.run(params, "clean")
	return err
}

func (s shell) run(params Params, action string) (ImageDetails, error) {
	stageDir, err := prepareShellStage(params, action)
	if err != nil {
		return ImageDetails{}, err
	}
	defer os.RemoveAll(stageDir)

	cmd := osutil.Command("sh", "-c", s.script)
	cmd.Dir = params.KernelDir
	opts := shellSandboxOpts(params, action, stageDir)
	if err := osutil.Sandbox(cmd, opts...); err != nil {
		return ImageDetails{}, &InfraError{Title: fmt.Sprintf("failed to sandbox shell build: %v", err)}
	}
	if _, err := osutil.Run(2*time.Hour, cmd); err != nil {
		if infraErr := BwrapInfraError(err); infraErr != err {
			return ImageDetails{}, infraErr
		}
		return ImageDetails{}, fmt.Errorf("%v", osutil.VerboseMessage(err))
	}
	if action == "clean" {
		return ImageDetails{}, nil
	}
	return collectShellOutputs(params, stageDir)
}

func prepareShellStage(params Params, action string) (string, error) {
	// Stage outputs in an isolated temporary directory owned by the sandbox user
	// rather than mounting params.OutputDir RW into the sandbox. This ensures
	// builds work on host-owned OutputDir and keeps OutputDir free of symlinks.
	stageDir, err := os.MkdirTemp(sandboxStageTempDir(), "syz-shell-stage-*")
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			os.RemoveAll(stageDir)
		}
	}()
	if err := os.Chmod(stageDir, 0755); err != nil {
		return "", err
	}
	stageObjDir := filepath.Join(stageDir, "obj")
	if err := osutil.MkdirAll(stageObjDir); err != nil {
		return "", err
	}
	if err := os.Chmod(stageObjDir, 0755); err != nil {
		return "", err
	}
	if err := osutil.SandboxChown(stageDir, stageObjDir); err != nil {
		return "", err
	}
	if action == "build" && len(params.Config) != 0 {
		stageCfg := filepath.Join(stageDir, "kernel.config")
		if err := osutil.WriteFile(stageCfg, params.Config); err != nil {
			return "", err
		}
		if err := osutil.SandboxChown(stageCfg); err != nil {
			return "", err
		}
	}
	cleanup = false
	return stageDir, nil
}

func shellSandboxOpts(params Params, action, stageDir string) []osutil.SandboxOption {
	roPaths := vcs.GitReadOnlyDirs(params.KernelDir)
	for _, p := range []string{
		params.UserspaceDir,
		params.CmdlineFile,
		params.SysctlFile,
		params.Compiler,
		params.Linker,
		params.Ccache,
	} {
		if p != "" && filepath.IsAbs(p) && osutil.IsExist(p) {
			roPaths = append(roPaths, p)
		}
	}
	if sysTarget := targets.Get(params.TargetOS, params.TargetArch); sysTarget != nil {
		roPaths = append(roPaths, sysTarget.ToolchainDirs()...)
	}
	opts := []osutil.SandboxOption{
		osutil.SandboxMountRW(params.KernelDir, stageDir),
		osutil.SandboxEnv(
			"SYZ_TARGET_OS="+params.TargetOS,
			"SYZ_TARGET_ARCH="+params.TargetArch,
			"SYZ_VM_TYPE="+params.VMType,
			"SYZ_KERNEL_DIR="+params.KernelDir,
			"SYZ_OUTPUT_DIR="+stageDir,
			"SYZ_COMPILER="+params.Compiler,
			"SYZ_LINKER="+params.Linker,
			"SYZ_CCACHE="+params.Ccache,
			"SYZ_USERSPACE_DIR="+params.UserspaceDir,
			"SYZ_CMDLINE_FILE="+params.CmdlineFile,
			"SYZ_SYSCTL_FILE="+params.SysctlFile,
			"SYZ_BUILD_CPUS="+fmt.Sprint(params.BuildCPUs),
			"SYZ_BUILD_ACTION="+action,
		),
	}
	if len(roPaths) > 0 {
		opts = append(opts, osutil.SandboxMountRO(roPaths...))
	}
	return opts
}

func collectShellOutputs(params Params, stageDir string) (ImageDetails, error) {
	stageRoot, err := osutil.OpenSandboxRoot(stageDir)
	if err != nil {
		return ImageDetails{}, err
	}
	defer stageRoot.Close()

	sysTarget := targets.Get(params.TargetOS, params.TargetArch)
	required := []string{"image", filepath.Join("obj", sysTarget.KernelObject)}
	copied := make(map[string]bool, len(required))
	for _, file := range required {
		dst := filepath.Join(params.OutputDir, file)
		if err := osutil.MkdirAll(filepath.Dir(dst)); err != nil {
			return ImageDetails{}, err
		}
		if err := stageRoot.CopyFileTo(file, dst); err != nil {
			return ImageDetails{}, fmt.Errorf("build did not produce required file %v: %w", file, err)
		}
		copied[filepath.ToSlash(file)] = true
	}
	err = stageRoot.WalkDir(".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if copied[relSlash] {
			return nil
		}
		dst := filepath.Join(params.OutputDir, filepath.FromSlash(relSlash))
		if err := osutil.MkdirAll(filepath.Dir(dst)); err != nil {
			return err
		}
		return stageRoot.CopyFileTo(filepath.FromSlash(relSlash), dst)
	})
	if err != nil {
		return ImageDetails{}, err
	}
	sig, err := elfBinarySignature(filepath.Join(params.OutputDir, "obj", sysTarget.KernelObject), params.Tracer)
	if err != nil {
		return ImageDetails{}, err
	}
	return ImageDetails{Signature: sig}, nil
}
