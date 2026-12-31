// Copyright 2018 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
)

type fuchsia struct{}

// syzRoot returns $GOPATH/src/github.com/google/syzkaller.
func syzRoot() (string, error) {
	_, selfPath, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("runtime.Caller failed")
	}

	return filepath.Abs(filepath.Join(filepath.Dir(selfPath), "../.."))
}

func (fu fuchsia) build(params Params) (ImageDetails, error) {
	syzDir, err := syzRoot()
	if err != nil {
		return ImageDetails{}, err
	}

	sysTarget := targets.Get(targets.Fuchsia, params.TargetArch)
	if sysTarget == nil {
		return ImageDetails{}, fmt.Errorf("unsupported fuchsia arch %v", params.TargetArch)
	}
	arch := sysTarget.KernelHeaderArch
	product := fmt.Sprintf("%s.%s", "core", arch)
	if _, err := runSandboxed(time.Hour, params.KernelDir,
		"scripts/fx", "--dir", "out/"+arch,
		"set", product,
		"--args", fmt.Sprintf(`syzkaller_dir="%s"`, syzDir),
		"--with-base", "//bundles/tools",
		"--with-base", "//src/testing/fuzzing/syzkaller",
		"--variant", "kasan",
		"--no-goma",
	); err != nil {
		return ImageDetails{}, err
	}
	if _, err := runSandboxed(time.Hour*2, params.KernelDir, "scripts/fx", "clean-build"); err != nil {
		return ImageDetails{}, err
	}

	root, err := osutil.OpenSandboxRoot(params.KernelDir)
	if err != nil {
		return ImageDetails{}, err
	}
	defer root.Close()

	// Add ssh keys to the zbi image so syzkaller can access the fuchsia vm.
	_, sshKeyPub, err := genSSHKeys(params.OutputDir)
	if err != nil {
		return ImageDetails{}, err
	}

	// Stage zbi/fvm outputs and public key in isolated temporary directories so the
	// sandboxed tools never get access to OutputDir (including the private SSH key).
	stageDir, err := os.MkdirTemp(sandboxStageTempDir(), "syz-fuchsia-stage-*")
	if err != nil {
		return ImageDetails{}, err
	}
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0755); err != nil {
		return ImageDetails{}, err
	}
	if err := osutil.SandboxChown(stageDir); err != nil {
		return ImageDetails{}, err
	}

	keyDir, err := os.MkdirTemp(sandboxStageTempDir(), "syz-fuchsia-key-*")
	if err != nil {
		return ImageDetails{}, err
	}
	defer os.RemoveAll(keyDir)
	if err := os.Chmod(keyDir, 0755); err != nil {
		return ImageDetails{}, err
	}
	stagedPubKey := filepath.Join(keyDir, "key.pub")
	if err := osutil.CopyFile(sshKeyPub, stagedPubKey); err != nil {
		return ImageDetails{}, err
	}
	if err := os.Chmod(stagedPubKey, 0644); err != nil {
		return ImageDetails{}, err
	}

	stageRoot, err := osutil.OpenSandboxRoot(stageDir)
	if err != nil {
		return ImageDetails{}, err
	}
	defer stageRoot.Close()

	stageZBI := filepath.Join(stageDir, "initrd")
	kernelZBI := filepath.Join(params.KernelDir, "out", arch, "fuchsia.zbi")
	authorizedKeys := fmt.Sprintf("data/ssh/authorized_keys=%s", stagedPubKey)

	if _, err := runSandboxedOffline(time.Minute, params.KernelDir,
		[]osutil.SandboxOption{
			osutil.SandboxMountRW(stageDir),
			osutil.SandboxMountRO(stagedPubKey),
		},
		"out/"+arch+"/host_x64/zbi",
		"-o", stageZBI, kernelZBI, "--entry", authorizedKeys); err != nil {
		return ImageDetails{}, err
	}
	if err := stageRoot.CopyFileTo("initrd", filepath.Join(params.OutputDir, "initrd")); err != nil {
		return ImageDetails{}, err
	}

	// Copy and extend the fvm inside the offline sandbox.
	fvmTool := filepath.Join("out", arch, "host_x64", "fvm")
	fvmRelSrc := filepath.Join("out", arch, "obj", "build", "images", "fuchsia", "fuchsia", "fvm.blk")
	stageFVM := filepath.Join(stageDir, "image")
	if err := root.CopyFileTo(fvmRelSrc, stageFVM); err != nil {
		return ImageDetails{}, err
	}
	if err := osutil.SandboxChown(stageFVM); err != nil {
		return ImageDetails{}, err
	}
	if _, err := runSandboxedOffline(time.Minute*5, params.KernelDir,
		[]osutil.SandboxOption{osutil.SandboxMountRW(stageDir)},
		fvmTool, stageFVM, "extend", "--length", "3G"); err != nil {
		return ImageDetails{}, err
	}
	if err := stageRoot.CopyFileTo("image", filepath.Join(params.OutputDir, "image")); err != nil {
		return ImageDetails{}, err
	}

	for src, dst := range map[string]string{
		"out/" + arch + "/kernel_" + arch + "-kasan/zircon.elf": "obj/zircon.elf",
		"out/" + arch + "/multiboot.bin":                        "kernel",
	} {
		fullDst := filepath.Join(params.OutputDir, filepath.FromSlash(dst))
		if err := root.CopyFileTo(filepath.FromSlash(src), fullDst); err != nil {
			return ImageDetails{}, fmt.Errorf("failed to copy %v: %w", src, err)
		}
	}
	return ImageDetails{}, nil
}

func (fu fuchsia) clean(params Params) error {
	// We always do clean build because incremental build is frequently broken.
	// So no need to clean separately.
	return nil
}

func runSandboxed(timeout time.Duration, dir, command string, arg ...string) ([]byte, error) {
	return runSandboxedOpts(timeout, dir, true, nil, command, arg...)
}

func runSandboxedOffline(timeout time.Duration, dir string, extraOpts []osutil.SandboxOption,
	command string, arg ...string) ([]byte, error) {
	return runSandboxedOpts(timeout, dir, false, extraOpts, command, arg...)
}

func runSandboxedOpts(timeout time.Duration, dir string, allowNet bool, extraOpts []osutil.SandboxOption,
	command string, arg ...string) ([]byte, error) {
	cmd := osutil.Command(command, arg...)
	cmd.Dir = dir
	var roPaths []string
	if syzDir, err := syzRoot(); err == nil {
		roPaths = append(roPaths, syzDir)
	}
	if target := targets.Get(targets.Fuchsia, targets.AMD64); target != nil {
		roPaths = append(roPaths, target.ToolchainDirs()...)
	}
	roPaths = append(roPaths, vcs.GitReadOnlyDirs(dir)...)
	opts := []osutil.SandboxOption{
		osutil.SandboxMountRW(dir),
		osutil.SandboxMountRO(roPaths...),
	}
	if allowNet {
		opts = append(opts, osutil.SandboxAllowNet())
	}
	opts = append(opts, extraOpts...)
	if err := osutil.Sandbox(cmd, opts...); err != nil {
		return nil, &InfraError{Title: err.Error()}
	}
	out, err := osutil.Run(timeout, cmd)
	return out, BwrapInfraError(err)
}

// genSSHKeys generates a pair of ssh keys inside the given directory, named key and key.pub.
// If both files already exist, this function does nothing.
// The function returns the path to both keys.
func genSSHKeys(dir string) (privKey, pubKey string, err error) {
	privKey = filepath.Join(dir, "key")
	pubKey = filepath.Join(dir, "key.pub")

	os.Remove(privKey)
	os.Remove(pubKey)

	if _, err := osutil.RunCmd(time.Minute*5, dir, "ssh-keygen", "-t", "rsa", "-b", "2048",
		"-N", "", "-C", "syzkaller-ssh", "-f", privKey); err != nil {
		return "", "", err
	}
	return privKey, pubKey, nil
}
