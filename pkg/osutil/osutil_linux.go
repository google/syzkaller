// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package osutil

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"weak"

	"github.com/google/syzkaller/pkg/osutil/bwrap"
	"golang.org/x/sys/unix"
)

func fileTimes(file string) (time.Time, time.Time, error) {
	// Btime stands for "birth" time, which is creation time.
	var statx unix.Statx_t
	err := unix.Statx(unix.AT_FDCWD, file, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BTIME|unix.STATX_MTIME, &statx)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	modTime := time.Unix(statx.Mtime.Sec, int64(statx.Mtime.Nsec))
	// Some filesystems may not store the birth time.
	creationTime := modTime
	if statx.Mask&unix.STATX_BTIME != 0 {
		creationTime = time.Unix(statx.Btime.Sec, int64(statx.Btime.Nsec))
	}
	return creationTime, modTime, nil
}

func SystemMemorySize() uint64 {
	var info syscall.Sysinfo_t
	syscall.Sysinfo(&info)
	return uint64(info.Totalram) // nolint:unconvert
}

func AvailableMemorySize() (uint64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	return parseMemAvailable(string(data))
}

func parseMemAvailable(meminfo string) (uint64, error) {
	for line := range strings.SplitSeq(meminfo, "\n") {
		rest, ok := strings.CutPrefix(line, "MemAvailable:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			break
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("failed to parse MemAvailable %q: %w", fields[0], err)
		}
		return kb << 10, nil
	}
	return 0, fmt.Errorf("MemAvailable not found in /proc/meminfo")
}

// Sandbox wraps cmd in an isolated bwrap sandbox running as the unprivileged
// syzkaller user. cmd.Env must be empty; pass extra environment variables via
// SandboxEnv. Network access is disabled unless SandboxAllowNet is specified.
// If cmd.Dir is set, it is mounted read-only as the working directory (pass SandboxMountRW(cmd.Dir)
// if it must be writable); if empty, the command runs in the sandbox's private /tmp tmpfs.
func Sandbox(cmd *exec.Cmd, opts ...SandboxOption) error {
	cfg, err := parseSandboxOptions(cmd, opts)
	if err != nil {
		return err
	}
	enabled, _, _, err := initSandbox()
	if err != nil || !enabled {
		if err == nil && len(cfg.env) > 0 {
			cmd.Env = append(os.Environ(), cfg.env...)
		}
		return err
	}
	var bwrapOpts []bwrap.Option
	if cfg.allowNet {
		bwrapOpts = append(bwrapOpts, bwrap.WithNetworkProxy())
	}
	if cfg.allowHTTPProxy {
		bwrapOpts = append(bwrapOpts, bwrap.WithHTTPProxy())
	}
	if cfg.hostNet {
		bwrapOpts = append(bwrapOpts, bwrap.WithHostNet())
	}
	if len(cfg.readOnly) > 0 {
		bwrapOpts = append(bwrapOpts, bwrap.WithReadOnly(cfg.readOnly...))
	}
	if len(cfg.readWrite) > 0 {
		bwrapOpts = append(bwrapOpts, bwrap.WithReadWrite(cfg.readWrite...))
	}
	if testing.Testing() {
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "SYZ_TEST_") {
				bwrapOpts = append(bwrapOpts, bwrap.WithEnv(kv))
			}
		}
	}
	if len(cfg.env) > 0 {
		bwrapOpts = append(bwrapOpts, bwrap.WithEnv(cfg.env...))
	}
	origArgs := cmd.Args
	if err := bwrap.Wrap(cmd, bwrapOpts...); err != nil {
		return err
	}
	key := weak.Make(cmd)
	sandboxedArgs.Store(key, origArgs)
	runtime.AddCleanup(cmd, func(key weak.Pointer[exec.Cmd]) {
		sandboxedArgs.Delete(key)
	}, key)
	return nil
}

// sandboxedArgs maps the commands wrapped by Sandbox (weak.Pointer[exec.Cmd])
// to their original arguments ([]string).
var sandboxedArgs sync.Map

// cmdArgs returns the arguments cmd had before Sandbox replaced them with a bwrap invocation.
// Error messages must refer to the actual command rather than to dozens of bwrap flags.
func cmdArgs(cmd *exec.Cmd) []string {
	if args, ok := sandboxedArgs.Load(weak.Make(cmd)); ok {
		return args.([]string)
	}
	return cmd.Args
}

// CheckSandbox verifies that sandboxing and bwrap are available and functional.
// It returns ErrSandboxDisabled if sandboxing is turned off.
func CheckSandbox() error {
	enabled, _, _, err := initSandbox()
	if err != nil {
		return err
	}
	if !enabled {
		return fmt.Errorf("%w (not running as root or SYZ_DISABLE_SANDBOXING=yes)", ErrSandboxDisabled)
	}
	return nil
}

// SandboxChown changes ownership of the given files or directories to the
// sandbox user without following symlinks.
func SandboxChown(files ...string) error {
	enabled, uid, gid, err := initSandbox()
	if err != nil || !enabled {
		return err
	}
	for _, file := range files {
		if err := os.Lchown(file, int(uid), int(gid)); err != nil {
			return err
		}
	}
	return nil
}

// sandboxChownFile changes ownership of the opened file f to the sandbox user.
func sandboxChownFile(f *os.File) error {
	enabled, uid, gid, err := initSandbox()
	if err != nil || !enabled {
		return err
	}
	return f.Chown(int(uid), int(gid))
}

// sandboxChownInRoot changes ownership of name inside root to the sandbox user without following symlinks.
func sandboxChownInRoot(root *os.Root, name string) error {
	enabled, uid, gid, err := initSandbox()
	if err != nil || !enabled {
		return err
	}
	return root.Lchown(name, int(uid), int(gid))
}

func initSandbox() (bool, uint32, uint32, error) {
	if syscall.Getuid() != 0 || os.Getenv("SYZ_DISABLE_SANDBOXING") == "yes" {
		return false, 0, 0, nil
	}
	if err := bwrap.Available(); err != nil {
		return false, 0, 0, err
	}
	uid, gid, err := bwrap.SandboxUser()
	return true, uid, gid, err
}

// RequireSandbox verifies that osutil.Sandbox is available for the test.
// The test is skipped if sandboxing is not available (not running as root,
// SYZ_DISABLE_SANDBOXING=yes, or no syzkaller user), unless CI is set: on CI
// sandboxing must be available, so the test fails instead.
func RequireSandbox(t *testing.T) {
	t.Helper()
	if err := CheckSandbox(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("sandbox tests must run on CI: %v", err)
		}
		t.Skipf("skipping sandbox test: %v", err)
	}
}

// IsSandboxOwned reports whether path is owned by the sandbox user (as opposed to root).
func IsSandboxOwned(t *testing.T, path string) bool {
	t.Helper()
	enabled, uid, gid, err := initSandbox()
	if err != nil || !enabled {
		t.Fatalf("sandbox is not enabled: %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := info.Sys().(*syscall.Stat_t)
	switch {
	case stat.Uid == uid && stat.Gid == gid:
		return true
	case stat.Uid == 0 && stat.Gid == 0:
		return false
	default:
		t.Fatalf("%v has unexpected owner %v:%v", path, stat.Uid, stat.Gid)
		return false
	}
}

func cleanupSandbox(cmd *exec.Cmd) {
	bwrap.Cleanup(cmd)
}

func setPdeathsig(cmd *exec.Cmd, hardKill bool) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = new(syscall.SysProcAttr)
	}
	if hardKill {
		cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	} else {
		cmd.SysProcAttr.Pdeathsig = syscall.SIGTERM
	}
	// We will kill the whole process group.
	cmd.SysProcAttr.Setpgid = true
}

func killPgroup(cmd *exec.Cmd) {
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func prolongPipe(r, w *os.File) {
	for sz := 128 << 10; sz <= 2<<20; sz *= 2 {
		syscall.Syscall(syscall.SYS_FCNTL, w.Fd(), syscall.F_SETPIPE_SZ, uintptr(sz))
	}
}

func sysDiskUsage(info fs.FileInfo) uint64 {
	stat := info.Sys().(*syscall.Stat_t)
	blocks := uint64(max(0, stat.Blocks))
	if blocks == 0 && stat.Size > 0 && (info.Mode().IsRegular() || info.IsDir()) {
		// This is what du does in this case: small files stored inline, still take some blocks.
		blksize := uint64(stat.Blksize)
		if blksize == 0 {
			blksize = 4096
		}
		return (uint64(stat.Size) + blksize - 1) / blksize * blksize
	}
	return blocks * 512
}
