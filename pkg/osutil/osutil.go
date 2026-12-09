// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package osutil provides operating system utility functions for process execution,
// file system operations, and time tracking.
package osutil

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	_ "unsafe" // required to use go:linkname
)

const (
	DefaultDirPerm  = 0755
	DefaultFilePerm = 0644
	DefaultExecPerm = 0755
)

// RunCmd runs "bin args..." in dir with timeout and returns its output.
func RunCmd(timeout time.Duration, dir, bin string, args ...string) ([]byte, error) {
	cmd := Command(bin, args...)
	cmd.Dir = dir
	return Run(timeout, cmd)
}

// ErrSandboxDisabled is returned by CheckSandbox on Linux if sandboxing is turned off rather
// than broken: the process is not running as root or SYZ_DISABLE_SANDBOXING=yes is set.
// In this case Sandbox leaves the commands unmodified.
// Sandboxing is not implemented on other OSes: there CheckSandbox returns nil and
// Sandbox leaves the commands unmodified as well.
var ErrSandboxDisabled = errors.New("sandboxing is disabled")

// SandboxOption configures additional behavior for Sandbox.
type SandboxOption func(*sandboxConfig)

type sandboxConfig struct {
	allowNet       bool
	allowHTTPProxy bool
	hostNet        bool
	readOnly       []string
	readWrite      []string
	env            []string
}

// SandboxAllowNet enables outbound HTTP/HTTPS/git access via the filtered SOCKS5 proxy.
func SandboxAllowNet() SandboxOption {
	return func(c *sandboxConfig) {
		c.allowNet = true
	}
}

// SandboxAllowHTTPProxy enables outbound HTTP/HTTPS/git access via a filtered HTTP/HTTPS
// forward proxy inside an isolated network namespace.
func SandboxAllowHTTPProxy() SandboxOption {
	return func(c *sandboxConfig) {
		c.allowHTTPProxy = true
	}
}

// SandboxFuchsiaHostNet retains the host network namespace inside the sandbox (--share-net)
// instead of isolating networking or routing through the filtered proxy.
// Intended exclusively for Fuchsia tooling that cannot operate over the filtered proxy;
// mutually exclusive with SandboxAllowNet.
func SandboxFuchsiaHostNet() SandboxOption {
	return func(c *sandboxConfig) {
		c.hostNet = true
	}
}

// SandboxMountRO mounts additional paths read-only inside the sandbox.
func SandboxMountRO(paths ...string) SandboxOption {
	return func(c *sandboxConfig) {
		c.readOnly = append(c.readOnly, paths...)
	}
}

// SandboxMountRW mounts additional paths read-write inside the sandbox.
func SandboxMountRW(paths ...string) SandboxOption {
	return func(c *sandboxConfig) {
		c.readWrite = append(c.readWrite, paths...)
	}
}

// SandboxEnv sets additional KEY=VALUE environment variables for the command
// (cmd.Env must not be set directly on commands passed to Sandbox).
func SandboxEnv(env ...string) SandboxOption {
	return func(c *sandboxConfig) {
		c.env = append(c.env, env...)
	}
}

func parseSandboxOptions(cmd *exec.Cmd, opts []SandboxOption) (sandboxConfig, error) {
	var cfg sandboxConfig
	if len(cmd.Env) > 0 {
		return cfg, errors.New("osutil.Sandbox: cmd.Env must not be set; use SandboxEnv")
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	netModes := 0
	if cfg.allowNet {
		netModes++
	}
	if cfg.allowHTTPProxy {
		netModes++
	}
	if cfg.hostNet {
		netModes++
	}
	if netModes > 1 {
		return cfg, errors.New("osutil.Sandbox: SandboxAllowNet, SandboxAllowHTTPProxy, " +
			"and SandboxFuchsiaHostNet are mutually exclusive")
	}
	return cfg, nil
}

var ErrTimeout = errors.New("timedout")

var maxRunOutputSize = 64 << 20 // 64 MiB cap for combined stdout/stderr captured by Run

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			b.buf.Write(p)
		} else {
			b.buf.Write(p[:rem])
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	data := b.buf.Bytes()
	if b.truncated {
		const suffix = "\n... (output truncated)\n"
		out := make([]byte, len(data)+len(suffix))
		copy(out, data)
		copy(out[len(data):], suffix)
		return out
	}
	return data
}

// Run runs cmd with the specified timeout.
// Returns combined output. If the command fails, err includes output.
func Run(timeout time.Duration, cmd *exec.Cmd) ([]byte, error) {
	defer cleanupSandbox(cmd)
	output := &limitedBuffer{limit: maxRunOutputSize}
	if cmd.Stdout == nil {
		cmd.Stdout = output
	}
	if cmd.Stderr == nil {
		cmd.Stderr = output
	}
	setPdeathsig(cmd, true)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start %v %+v: %w", cmd.Path, cmdArgs(cmd), err)
	}
	done := make(chan bool)
	timedout := make(chan bool, 1)
	timer := time.NewTimer(timeout)
	go func() {
		select {
		case <-timer.C:
			timedout <- true
			killPgroup(cmd)
			cmd.Process.Kill()
		case <-done:
			timedout <- false
			timer.Stop()
		}
	}()
	err := cmd.Wait()
	close(done)
	if err != nil {
		retErr := fmt.Errorf("failed to run %q: %w", cmdArgs(cmd), err)
		if <-timedout {
			retErr = fmt.Errorf("%w after %v %q", ErrTimeout, timeout, cmdArgs(cmd))
		}
		exitCode := cmd.ProcessState.ExitCode()
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				exitCode = status.ExitStatus()
			}
		}
		return output.Bytes(), &VerboseError{
			Err:      retErr,
			Output:   output.Bytes(),
			ExitCode: exitCode,
		}
	}
	return output.Bytes(), nil
}

// CommandContext is similar to os/exec.CommandContext, but also sets PDEATHSIG to SIGKILL on linux,
// i.e. the child will be killed immediately.
func CommandContext(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	setPdeathsig(cmd, true)
	cmd.Cancel = func() error {
		killPgroup(cmd)
		return nil
	}
	return cmd
}

// Command is similar to os/exec.Command, but also sets PDEATHSIG to SIGKILL on linux,
// i.e. the child will be killed immediately.
func Command(bin string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	setPdeathsig(cmd, true)
	return cmd
}

// GraciousCommand is similar to os/exec.Command, but also sets PDEATHSIG to SIGTERM on linux,
// i.e. the child has a chance to exit gracefully. This may be important when running
// e.g. syz-manager. If it is killed immediately, it can leak GCE instances.
func GraciousCommand(bin string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	setPdeathsig(cmd, false)
	return cmd
}

type VerboseError struct {
	Err      error
	Output   []byte
	ExitCode int
}

func (err *VerboseError) Error() string {
	return err.Err.Error()
}

func (err *VerboseError) Unwrap() error {
	return err.Err
}

func VerboseMessage(err error) string {
	msg := err.Error()
	if verr := new(VerboseError); errors.As(err, &verr) {
		msg += "\n" + string(verr.Output)
	}
	return msg
}

// IsExist returns true if the file name exists.
func IsExist(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

// FilesExist returns true if all files exist in dir.
// Files are assumed to be relative names in slash notation.
func FilesExist(dir string, files map[string]bool) bool {
	for pattern, required := range files {
		if !required {
			continue
		}
		files, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(pattern)))
		if err != nil || len(files) == 0 {
			return false
		}
	}
	return true
}

// CopyFiles copies files from srcDir to dstDir as atomically as possible.
// Files are assumed to be relative glob patterns in slash notation in srcDir.
// All other files in dstDir are removed.
func CopyFiles(srcDir, dstDir string, files map[string]bool) error {
	// Linux does not support atomic dir replace, so we copy to tmp dir first.
	// Then remove dst dir and rename tmp to dst (as atomic as can get on Linux).
	tmpDir := dstDir + ".tmp"
	if err := os.RemoveAll(tmpDir); err != nil {
		return err
	}
	if err := MkdirAll(tmpDir); err != nil {
		return err
	}
	if err := foreachPatternFile(srcDir, tmpDir, files, CopyFile); err != nil {
		return err
	}
	if err := os.RemoveAll(dstDir); err != nil {
		return err
	}
	return os.Rename(tmpDir, dstDir)
}

func foreachPatternFile(srcDir, dstDir string, files map[string]bool, fn func(src, dst string) error) error {
	srcDir = filepath.Clean(srcDir)
	dstDir = filepath.Clean(dstDir)
	for pattern, required := range files {
		files, err := filepath.Glob(filepath.Join(srcDir, filepath.FromSlash(pattern)))
		if err != nil {
			return err
		}
		if len(files) == 0 {
			if !required {
				continue
			}
			return fmt.Errorf("file %v does not exist", pattern)
		}
		for _, file := range files {
			if !strings.HasPrefix(file, srcDir) {
				return fmt.Errorf("file %q matched from %q in %q doesn't have src prefix", file, pattern, srcDir)
			}
			dst := filepath.Join(dstDir, strings.TrimPrefix(file, srcDir))
			if err := MkdirAll(filepath.Dir(dst)); err != nil {
				return err
			}
			if err := fn(file, dst); err != nil {
				return err
			}
		}
	}
	return nil
}

func CopyDirRecursively(srcDir, dstDir string) error {
	if err := MkdirAll(dstDir); err != nil {
		return err
	}
	files, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, file := range files {
		src := filepath.Join(srcDir, file.Name())
		dst := filepath.Join(dstDir, file.Name())
		if file.IsDir() {
			if err := CopyDirRecursively(src, dst); err != nil {
				return err
			}
			continue
		}
		if err := CopyFile(src, dst); err != nil {
			return err
		}
	}
	return nil
}

// LinkFiles creates hard links for files from dstDir to srcDir.
// Files are assumed to be relative names in slash notation.
// All other files in dstDir are removed.
func LinkFiles(srcDir, dstDir string, files map[string]bool) error {
	if err := os.RemoveAll(dstDir); err != nil {
		return err
	}
	if err := MkdirAll(dstDir); err != nil {
		return err
	}
	return foreachPatternFile(srcDir, dstDir, files, os.Link)
}

func MkdirAll(dir string) error {
	return os.MkdirAll(dir, DefaultDirPerm)
}

// SandboxTempDir creates a temporary directory for tests that use Sandbox.
// Unlike t.TempDir, which creates 0700 directories, the returned directory and
// its per-test parent remain owned by the current user, but have 0755
// permissions so the sandbox user can traverse and view them.
func SandboxTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, p := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(p, DefaultDirPerm); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func WriteFile(filename string, data []byte) error {
	return os.WriteFile(filename, data, DefaultFilePerm)
}

// ReadFileInRoot reads relFile confined to rootDir,
// rejecting any path traversal or symlink that escapes rootDir (see SandboxRoot.ReadFile).
func ReadFileInRoot(rootDir, relFile string) ([]byte, error) {
	root, err := OpenSandboxRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(relFile)
}

// ReadDirInRoot lists directory entries of relDir confined to rootDir using os.OpenRoot,
// rejecting any path traversal or symlink that escapes rootDir.
func ReadDirInRoot(rootDir, relDir string) ([]os.DirEntry, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(relDir, openDirFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(-1)
	if err != nil {
		// Reading a non-directory fails with different errors on different OSes
		// (ENOTDIR on Linux, EINVAL on OpenBSD), so return a consistent one (some callers check for it).
		if stat, statErr := f.Stat(); statErr == nil && !stat.IsDir() {
			return nil, &fs.PathError{Op: "readdir", Path: relDir, Err: syscall.ENOTDIR}
		}
		return nil, err
	}
	return entries, nil
}

// WriteFileAtomically writes data to file filename without exposing and empty/partially-written file.
// This is useful for writing generated source files. Exposing an empty file may break tools
// that run on  source files in parallel.
func WriteFileAtomically(filename string, data []byte) error {
	// We can't use os.CreateTemp b/c it may be on a different mount,
	// and Rename can't move across mounts.
	tmpFile := filename + ".tmp"
	if err := WriteFile(tmpFile, data); err != nil {
		return err
	}
	return os.Rename(tmpFile, filename)
}

func WriteJSON[T any](filename string, obj T) error {
	jsonData, err := json.MarshalIndent(obj, "", "\t")
	if err != nil {
		return fmt.Errorf("failed to marshal: %w", err)
	}
	return WriteFile(filename, jsonData)
}

func ReadJSON[T any](filename string) (T, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		var v T
		return v, err
	}
	return ParseJSON[T](data)
}

func ParseJSON[T any](data []byte) (T, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var v T
	if err := dec.Decode(&v); err != nil {
		return v, fmt.Errorf("failed to unmarshal %T: %w", v, err)
	}
	return v, nil
}

func WriteGzipStream(filename string, reader io.Reader) error {
	f, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	_, err = io.Copy(gz, reader)
	return err
}

func WriteExecFile(filename string, data []byte) error {
	os.Remove(filename)
	return os.WriteFile(filename, data, DefaultExecPerm)
}

// TempFile creates a unique temp filename.
// Note: the file already exists when the function returns.
func TempFile(prefix string) (string, error) {
	return TempFileIn("", prefix)
}

// TempFileIn is an extended version of TempFile that allows configuring
// the folder in which the file will be created.
func TempFileIn(dir, prefix string) (string, error) {
	f, err := os.CreateTemp(dir, prefix)
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %w", err)
	}
	f.Close()
	return f.Name(), nil
}

// ListDir returns all files in a directory.
func ListDir(dir string) ([]string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

var (
	wd     string
	wdOnce sync.Once
)

func Abs(path string) string {
	wdOnce.Do(func() {
		var err error
		wd, err = os.Getwd()
		if err != nil {
			panic(fmt.Sprintf("failed to get wd: %v", err))
		}
	})
	if wd1, err := os.Getwd(); err == nil && wd1 != wd {
		panic(fmt.Sprintf("wd changed: %q -> %q", wd, wd1))
	}
	if path == "" {
		return path
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(wd, path)
	}
	return filepath.Clean(path)
}

// FileTimes returns file creation and modification times.
func FileTimes(file string) (time.Time, time.Time, error) {
	return fileTimes(file)
}

// MonotonicNano returns monotonic time in nanoseconds from some unspecified point in time.
// Useful mostly to measure time intervals.
// This function should be used inside of tested VMs b/c time.Now may reject to use monotonic time
// if the fuzzer messes with system time (sets time past Y2157, see comments in time/time.go).
// This is a hacky way to use the private runtime function.
// If this ever breaks, we can either provide specializations for different Go versions
// using build tags, or fall back to time.Now.
//
//go:linkname MonotonicNano runtime.nanotime
func MonotonicNano() time.Duration

// DiskUsage returns total recursive disk usage of the dir (similar to du -s).
func DiskUsage(dir string) (uint64, error) {
	var total uint64
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += sysDiskUsage(info)
		return nil
	})
	return total, err
}
