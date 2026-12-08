// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package osutil

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsExist(t *testing.T) {
	if f := os.Args[0]; !IsExist(f) {
		t.Fatalf("executable %v does not exist", f)
	}
	if f := os.Args[0] + "-foo-bar-buz"; IsExist(f) {
		t.Fatalf("file %v exists", f)
	}
}

func TestCopyFiles(t *testing.T) {
	type Test struct {
		files    []string
		patterns map[string]bool
		err      string
	}
	tests := []Test{
		{
			files: []string{
				"foo",
				"bar",
				"baz/foo",
				"baz/bar",
			},
			patterns: map[string]bool{
				"foo":     true,
				"bar":     false,
				"qux":     false,
				"baz/foo": true,
				"baz/bar": false,
			},
		},
		{
			files: []string{
				"foo",
			},
			patterns: map[string]bool{
				"bar": true,
			},
			err: "file bar does not exist",
		},
		{
			files: []string{
				"baz/foo",
				"baz/bar",
			},
			patterns: map[string]bool{
				"baz/*": true,
			},
		},
		{
			files: []string{
				"qux/foo/foo",
				"qux/foo/bar",
				"qux/bar/foo",
				"qux/bar/bar",
			},
			patterns: map[string]bool{
				"qux/*/*": false,
			},
		},
	}
	for _, link := range []bool{false, true} {
		fn, fnName := CopyFiles, "CopyFiles"
		if link {
			fn, fnName = LinkFiles, "LinkFiles"
		}
		t.Run(fnName, func(t *testing.T) {
			for i, test := range tests {
				t.Run(fmt.Sprint(i), func(t *testing.T) {
					dir := t.TempDir()
					src := filepath.Join(dir, "src")
					dst := filepath.Join(dir, "dst")
					for _, file := range test.files {
						file = filepath.Join(src, filepath.FromSlash(file))
						if err := MkdirAll(filepath.Dir(file)); err != nil {
							t.Fatal(err)
						}
						if err := WriteFile(file, []byte{'a'}); err != nil {
							t.Fatal(err)
						}
					}
					if err := fn(src, dst, test.patterns); err != nil {
						if test.err != "" {
							if strings.Contains(err.Error(), test.err) {
								return
							}
							t.Fatalf("got err %q, want %q", err, test.err)
						}
						t.Fatal(err)
					} else if test.err != "" {
						t.Fatalf("got no err, want %q", test.err)
					}
					if err := os.RemoveAll(src); err != nil {
						t.Fatal(err)
					}
					for _, file := range test.files {
						if !IsExist(filepath.Join(dst, filepath.FromSlash(file))) {
							t.Fatalf("%v does not exist in dst", file)
						}
					}
					if !FilesExist(dst, test.patterns) {
						t.Fatalf("dst files don't exist after copy")
					}
				})
			}
		})
	}
}

func TestMonotonicNano(t *testing.T) {
	start := MonotonicNano()
	time.Sleep(100 * time.Millisecond)
	diff := MonotonicNano() - start
	if diff <= 0 || diff > 10*time.Second {
		t.Fatalf("diff %v", diff)
	}
}

func TestReadWriteJSON(t *testing.T) {
	type Test struct {
		X int
		Y string
	}
	test := Test{10, "foo"}
	file := filepath.Join(t.TempDir(), "file")
	if err := WriteJSON(file, test); err != nil {
		t.Fatal(err)
	}
	test2, err := ReadJSON[Test](file)
	if err != nil {
		t.Fatal(err)
	}
	require.Equal(t, test, test2)
}

func TestDiskUsage(t *testing.T) {
	if runtime.GOOS != "linux" {
		// The test uses some hardcoded numbers for disk usage,
		// it's hard to get it working on all possible OSes.
		t.Skip("skipping on non-linux")
	}
	dir := t.TempDir()
	var currentUsage uint64
	expectUsage := func(minIncrease, maxIncrease uint64) {
		t.Helper()
		usage, err := DiskUsage(dir)
		if err != nil {
			t.Fatal(err)
		}
		expectMin := currentUsage + minIncrease
		expectMax := currentUsage + maxIncrease
		t.Logf("got usage %v when expected [%v, %v]", usage, expectMin, expectMax)
		if usage < expectMin || usage > expectMax {
			t.Fatalf("bad usage %v, expect [%v, %v]", usage, expectMin, expectMax)
		}
		currentUsage = usage
	}
	expectUsage(1, 5<<10)
	if err := MkdirAll(filepath.Join(dir, "nested")); err != nil {
		t.Fatal(err)
	}
	expectUsage(1, 5<<10)
	if err := WriteFile(filepath.Join(dir, "nested", "foo"), bytes.Repeat([]byte{'a'}, 1<<10)); err != nil {
		t.Fatal(err)
	}
	expectUsage(1<<10, 5<<10)
	if err := WriteFile(filepath.Join(dir, "nested", "bar"), bytes.Repeat([]byte{'a'}, 10<<10)); err != nil {
		t.Fatal(err)
	}
	expectUsage(10<<10, 14<<10)
	// Symlinks must not be counted twice.
	if err := os.Symlink(filepath.Join(dir, "nested"), filepath.Join(dir, "dirlink")); err != nil {
		t.Fatal(err)
	}
	expectUsage(0, 1<<10)

	if err := os.Symlink(filepath.Join(dir, "nested", "bar"), filepath.Join(dir, "filelink")); err != nil {
		t.Fatal(err)
	}
	expectUsage(0, 1<<10)
}

func TestVerboseMessage(t *testing.T) {
	assert.Equal(t, "error message", VerboseMessage(errors.New("error message")))
	verr := &VerboseError{
		Err:    errors.New("verbose error"),
		Output: []byte("verbose text"),
	}
	assert.Equal(t, "verbose error\nverbose text", VerboseMessage(verr))
	assert.Equal(t, "wrapped: verbose error\nverbose text", VerboseMessage(fmt.Errorf("wrapped: %w", verr)))
}

func TestSandbox(t *testing.T) {
	RequireSandbox(t)
	dir := SandboxTempDir(t)
	file := filepath.Join(dir, "file")
	require.NoError(t, WriteFile(file, []byte("hello\n")))

	run := func(opts []SandboxOption, name string, args ...string) (string, error) {
		cmd := Command(name, args...)
		cmd.Dir = dir
		require.NoError(t, Sandbox(cmd, opts...))
		out, err := Run(time.Minute, cmd)
		return strings.TrimSpace(string(out)), err
	}

	user, err := run(nil, "id", "-un")
	require.NoError(t, err)
	require.Equal(t, "syzkaller", user)

	home, err := run(nil, "sh", "-c", "echo $HOME")
	require.NoError(t, err)
	require.Equal(t, "/home/syzkaller", home)

	// Before SandboxChown, the root-owned file is not writable even with SandboxMountRW.
	_, err = run([]SandboxOption{SandboxMountRW(dir)}, "sh", "-c", fmt.Sprintf("echo sandbox >> %q", file))
	require.Error(t, err)
	require.Contains(t, VerboseMessage(err), "Permission denied")
	// Errors must refer to the original command rather than to the bwrap invocation.
	require.ErrorContains(t, err, fmt.Sprintf(`failed to run ["sh" "-c" "echo sandbox >> \"%v\""]: exit status`, file))

	require.NoError(t, SandboxChown(file))
	// Without SandboxMountRW, cmd.Dir is mounted read-only even after SandboxChown.
	if runtime.GOOS == "linux" {
		_, err = run(nil, "sh", "-c", fmt.Sprintf("echo sandbox >> %q", file))
		require.Error(t, err)
	}
	content, err := run([]SandboxOption{SandboxMountRW(dir)},
		"sh", "-c", fmt.Sprintf("echo sandbox >> %q && cat %q", file, file))
	require.NoError(t, err)
	require.Equal(t, "hello\nsandbox", content)

	// Even with SandboxAllowNet, a PID namespace must be enabled so background processes
	// spawned inside the sandbox are terminated when the command exits.
	lockFile := filepath.Join(dir, "bg.lock")
	readyFile := filepath.Join(dir, "bg.ready")
	require.NoError(t, SandboxChown(dir))
	cmd := Command("sh", "-c", fmt.Sprintf(
		`flock -x %q -c 'touch %q; exec sleep 60' </dev/null >/dev/null 2>&1 &
		while [ ! -e %q ]; do sleep 0.01; done`, lockFile, readyFile, readyFile))
	cmd.Dir = dir
	require.NoError(t, Sandbox(cmd, SandboxAllowNet(), SandboxMountRW(dir)))
	_, err = Run(time.Minute, cmd)
	require.NoError(t, err)

	lf, err := os.Open(lockFile)
	require.NoError(t, err)
	defer lf.Close()
	require.Eventually(t, func() bool {
		return syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
	}, 5*time.Second, 10*time.Millisecond)
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	if runtime.GOOS == "linux" {
		otherDir := SandboxTempDir(t)
		secretFile := filepath.Join(otherDir, "secret")
		require.NoError(t, WriteFile(secretFile, []byte("top-secret\n")))
		require.NoError(t, SandboxChown(otherDir))

		// Without SandboxMountRO/SandboxMountRW, otherDir is not mounted in bwrap.
		_, err = run(nil, "cat", secretFile)
		require.Error(t, err)

		// With SandboxMountRO, reading succeeds but writing into otherDir fails.
		roOut, err := run([]SandboxOption{SandboxMountRO(otherDir)}, "cat", secretFile)
		require.NoError(t, err)
		require.Equal(t, "top-secret", roOut)

		_, err = run([]SandboxOption{SandboxMountRO(otherDir)}, "touch", filepath.Join(otherDir, "created"))
		require.Error(t, err)

		// With SandboxMountRW, writing into otherDir succeeds.
		_, err = run([]SandboxOption{SandboxMountRW(otherDir)}, "touch", filepath.Join(otherDir, "created"))
		require.NoError(t, err)
		require.FileExists(t, filepath.Join(otherDir, "created"))

		// With SandboxAllowNet, the sandbox proxy blocks loopback/private destinations.
		out, err := run([]SandboxOption{SandboxAllowNet()}, "curl", "-sS", "http://127.0.0.1:80")
		require.Error(t, err)
		require.Contains(t, out, "cannot complete SOCKS5 connection")

		// With SandboxFuchsiaHostNet, host loopback is reachable while fs/env isolation stays intact.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprint(w, "host-net-ok")
		}))
		defer srv.Close()

		_, err = run([]SandboxOption{SandboxAllowNet()}, "curl", "-fsS", srv.URL)
		require.Error(t, err)

		out, err = run([]SandboxOption{SandboxFuchsiaHostNet()}, "curl", "-fsS", srv.URL)
		require.NoError(t, err, "output: %s", out)
		assert.Equal(t, "host-net-ok", out)

		conflictCmd := Command("true")
		assert.Error(t, Sandbox(conflictCmd, SandboxAllowNet(), SandboxFuchsiaHostNet()))

		// SandboxEnv forwards explicit variables while host secrets are scrubbed.
		t.Setenv("GEMINI_API_KEY", "secret-key")
		out, err = run([]SandboxOption{SandboxEnv("FOO=bar")}, "sh", "-c", "echo $FOO:${GEMINI_API_KEY:-empty}")
		require.NoError(t, err)
		assert.Equal(t, "bar:empty", out)

		directEnvCmd := Command("true")
		directEnvCmd.Env = []string{"FOO=bar"}
		assert.Error(t, Sandbox(directEnvCmd))
	}
}

func TestReadInRoot(t *testing.T) {
	outerDir := t.TempDir()
	secretFile := filepath.Join(outerDir, "secret.txt")
	require.NoError(t, WriteFile(secretFile, []byte("secret")))

	rootDir := filepath.Join(outerDir, "root")
	require.NoError(t, MkdirAll(rootDir))
	require.NoError(t, WriteFile(filepath.Join(rootDir, "ok.txt"), []byte("ok")))
	require.NoError(t, os.Symlink(secretFile, filepath.Join(rootDir, "escape.txt")))
	require.NoError(t, os.Symlink(outerDir, filepath.Join(rootDir, "escapedir")))

	data, err := ReadFileInRoot(rootDir, "ok.txt")
	require.NoError(t, err)
	assert.Equal(t, []byte("ok"), data)

	for _, p := range []string{"../secret.txt", "escape.txt"} {
		_, err := ReadFileInRoot(rootDir, p)
		require.Error(t, err)
	}
	// Some callers check for this error.
	_, err = ReadFileInRoot(rootDir, ".")
	require.ErrorIs(t, err, syscall.EISDIR)

	entries, err := ReadDirInRoot(rootDir, ".")
	require.NoError(t, err)
	assert.Len(t, entries, 3)

	_, err = ReadDirInRoot(rootDir, "escapedir")
	require.Error(t, err)
	// Some callers check for this error.
	_, err = ReadDirInRoot(rootDir, "ok.txt")
	require.ErrorIs(t, err, syscall.ENOTDIR)
}

func TestAvailableMemorySize(t *testing.T) {
	avail, err := AvailableMemorySize()
	if runtime.GOOS != "linux" {
		require.Error(t, err)
		return
	}
	require.NoError(t, err)
	assert.Greater(t, avail, uint64(0))
}

func TestRunOutputLimit(t *testing.T) {
	cmd := Command("sh", "-c", "printf '0123456789abcdef0123456789abcdef'")
	out, err := run(10*time.Second, cmd, 32)
	require.NoError(t, err)
	assert.Equal(t, "0123456789abcdef0123456789abcdef", string(out))

	cmd = Command("sh", "-c", "printf '0123456789abcdef0123456789abcdefEXTRA'")
	out, err = run(10*time.Second, cmd, 32)
	require.ErrorIs(t, err, errOutputLimit)
	assert.Equal(t, "0123456789abcdef0123456789abcdef", string(out))

	// A runaway producer must stop promptly via broken pipe rather than waiting for timeout.
	start := time.Now()
	cmd = Command("sh", "-c", "while printf '0123456789abcdef'; do :; done")
	out, err = run(10*time.Second, cmd, 32)
	require.ErrorIs(t, err, errOutputLimit)
	assert.Equal(t, "0123456789abcdef0123456789abcdef", string(out))
	assert.Less(t, time.Since(start), 5*time.Second)
}
