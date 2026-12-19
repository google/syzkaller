// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

//go:build linux

package bwrap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckProxyAddress(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{
		"127.0.0.1:80",
		"[::1]:443",
		"[::ffff:127.0.0.1]:80",
		"[::ffff:10.0.0.1]:443",
		"[::ffff:100.64.0.1]:443",
		"[fc00::1]:443",
		"[fe80::1]:80",
		"10.0.0.1:443",
		"172.16.0.1:80",
		"192.168.1.1:443",
		"169.254.169.254:80",
		"100.64.0.1:443",
		"199.36.153.4:443",
		"199.36.153.8:443",
		"[2600:2d00:2:1000::1]:443",
		"[2600:2d00:2:2000::1]:443",
		"0.0.0.0:80",
		"0.0.0.1:80",
		"168.63.129.16:80",
		"192.0.0.1:80",
		"192.0.2.1:80",
		"198.51.100.1:80",
		"203.0.113.1:80",
		"192.88.99.1:80",
		"198.18.0.1:80",
		"240.0.0.1:80",
		"[::127.0.0.1]:80",
		"[::ffff:0:127.0.0.1]:80",
		"[100::1]:80",
		"192.31.196.1:80",
		"192.52.193.1:80",
		"192.175.48.1:80",
		"[2001:1::1]:443",
		"[2001:2::1]:443",
		"[2001:3::1]:443",
		"[2001:4:112::1]:443",
		"[2001:10::1]:443",
		"[2001:20::1]:443",
		"[2001:30::1]:443",
		"[3fff::1]:443",
		"[5f00::1]:443",
		"[64:ff9b::7f00:1]:80",
		"[64:ff9b:1::1]:80",
		"[2001::1]:443",
		"[2001:db8::1]:443",
		"[2002:7f00:1::1]:443",
		"[fec0::1]:443",
		"8.8.8.8:22",
		"8.8.8.8:8080",
	} {
		_, _, err := checkProxyAddress(ctx, bad)
		assert.Error(t, err, "expected %s to be rejected", bad)
	}
	for _, good := range []string{
		"8.8.8.8:80",
		"8.8.8.8:443",
		"8.8.8.8:9418",
		"[2001:4860:4860::8888]:443",
	} {
		ips, port, err := checkProxyAddress(ctx, good)
		require.NoError(t, err, "expected %s to be allowed", good)
		require.NotEmpty(t, ips)
		assert.NotEmpty(t, port)
	}
}

func TestBwrapBindArgs(t *testing.T) {
	// Non-/tmp path has no synthetic ancestors.
	assert.Equal(t,
		[]string{"--ro-bind", "/var/lib/foo", "/var/lib/foo"},
		bwrapBindArgs("--ro-bind", "/var/lib/foo", []string{"/var/lib/foo"}),
	)

	// /tmp/<parent>/<child> locks synthetic parent /tmp/<parent> to 0555.
	assert.Equal(t,
		[]string{
			"--dir", "/tmp/parent", "--chmod", "0755", "/tmp/parent",
			"--bind", "/tmp/parent/work", "/tmp/parent/work",
			"--chmod", "0555", "/tmp/parent",
		},
		bwrapBindArgs("--bind", "/tmp/parent/work", []string{"/tmp/parent/work"}),
	)

	// Nested mount inside an already-bound /tmp directory must NOT chmod the bound parent.
	assert.Equal(t,
		[]string{"--ro-bind", "/tmp/parent/work/sub", "/tmp/parent/work/sub"},
		bwrapBindArgs("--ro-bind", "/tmp/parent/work/sub", []string{"/tmp/parent/work", "/tmp/parent/work/sub"}),
	)
}

func TestBwrapMountArgs(t *testing.T) {
	tests := []struct {
		name   string
		mounts map[string]bool
		want   []string
	}{
		{
			name: "no mounts",
		},
		{
			name:   "read-write child of a read-only parent",
			mounts: map[string]bool{"/src/build": true, "/src": false},
			want: []string{
				"--ro-bind", "/src", "/src",
				"--bind", "/src/build", "/src/build",
			},
		},
		{
			name:   "read-only child of a read-write parent",
			mounts: map[string]bool{"/work/ref": false, "/work": true},
			want: []string{
				"--bind", "/work", "/work",
				"--ro-bind", "/work/ref", "/work/ref",
			},
		},
		{
			name:   "sibling with a common name prefix",
			mounts: map[string]bool{"/a/b": false, "/a-b": true, "/a": false},
			want: []string{
				"--ro-bind", "/a", "/a",
				"--bind", "/a-b", "/a-b",
				"--ro-bind", "/a/b", "/a/b",
			},
		},
		{
			name:   "synthetic parent of nested mounts in tmp",
			mounts: map[string]bool{"/tmp/parent/work/sub": false, "/tmp/parent/work": true},
			want: []string{
				"--dir", "/tmp/parent", "--chmod", "0755", "/tmp/parent",
				"--bind", "/tmp/parent/work", "/tmp/parent/work",
				"--chmod", "0555", "/tmp/parent",
				"--ro-bind", "/tmp/parent/work/sub", "/tmp/parent/work/sub",
			},
		},
		{
			name: "allowed subtrees under var and home",
			mounts: map[string]bool{
				"/var/lib/foo":                          false,
				"/home/user/repo":                       true,
				"/home/syzkaller/.git-credential-cache": false,
			},
			want: []string{
				"--ro-bind", "/home/syzkaller/.git-credential-cache", "/home/syzkaller/.git-credential-cache",
				"--bind", "/home/user/repo", "/home/user/repo",
				"--ro-bind", "/var/lib/foo", "/var/lib/foo",
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := bwrapMountArgs(test.mounts)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
	for _, forbidden := range []string{
		"/", "/tmp", "/var", "/var/tmp", "/home", "/home/syzkaller",
		"/proc", "/proc/self", "/dev", "/dev/shm",
		"/sys", "/run", "/etc", "/etc/shadow", "/boot",
	} {
		_, err := bwrapMountArgs(map[string]bool{forbidden: false, "/work": true})
		assert.Error(t, err, "expected %s to be rejected", forbidden)
	}
}

func newTestLoopbackProxy(t *testing.T, targetAddr string) *proxy {
	t.Helper()
	p, err := newProxy(t.TempDir(), func(ctx context.Context, hostPort string) (net.Conn, error) {
		if _, _, err := checkProxyAddress(ctx, hostPort); err != nil {
			return nil, err
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", targetAddr)
	})
	require.NoError(t, err)
	return p
}

func TestProxySocks5(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "proxied-ok")
	}))
	defer srv.Close()

	p := newTestLoopbackProxy(t, srv.Listener.Addr().String())
	defer p.Close()

	proxyURL := "socks5h://localhost" + p.sockPath

	// Loopback target must be rejected.
	badCmd := exec.Command("curl", "-sS", "--proxy", proxyURL, "http://127.0.0.1:80/test")
	out, err := badCmd.CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(out), "cannot complete SOCKS5 connection")

	// Disallowed port must be rejected.
	badPortCmd := exec.Command("curl", "-sS", "--proxy", proxyURL, "http://8.8.8.8:8080/test")
	out, err = badPortCmd.CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(out), "cannot complete SOCKS5 connection")

	// Allowed public target and port must be proxied end-to-end.
	okCmd := exec.Command("curl", "-sS", "--proxy", proxyURL, "http://8.8.8.8:80/test")
	out, err = okCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	assert.Equal(t, "proxied-ok", string(out))
}

type testTimeoutError struct{}

func (testTimeoutError) Error() string   { return "timeout" }
func (testTimeoutError) Timeout() bool   { return true }
func (testTimeoutError) Temporary() bool { return true }

func TestSocks5ReplyCode(t *testing.T) {
	_, _, disallowedIP := checkProxyAddress(t.Context(), "127.0.0.1:80")
	require.Error(t, disallowedIP)
	_, _, disallowedPort := checkProxyAddress(t.Context(), "8.8.8.8:22")
	require.Error(t, disallowedPort)

	opErr := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: err}}
	}
	tests := []struct {
		name string
		err  error
		want byte
	}{
		{name: "disallowed ip", err: disallowedIP, want: socks5ReplyNotAllowed},
		{name: "disallowed port", err: disallowedPort, want: socks5ReplyNotAllowed},
		{name: "connection refused", err: opErr(syscall.ECONNREFUSED), want: socks5ReplyConnectionRefused},
		{name: "network unreachable", err: opErr(syscall.ENETUNREACH), want: socks5ReplyNetworkUnreach},
		{name: "host unreachable", err: opErr(syscall.EHOSTUNREACH), want: socks5ReplyHostUnreachable},
		{name: "host down", err: opErr(syscall.EHOSTDOWN), want: socks5ReplyHostUnreachable},
		{name: "etimedout", err: opErr(syscall.ETIMEDOUT), want: socks5ReplyHostUnreachable},
		{name: "deadline exceeded", err: context.DeadlineExceeded, want: socks5ReplyHostUnreachable},
		{name: "dns error", err: &net.DNSError{Err: "no such host", IsNotFound: true}, want: socks5ReplyHostUnreachable},
		{name: "net timeout", err: testTimeoutError{}, want: socks5ReplyHostUnreachable},
		{name: "other", err: errors.New("unexpected"), want: socks5ReplyGeneralFailure},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, socks5ReplyCode(tc.err))
		})
	}
}

func TestProxySocks5ReplyCodes(t *testing.T) {
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedAddr := closedLn.Addr().String()
	require.NoError(t, closedLn.Close())

	var dialErr error
	p, err := newProxy(t.TempDir(), func(ctx context.Context, hostPort string) (net.Conn, error) {
		if _, _, err := checkProxyAddress(ctx, hostPort); err != nil {
			return nil, err
		}
		if dialErr != nil {
			return nil, dialErr
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", closedAddr)
	})
	require.NoError(t, err)
	defer p.Close()

	sendSocks5Connect := func(ip net.IP, port uint16) byte {
		t.Helper()
		c, err := net.Dial("unix", p.sockPath)
		require.NoError(t, err)
		defer c.Close()
		require.NoError(t, c.SetDeadline(time.Now().Add(5*time.Second)))
		return doSocks5Handshake(t, c, ip, port)
	}

	assert.Equal(t, socks5ReplyNotAllowed, sendSocks5Connect(net.IPv4(127, 0, 0, 1), 80))
	assert.Equal(t, socks5ReplyNotAllowed, sendSocks5Connect(net.IPv4(8, 8, 8, 8), 22))
	assert.Equal(t, socks5ReplyConnectionRefused, sendSocks5Connect(net.IPv4(8, 8, 8, 8), 443))

	dialErr = syscall.ENETUNREACH
	assert.Equal(t, socks5ReplyNetworkUnreach, sendSocks5Connect(net.IPv4(8, 8, 8, 8), 443))

	dialErr = &net.DNSError{Err: "no such host", IsNotFound: true}
	assert.Equal(t, socks5ReplyHostUnreachable, sendSocks5Connect(net.IPv4(8, 8, 8, 8), 443))

	dialErr = errors.New("other failure")
	assert.Equal(t, socks5ReplyGeneralFailure, sendSocks5Connect(net.IPv4(8, 8, 8, 8), 443))
}

func doSocks5Handshake(t *testing.T, c net.Conn, ip net.IP, port uint16) byte {
	t.Helper()
	_, err := c.Write([]byte{0x05, 0x01, 0x00})
	require.NoError(t, err)
	methodReply := make([]byte, 2)
	_, err = io.ReadFull(c, methodReply)
	require.NoError(t, err)
	require.Equal(t, []byte{0x05, 0x00}, methodReply)

	ip4 := ip.To4()
	require.NotNil(t, ip4)
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
	_, err = c.Write(req)
	require.NoError(t, err)

	reply := make([]byte, 10)
	_, err = io.ReadFull(c, reply)
	require.NoError(t, err)
	return reply[1]
}

func TestProxySocks5HandshakeDeadline(t *testing.T) {
	t.Run("timeout returns host unreachable", func(t *testing.T) {
		p := &proxy{
			handshakeTimeout: 50 * time.Millisecond,
			idleTimeout:      defaultIdleTimeout,
			dial: func(ctx context.Context, hostPort string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		client, server := net.Pipe()
		defer client.Close()
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.handleConn(t.Context(), server)
		}()

		assert.Equal(t, socks5ReplyHostUnreachable, doSocks5Handshake(t, client, net.IPv4(8, 8, 8, 8), 443))
		<-done
	})

	t.Run("connect at deadline returns succeeded", func(t *testing.T) {
		p := &proxy{
			handshakeTimeout: 50 * time.Millisecond,
			idleTimeout:      defaultIdleTimeout,
			dial: func(ctx context.Context, hostPort string) (net.Conn, error) {
				<-ctx.Done()
				local, remote := net.Pipe()
				go func() {
					defer remote.Close()
					_, _ = io.Copy(remote, remote)
				}()
				return local, nil
			},
		}
		client, server := net.Pipe()
		defer client.Close()
		require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.handleConn(t.Context(), server)
		}()

		require.Equal(t, socks5ReplySucceeded, doSocks5Handshake(t, client, net.IPv4(8, 8, 8, 8), 443))
		_, err := client.Write([]byte("ping"))
		require.NoError(t, err)
		buf := make([]byte, 4)
		_, err = io.ReadFull(client, buf)
		require.NoError(t, err)
		assert.Equal(t, "ping", string(buf))
		require.NoError(t, client.Close())
		<-done
	})
}

func TestProxyGitConnect(t *testing.T) {
	if _, err := exec.LookPath("socat"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("socat must be installed on CI: %v", err)
		}
		t.Skipf("skipping test: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					line := sc.Text()
					_, _ = fmt.Fprintf(c, "ack:%s\n", line)
					if line == "bye" {
						return
					}
				}
			}(conn)
		}
	}()

	p := newTestLoopbackProxy(t, ln.Addr().String())
	defer p.Close()

	// When the proxy rejects a connection or the remote server closes cleanly, git must see
	// stdout EOF promptly even while its stdin is still open (with or without prior writes),
	// and the script must exit once git closes its stdin.
	checkEOFWhileStdinOpen := func(host, stdinData, wantOut string) {
		t.Helper()
		cmd := exec.Command(p.scriptPath, host, "9418")
		stdin, err := cmd.StdinPipe()
		require.NoError(t, err)
		defer stdin.Close()
		stdout, err := cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())
		if stdinData != "" {
			_, err = stdin.Write([]byte(stdinData))
			require.NoError(t, err)
		}
		outCh := make(chan []byte, 1)
		go func() {
			out, err := io.ReadAll(stdout)
			assert.NoError(t, err)
			outCh <- out
		}()
		select {
		case out := <-outCh:
			assert.Equal(t, wantOut, string(out))
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatalf("git-proxy.sh did not close stdout on peer EOF (host=%s, stdin=%q)", host, stdinData)
		}
		require.NoError(t, stdin.Close())
		waitDone := make(chan error, 1)
		go func() {
			waitDone <- cmd.Wait()
		}()
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatalf("git-proxy.sh hung after peer EOF and stdin close (host=%s, stdin=%q)", host, stdinData)
		}
	}
	checkEOFWhileStdinOpen("127.0.0.1", "", "")
	checkEOFWhileStdinOpen("127.0.0.1", "hello\n", "")
	checkEOFWhileStdinOpen("8.8.8.8", "bye\n", "ack:bye\n")

	// Oversized CONNECT line must be rejected promptly without proxying.
	conn, err := net.Dial("unix", p.sockPath)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Write([]byte("CONNECT " + strings.Repeat("a", maxConnectLine+128) + ":9418\n"))
	require.NoError(t, err)
	resp, err := io.ReadAll(conn)
	if err != nil {
		// Server closing the socket with unread bytes in the receive buffer triggers ECONNRESET.
		assert.ErrorIs(t, err, syscall.ECONNRESET)
	}
	assert.Empty(t, resp)

	// Allowed target on port 9418 must stream data bidirectionally while stdin remains open
	// (matching git's GIT_PROXY_COMMAND protocol), including unbracketed IPv6 literals passed by git.
	for _, host := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		okCmd := exec.Command(p.scriptPath, host, "9418")
		okStdin, err := okCmd.StdinPipe()
		require.NoError(t, err)
		okStdout, err := okCmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, okCmd.Start())
		_, err = okStdin.Write([]byte("hello-git\n"))
		require.NoError(t, err)
		reply, err := bufio.NewReader(okStdout).ReadString('\n')
		require.NoError(t, err)
		assert.Equal(t, "ack:hello-git\n", reply, "host=%s", host)
		require.NoError(t, okStdin.Close())
		require.NoError(t, okCmd.Wait())
	}

	// Unbracketed IPv6 loopback must also be bracketed properly and rejected by checkProxyAddress.
	v6BadOut, _ := exec.Command(p.scriptPath, "::1", "9418").Output()
	assert.Empty(t, v6BadOut)
}

// TestProxyGitHalfClose checks that a client half-close (git >= 2.32 shuts down its write side
// after sending the final protocol v2 fetch request) is forwarded upstream without tearing down
// the connection, so the server can still stream the whole response (the pack) back.
func TestProxyGitHalfClose(t *testing.T) {
	if _, err := exec.LookPath("socat"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("socat must be installed on CI: %v", err)
		}
		t.Skipf("skipping test: %v", err)
	}
	const respSize = 4 << 20
	resp := bytes.Repeat([]byte("0123456789abcdef"), respSize/16)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Like git upload-pack, read the whole request until the client's EOF and
				// only then start sending the (large) response. Real servers may take a
				// while to prepare the pack, so don't respond immediately (socat's default
				// -t 0.5 would kill the connection before the response arrives).
				req, err := io.ReadAll(c)
				if err != nil || string(req) != "want-pack\n" {
					return
				}
				time.Sleep(time.Second)
				for chunk := range slices.Chunk(resp, 64<<10) {
					if _, err := c.Write(chunk); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	p := newTestLoopbackProxy(t, ln.Addr().String())
	defer p.Close()

	cmd := exec.Command(p.scriptPath, "8.8.8.8", "9418")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	require.NoError(t, cmd.Start())
	_, err = stdin.Write([]byte("want-pack\n"))
	require.NoError(t, err)
	require.NoError(t, stdin.Close())
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	select {
	case err := <-waitDone:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("git-proxy.sh did not finish after the server sent its response")
	}
	assert.Equal(t, len(resp), stdout.Len())
	assert.True(t, bytes.Equal(resp, stdout.Bytes()), "response was corrupted")
}

// TestProxyGitDaemon clones a repository from a real git daemon through git-proxy.sh, using the
// same transport as sandboxed git:// fetches, and checks that rejected connections fail fast.
func TestProxyGitDaemon(t *testing.T) {
	for _, tool := range []string{"socat", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("%v must be installed on CI: %v", tool, err)
			}
			t.Skipf("skipping test: %v", err)
		}
	}
	execPath, err := exec.Command("git", "--exec-path").Output()
	require.NoError(t, err)
	daemonBin := filepath.Join(strings.TrimSpace(string(execPath)), "git-daemon")
	if _, err := os.Stat(daemonBin); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("git-daemon must be installed on CI: %v", err)
		}
		t.Skipf("skipping test: %v not found", daemonBin)
	}
	gitCmd := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir,
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@test", "GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@test")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
	}
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	require.NoError(t, os.Mkdir(repo, 0755))
	gitCmd(repo, "init", "-q")
	// Incompressible content, so that the pack takes a while to transfer.
	data := make([]byte, 8<<20)
	for i := range data {
		data[i] = byte(i*7919 ^ i>>8 ^ i>>16)
	}
	require.NoError(t, os.WriteFile(filepath.Join(repo, "blob"), data, 0644))
	gitCmd(repo, "add", "blob")
	gitCmd(repo, "commit", "-q", "-m", "test")
	gitCmd(repo, "repack", "-adq")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	daemon := exec.Command(daemonBin, "--export-all", "--reuseaddr", "--listen=127.0.0.1",
		fmt.Sprintf("--port=%v", port), "--base-path="+base, base)
	require.NoError(t, daemon.Start())
	defer func() {
		_ = daemon.Process.Kill()
		_ = daemon.Wait()
	}()

	p := newTestLoopbackProxy(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	defer p.Close()

	clone := func(url, dst string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "git", "-c", "protocol.version=2", "clone", "-q", url, dst)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+base, "GIT_PROXY_COMMAND="+p.scriptPath)
		return cmd.CombinedOutput()
	}
	// The daemon needs a moment to start listening.
	var out []byte
	for range 50 {
		out, err = clone("git://8.8.8.8/repo", filepath.Join(base, "clone"))
		if err == nil || !bytes.Contains(out, []byte("Could not read from remote repository")) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	require.NoError(t, err, "clone output: %s", out)
	got, err := os.ReadFile(filepath.Join(base, "clone", "blob"))
	require.NoError(t, err)
	assert.True(t, bytes.Equal(data, got), "cloned content differs")

	start := time.Now()
	out, err = clone("git://127.0.0.1/repo", filepath.Join(base, "rejected"))
	require.Error(t, err, "clone output: %s", out)
	assert.Less(t, time.Since(start), 10*time.Second)
}

func TestProxyLifecycle(t *testing.T) {
	startPipeConn := func(t *testing.T, idleTimeout time.Duration, remoteFn func(net.Conn)) (net.Conn, func()) {
		t.Helper()
		var wg sync.WaitGroup
		p := &proxy{
			idleTimeout: idleTimeout,
			dial: func(ctx context.Context, hostPort string) (net.Conn, error) {
				local, remote := net.Pipe()
				wg.Go(func() {
					defer remote.Close()
					remoteFn(remote)
				})
				return local, nil
			},
		}
		client, server := net.Pipe()
		wg.Go(func() {
			p.handleConn(t.Context(), server)
		})
		_, err := client.Write([]byte("CONNECT 8.8.8.8:9418\n"))
		require.NoError(t, err)
		synctest.Wait()
		return client, wg.Wait
	}

	// 1. Client closing its side must immediately close the upstream connection.
	t.Run("client close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			client, wait := startPipeConn(t, time.Second, func(remote net.Conn) {
				_, _ = io.Copy(io.Discard, remote)
			})
			require.NoError(t, client.Close())
			wait()
			assert.Zero(t, time.Since(start))
		})
	})

	// 2. Completely idle connections must close once idleTimeout elapses.
	t.Run("idle timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const idleTimeout = time.Second
			start := time.Now()
			client, wait := startPipeConn(t, idleTimeout, func(remote net.Conn) {
				_, _ = io.Copy(io.Discard, remote)
			})
			defer client.Close()
			got, err := io.ReadAll(client)
			require.NoError(t, err)
			assert.Empty(t, got)
			wait()
			assert.Equal(t, idleTimeout, time.Since(start))
		})
	})

	// 3. Active unidirectional streaming past idleTimeout must not be aborted.
	t.Run("unidirectional streaming", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, wait := startPipeConn(t, time.Second, func(remote net.Conn) {
				for range 6 {
					time.Sleep(400 * time.Millisecond)
					if _, err := remote.Write([]byte("x")); err != nil {
						return
					}
				}
			})
			defer client.Close()
			got, err := io.ReadAll(client)
			require.NoError(t, err)
			assert.Equal(t, "xxxxxx", string(got))
			wait()
		})
	})

	// 4. Slow consumer writes must refresh read deadlines both before dst.Write blocks
	// (preventing opposite-direction timeout mid-write) and after dst.Write completes.
	t.Run("slow consumer write", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, wait := startPipeConn(t, time.Second, func(remote net.Conn) {
				time.Sleep(600 * time.Millisecond)
				if _, err := remote.Write([]byte("x")); err != nil {
					return
				}
				// Send a second byte at 1.8s (> 0.6s+1s pre-write deadline, < 1.2s+1s post-write).
				time.Sleep(1200 * time.Millisecond)
				_, _ = remote.Write([]byte("y"))
			})
			defer client.Close()
			// Read "x" at 1.2s (> idleTimeout from start, < idleTimeout since upstream sent "x").
			time.Sleep(1200 * time.Millisecond)
			got, err := io.ReadAll(client)
			require.NoError(t, err)
			assert.Equal(t, "xy", string(got))
			wait()
		})
	})

	// 5. Stalled consumer write must still time out after idleTimeout even while the
	// opposite direction remains active.
	t.Run("stalled consumer write", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			client, wait := startPipeConn(t, time.Second, func(remote net.Conn) {
				time.Sleep(600 * time.Millisecond)
				_, _ = remote.Write([]byte("x"))
				// Drain client -> remote keepalives until the proxy closes local on write timeout.
				_, _ = io.Copy(io.Discard, remote)
			})
			defer client.Close()
			// Keep client -> remote active past 1.6s (pushing read deadlines to 2.1s) so only
			// dst.Write's write deadline (set at 0.6s -> expires at 1.6s) can tear down handleConn.
			time.Sleep(1100 * time.Millisecond)
			_, err := client.Write([]byte("k"))
			require.NoError(t, err)
			wait()
			assert.Equal(t, 1600*time.Millisecond, time.Since(start))
		})
	})

	// 6. Concurrency is capped at maxConcurrentConns; queued connections proceed once a
	// slot frees up, and Close cancels all active connections and removes git-proxy.sh.
	accepted := make(chan struct{}, maxConcurrentConns+4)
	remoteClosed := make(chan struct{}, maxConcurrentConns+4)
	dial := func(ctx context.Context, hostPort string) (net.Conn, error) {
		local, remote := net.Pipe()
		accepted <- struct{}{}
		go func() {
			defer remote.Close()
			_, _ = io.Copy(io.Discard, remote)
			remoteClosed <- struct{}{}
		}()
		return local, nil
	}
	p, err := newProxy(t.TempDir(), dial)
	require.NoError(t, err)
	defer p.Close()
	holds := make([]net.Conn, maxConcurrentConns)
	for i := range holds {
		c, err := net.Dial("unix", p.sockPath)
		require.NoError(t, err)
		defer c.Close()
		_, err = c.Write([]byte("CONNECT 8.8.8.8:9418\n"))
		require.NoError(t, err)
		holds[i] = c
	}
	for range maxConcurrentConns {
		<-accepted
	}

	extra, err := net.Dial("unix", p.sockPath)
	require.NoError(t, err)
	defer extra.Close()
	_, err = extra.Write([]byte("CONNECT 8.8.8.8:9418\n"))
	require.NoError(t, err)
	select {
	case <-accepted:
		t.Fatal("exceeded maxConcurrentConns")
	case <-time.After(50 * time.Millisecond):
	}

	require.NoError(t, holds[0].Close())
	<-remoteClosed
	select {
	case <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("queued connection did not proceed after slot freed")
	}

	assert.FileExists(t, p.scriptPath)
	require.NoError(t, p.Close())
	assert.NoFileExists(t, p.scriptPath)
}

func TestWrap(t *testing.T) {
	uid, gid := requireBwrap(t)

	baseDir, err := os.MkdirTemp("", "bwrap-test-*")
	require.NoError(t, err)
	defer os.RemoveAll(baseDir)
	require.NoError(t, os.Chmod(baseDir, 0755))

	workDir := filepath.Join(baseDir, "work")
	require.NoError(t, os.MkdirAll(workDir, 0755))
	require.NoError(t, os.Chown(workDir, int(uid), int(gid)))

	otherDir := filepath.Join(baseDir, "other")
	require.NoError(t, os.MkdirAll(otherDir, 0755))
	secretFile := filepath.Join(otherDir, "secret.txt")
	require.NoError(t, os.WriteFile(secretFile, []byte("secret-value"), 0644))
	require.NoError(t, os.Chown(otherDir, int(uid), int(gid)))
	require.NoError(t, os.Chown(secretFile, int(uid), int(gid)))

	// Verify HOME, CCACHE_DISABLE, Rust env forwarding, WithEnv, zero capabilities, scrubbed env, and hidden paths.
	t.Setenv("GOOGLE_API_KEY", "top-secret-api-key")
	t.Setenv("RUSTUP_HOME", "/usr/local/rustup")
	t.Setenv("CARGO_HOME", "/usr/local/cargo")
	cmd := exec.Command("sh", "-c", fmt.Sprintf(
		"echo $HOME:$CCACHE_DISABLE:$RUSTUP_HOME:$CARGO_HOME:$EXPLICIT_VAR:${GOOGLE_API_KEY:-empty} && "+
			"! grep -qa top-secret-api-key /proc/1/environ && "+
			"grep -q '^CapEff:\t0000000000000000$' /proc/self/status && test ! -e %q && "+
			"! touch /ro-root-check 2>/dev/null && touch /tmp/tmp-ok $HOME/home-ok",
		secretFile))
	cmd.Dir = workDir
	require.NoError(t, Wrap(cmd, WithEnv("EXPLICIT_VAR=allowed-val")))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	assert.Equal(t, "/home/syzkaller:1:/usr/local/rustup:/usr/local/cargo:allowed-val:empty",
		strings.TrimSpace(string(out)))

	// Verify WithReadOnly allows reading but rejects writing.
	roCmd := exec.Command("sh", "-c", fmt.Sprintf("cat %q && ! touch %q/new 2>/dev/null", secretFile, otherDir))
	roCmd.Dir = workDir
	require.NoError(t, Wrap(roCmd, WithReadOnly(otherDir)))
	out, err = roCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	assert.Equal(t, "secret-value", strings.TrimSpace(string(out)))

	// Verify WithReadWrite allows writing.
	rwCmd := exec.Command("touch", filepath.Join(otherDir, "created"))
	rwCmd.Dir = workDir
	require.NoError(t, Wrap(rwCmd, WithReadWrite(otherDir)))
	out, err = rwCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	assert.FileExists(t, filepath.Join(otherDir, "created"))

	// Verify a nested RO mount inside workDir under /tmp does not chmod workDir on the host.
	nestedSub := filepath.Join(workDir, "sub")
	require.NoError(t, os.MkdirAll(nestedSub, 0755))
	require.NoError(t, os.Chown(nestedSub, int(uid), int(gid)))
	nestedCmd := exec.Command("touch", filepath.Join(workDir, "sibling"))
	nestedCmd.Dir = workDir
	require.NoError(t, Wrap(nestedCmd, WithReadWrite(workDir), WithReadOnly(nestedSub)))
	out, err = nestedCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	info, err := os.Stat(workDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0755), info.Mode().Perm())

	// Verify that cmd.Dir defaults to read-only and the most specific mount determines the access mode.
	canWrite := func(file string, opts ...Option) bool {
		cmd := exec.Command("touch", file)
		cmd.Dir = workDir
		require.NoError(t, Wrap(cmd, opts...))
		return cmd.Run() == nil
	}
	assert.False(t, canWrite(filepath.Join(workDir, "f0")))
	// A read-only mount inside of a read-write working directory.
	assert.True(t, canWrite(filepath.Join(workDir, "f1"), WithReadWrite(workDir), WithReadOnly(nestedSub)))
	assert.False(t, canWrite(filepath.Join(nestedSub, "f1"), WithReadWrite(workDir), WithReadOnly(nestedSub)))
	// An explicit WithReadWrite wins over WithReadOnly on the same path or an ancestor.
	assert.True(t, canWrite(filepath.Join(workDir, "f2"), WithReadWrite(workDir), WithReadOnly(workDir)))
	assert.True(t, canWrite(filepath.Join(workDir, "f3"), WithReadWrite(workDir), WithReadOnly(baseDir)))
	assert.False(t, canWrite(filepath.Join(otherDir, "f3"), WithReadWrite(workDir), WithReadOnly(baseDir)))
	// A read-write parent does not make its read-only child writable,
	// irrespective of the order of options.
	assert.False(t, canWrite(filepath.Join(otherDir, "f4"), WithReadWrite(baseDir), WithReadOnly(otherDir)))
	assert.False(t, canWrite(filepath.Join(otherDir, "f4"), WithReadOnly(otherDir), WithReadWrite(baseDir)))

	// Verify end-to-end proxying from inside bwrap's isolated network namespace.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "from-host-server")
	}))
	defer srv.Close()

	proxyDir := filepath.Join(baseDir, "proxy")
	require.NoError(t, os.MkdirAll(proxyDir, 0755))
	p := newTestRedirectProxy(t, proxyDir, srv.Listener.Addr().String())
	require.NoError(t, os.Chown(p.sockPath, int(uid), int(gid)))

	netCmd := exec.Command("curl", "-sS", "http://8.8.8.8:80/hello")
	netCmd.Dir = workDir
	require.NoError(t, Wrap(netCmd, withCustomProxy(p)))
	rawOut, err := netCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", rawOut)
	assert.Equal(t, "from-host-server", string(bytes.TrimSpace(rawOut)))
}

func TestWrapHostNet(t *testing.T) {
	uid, gid := requireBwrap(t)
	baseDir, err := os.MkdirTemp("", "bwrap-hostnet-*")
	require.NoError(t, err)
	defer os.RemoveAll(baseDir)
	require.NoError(t, os.Chmod(baseDir, 0755))

	workDir := filepath.Join(baseDir, "work")
	require.NoError(t, os.MkdirAll(workDir, 0755))
	require.NoError(t, os.Chown(workDir, int(uid), int(gid)))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "from-host-server")
	}))
	defer srv.Close()

	// Verify WithHostNet retains host networking while still enforcing user/fs/cap isolation.
	script := fmt.Sprintf(
		"curl -sS %q && echo && ! touch %q/hostnet-denied 2>/dev/null && "+
			"grep -q '^CapEff:\t0000000000000000$' /proc/self/status",
		srv.URL+"/hello", workDir,
	)
	hostNetCmd := exec.Command("sh", "-c", script)
	hostNetCmd.Dir = workDir
	require.NoError(t, Wrap(hostNetCmd, WithHostNet()))
	hostNetOut, err := hostNetCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", hostNetOut)
	assert.Equal(t, "from-host-server", string(bytes.TrimSpace(hostNetOut)))

	conflictNetCmd := exec.Command("true")
	conflictNetCmd.Dir = workDir
	assert.Error(t, Wrap(conflictNetCmd, WithNetworkProxy(), WithHostNet()))
}

func TestWrapPaths(t *testing.T) {
	uid, gid := requireBwrap(t)
	baseDir, err := os.MkdirTemp("", "bwrap-test-*")
	require.NoError(t, err)
	defer os.RemoveAll(baseDir)
	require.NoError(t, os.Chmod(baseDir, 0755))
	workDir := filepath.Join(baseDir, "work")
	require.NoError(t, os.MkdirAll(workDir, 0755))
	require.NoError(t, os.Chown(workDir, int(uid), int(gid)))

	// Empty cmd.Dir must chdir to the sandbox's private /tmp.
	emptyDirCmd := exec.Command("pwd")
	require.NoError(t, Wrap(emptyDirCmd))
	out, err := emptyDirCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	assert.Equal(t, "/tmp", strings.TrimSpace(string(out)))

	// Non-existent explicit mounts must fail fast rather than being silently skipped.
	missingROCmd := exec.Command("true")
	missingROCmd.Dir = workDir
	assert.Error(t, Wrap(missingROCmd, WithReadOnly(filepath.Join(baseDir, "missing"))))

	etcLink := filepath.Join(baseDir, "etc-link")
	require.NoError(t, os.Symlink("/etc", etcLink))
	homeLink := filepath.Join(baseDir, "home-link")
	require.NoError(t, os.Symlink("/home", homeLink))
	varLink := filepath.Join(baseDir, "var-link")
	require.NoError(t, os.Symlink("/var", varLink))
	for _, badDir := range []string{
		"/", "/tmp", "/var", "/var/tmp", "/var/tmp/sub", "/home", "/home/syzkaller",
		"/etc", "/root", etcLink, homeLink, varLink,
	} {
		bad := exec.Command("true")
		bad.Dir = badDir
		assert.Error(t, Wrap(bad), "expected cmd.Dir=%q to be rejected", badDir)
	}
	for _, badRO := range []string{
		"/var", "/var/tmp", "/home", "/home/syzkaller", "/root",
		etcLink, filepath.Join(etcLink, "passwd"), homeLink, varLink,
	} {
		bad := exec.Command("true")
		bad.Dir = workDir
		assert.Error(t, Wrap(bad, WithReadOnly(badRO)), "expected RO mount %q to be rejected", badRO)
	}

	// If cmd.Dir traverses a host symlink, an executable inside cmd.Dir referenced via the
	// symlinked path must have its mount prefix rewritten without following inner symlinks.
	workLink := filepath.Join(baseDir, "work-link")
	require.NoError(t, os.Symlink(workDir, workLink))
	scriptsDir := filepath.Join(workDir, "scripts")
	require.NoError(t, os.MkdirAll(scriptsDir, 0755))
	okScript := filepath.Join(scriptsDir, "ok.sh")
	require.NoError(t, os.WriteFile(okScript, []byte("#!/bin/sh\necho symlink-dir-ok\n"), 0755))
	outsideScript := filepath.Join(baseDir, "outside.sh")
	require.NoError(t, os.WriteFile(outsideScript, []byte("#!/bin/sh\necho escaped\n"), 0755))
	escapeScript := filepath.Join(scriptsDir, "escape.sh")
	require.NoError(t, os.Symlink(outsideScript, escapeScript))

	linkOkCmd := exec.Command(filepath.Join(workLink, "scripts", "ok.sh"))
	linkOkCmd.Dir = workLink
	require.NoError(t, Wrap(linkOkCmd))
	out, err = linkOkCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	assert.Equal(t, "symlink-dir-ok", strings.TrimSpace(string(out)))

	linkEscapeCmd := exec.Command(filepath.Join(workLink, "scripts", "escape.sh"))
	linkEscapeCmd.Dir = workLink
	require.NoError(t, Wrap(linkEscapeCmd))
	out, err = linkEscapeCmd.CombinedOutput()
	require.Error(t, err, "inner symlink escaping cmd.Dir must not be mounted: %s", out)
	assert.NotContains(t, string(out), "escaped")

	directEnvCmd := exec.Command("true")
	directEnvCmd.Dir = workDir
	directEnvCmd.Env = []string{"FOO=bar"}
	assert.Error(t, Wrap(directEnvCmd))

	badEnvCmd := exec.Command("true")
	badEnvCmd.Dir = workDir
	assert.Error(t, Wrap(badEnvCmd, WithEnv("NO_EQUALS")))

	roWorkCmd := exec.Command("sh", "-c", "touch should-fail")
	roWorkCmd.Dir = workDir
	require.NoError(t, Wrap(roWorkCmd))
	out, err = roWorkCmd.CombinedOutput()
	require.Error(t, err, "cmd.Dir must be read-only by default: %s", out)
	assert.NoFileExists(t, filepath.Join(workDir, "should-fail"))
}

func TestWrapHardening(t *testing.T) {
	uid, gid := requireBwrap(t)
	workDir, err := os.MkdirTemp("", "bwrap-test-*")
	require.NoError(t, err)
	defer os.RemoveAll(workDir)
	require.NoError(t, os.Chmod(workDir, 0755))
	require.NoError(t, os.Chown(workDir, int(uid), int(gid)))

	// ExtraFiles must be rejected to prevent leaking host file descriptors.
	rPipe, wPipe, err := os.Pipe()
	require.NoError(t, err)
	defer rPipe.Close()
	defer wPipe.Close()
	extraFDCmd := exec.Command("true")
	extraFDCmd.Dir = workDir
	extraFDCmd.ExtraFiles = []*os.File{rPipe}
	assert.Error(t, Wrap(extraFDCmd))

	// Proxy directories must not be mountable into sandboxes.
	proxyMountDir, err := os.MkdirTemp("/tmp", "syzkaller-proxy-test-*")
	require.NoError(t, err)
	defer os.RemoveAll(proxyMountDir)
	proxyMountCmd := exec.Command("true")
	proxyMountCmd.Dir = workDir
	assert.Error(t, Wrap(proxyMountCmd, WithReadOnly(proxyMountDir)))

	// /etc/ssl/private must not be exposed inside the sandbox.
	sslCmd := exec.Command("sh", "-c", "test ! -e /etc/ssl/private")
	sslCmd.Dir = workDir
	require.NoError(t, Wrap(sslCmd))
	out, err := sslCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
}

func newTestRedirectProxy(t *testing.T, dir, targetAddr string) *proxy {
	t.Helper()
	p, err := newProxy(dir, func(ctx context.Context, hostPort string) (net.Conn, error) {
		if _, _, err := checkProxyAddress(ctx, hostPort); err != nil {
			return nil, err
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", targetAddr)
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestGitProxyScriptRejectsInvalidArgs(t *testing.T) {
	p, err := newProxy(t.TempDir(), dialProxy)
	require.NoError(t, err)
	defer p.Close()

	badCases := [][2]string{
		{"", "9418"},
		{"example.com", ""},
		{"example.com\r\nCONNECT evil:80", "9418"},
		{"example.com\nfoo", "9418"},
		{"example.com foo", "9418"},
		{"example.com", "9418\r\n"},
		{"example.com", "abc"},
	}
	for _, tc := range badCases {
		cmd := exec.Command(p.scriptPath, tc[0], tc[1])
		err := cmd.Run()
		assert.Error(t, err, "expected git-proxy.sh(%q, %q) to fail", tc[0], tc[1])
	}
}

func TestProxyPerSandboxIsolation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	holdCh := make(chan struct{})
	defer close(holdCh)
	p, err := newProxy(t.TempDir(), func(ctx context.Context, hostPort string) (net.Conn, error) {
		if hostPort == "hold.example:80" {
			select {
			case <-holdCh:
			case <-ctx.Done():
			}
			return nil, errors.New("canceled")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	require.NoError(t, err)
	defer p.Close()

	sockA, cleanA, err := p.openSandboxSocket(0, 0, 2)
	require.NoError(t, err)
	defer cleanA()
	sockB, cleanB, err := p.openSandboxSocket(0, 0, 2)
	require.NoError(t, err)
	defer cleanB()

	// Saturate sandbox A's connection limit.
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range 2 {
		c, err := net.Dial("unix", sockA)
		require.NoError(t, err)
		_, err = fmt.Fprintf(c, "CONNECT hold.example:80\n")
		require.NoError(t, err)
		held = append(held, c)
	}
	// Give the proxy time to enter the dial callback for socket A.
	time.Sleep(50 * time.Millisecond)

	// Sandbox B must still succeed immediately despite sandbox A being saturated.
	cB, err := net.DialTimeout("unix", sockB, 2*time.Second)
	require.NoError(t, err)
	defer cB.Close()
	require.NoError(t, cB.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = fmt.Fprintf(cB, "GET http://8.8.8.8/hello HTTP/1.1\r\nHost: 8.8.8.8\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(cB), nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "ok", string(body))
}

func TestProxyHTTPForwardAndConnect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			reqBody, _ := io.ReadAll(r.Body)
			_, _ = fmt.Fprintf(w, "http-ok:%s:%s", r.URL.Path, reqBody)
			return
		}
		_, _ = fmt.Fprintf(w, "http-ok:%s", r.URL.Path)
	}))
	defer srv.Close()

	p := newTestRedirectProxy(t, t.TempDir(), srv.Listener.Addr().String())

	// Allowed plain HTTP forward request.
	c, err := net.Dial("unix", p.sockPath)
	require.NoError(t, err)
	_, err = fmt.Fprintf(c, "GET http://8.8.8.8/test HTTP/1.1\r\nHost: 8.8.8.8\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	c.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "http-ok:/test", string(body))

	// Allowed HTTP CONNECT tunnel.
	c, err = net.Dial("unix", p.sockPath)
	require.NoError(t, err)
	_, err = fmt.Fprintf(c, "CONNECT 8.8.8.8:443 HTTP/1.1\r\nHost: 8.8.8.8:443\r\n\r\n")
	require.NoError(t, err)
	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	require.NoError(t, err)
	assert.Contains(t, statusLine, "200 Connection Established")
	_, err = br.ReadString('\n')
	require.NoError(t, err)
	_, err = fmt.Fprintf(c, "GET /tunnel HTTP/1.1\r\nHost: 8.8.8.8\r\nConnection: close\r\n\r\n")
	require.NoError(t, err)
	resp, err = http.ReadResponse(br, nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	c.Close()
	require.NoError(t, err)
	assert.Equal(t, "http-ok:/tunnel", string(body))

	// Allowed plain HTTP forward request with a long URL (>4 KiB bufio buffer).
	longQuery := "sig=" + strings.Repeat("a", 8192)
	c, err = net.Dial("unix", p.sockPath)
	require.NoError(t, err)
	_, err = fmt.Fprintf(c, "GET http://8.8.8.8/long?%s HTTP/1.1\r\nHost: 8.8.8.8\r\nConnection: close\r\n\r\n", longQuery)
	require.NoError(t, err)
	resp, err = http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	c.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "http-ok:/long", string(body))

	// Allowed HTTP CONNECT tunnel with a long header (>4 KiB bufio buffer).
	c, err = net.Dial("unix", p.sockPath)
	require.NoError(t, err)
	_, err = fmt.Fprintf(c, "CONNECT 8.8.8.8:443 HTTP/1.1\r\nHost: 8.8.8.8:443\r\nUser-Agent: %s\r\n\r\n",
		strings.Repeat("x", 8192))
	require.NoError(t, err)
	br = bufio.NewReader(c)
	statusLine, err = br.ReadString('\n')
	require.NoError(t, err)
	assert.Contains(t, statusLine, "200 Connection Established")
	c.Close()
}

func TestProxyHTTPBoundsAndBlocking(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqBody, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "http-ok:%s:%s", r.URL.Path, reqBody)
	}))
	defer srv.Close()

	p := newTestRedirectProxy(t, t.TempDir(), srv.Listener.Addr().String())

	// Oversized request lines and header blocks are rejected cleanly.
	var manyHeaders strings.Builder
	manyHeaders.WriteString("GET http://8.8.8.8/many HTTP/1.1\r\nHost: 8.8.8.8\r\n")
	for range maxHTTPProxyHeaders + 1 {
		manyHeaders.WriteString("X-H: 1\r\n")
	}
	manyHeaders.WriteString("\r\n")
	oversizedHeader := strings.Repeat("b", maxHTTPHeaderBytes+1)
	for _, oversized := range []string{
		fmt.Sprintf("GET http://8.8.8.8/%s HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\n", strings.Repeat("a", maxHTTPRequestLine+1)),
		fmt.Sprintf("GET http://8.8.8.8/hdr HTTP/1.1\r\nHost: 8.8.8.8\r\nX-Pad: %s\r\n\r\n", oversizedHeader),
		manyHeaders.String(),
		fmt.Sprintf("CONNECT 8.8.8.8:443 HTTP/1.1\r\nX-Pad: %s\r\n\r\n", oversizedHeader),
	} {
		c, err := net.Dial("unix", p.sockPath)
		require.NoError(t, err)
		_, _ = c.Write([]byte(oversized))
		data, _ := io.ReadAll(c)
		c.Close()
		assert.Empty(t, data)
	}

	// Plain HTTP POST with body passes headers and body cleanly through the forward proxy.
	c, err := net.Dial("unix", p.sockPath)
	require.NoError(t, err)
	postReq := "POST http://8.8.8.8/upload HTTP/1.1\r\n" +
		"Host: 8.8.8.8\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
	_, err = c.Write([]byte(postReq))
	require.NoError(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	c.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "http-ok:/upload:hello", string(body))

	// Blocked destinations must return 403 Forbidden for both GET and CONNECT.
	for _, req := range []string{
		"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"GET http://169.254.169.254/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
		"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
		"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n",
	} {
		c, err := net.Dial("unix", p.sockPath)
		require.NoError(t, err)
		_, err = c.Write([]byte(req))
		require.NoError(t, err)
		line, err := bufio.NewReader(c).ReadString('\n')
		c.Close()
		require.NoError(t, err)
		assert.Contains(t, line, "403 Forbidden", "request: %q", req)
	}
}

func TestWrapHTTPProxy(t *testing.T) {
	uid, gid := requireBwrap(t)
	baseDir, err := os.MkdirTemp("/tmp", "bwrap-httpproxy-*")
	require.NoError(t, err)
	defer os.RemoveAll(baseDir)
	require.NoError(t, os.Chmod(baseDir, 0755))

	workDir := filepath.Join(baseDir, "work")
	require.NoError(t, os.MkdirAll(workDir, 0755))
	require.NoError(t, os.Chown(workDir, int(uid), int(gid)))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "via-http-proxy")
	}))
	defer srv.Close()

	p := newTestRedirectProxy(t, baseDir, srv.Listener.Addr().String())
	require.NoError(t, os.Chown(p.sockPath, int(uid), int(gid)))

	// Allowed request flows through the sandbox loopback HTTP proxy bridge.
	okCmd := exec.Command("curl", "-fsS", "http://8.8.8.8/hello")
	okCmd.Dir = workDir
	require.NoError(t, Wrap(okCmd, withCustomHTTPProxy(p)))
	out, err := okCmd.CombinedOutput()
	require.NoError(t, err, "output: %s", out)
	assert.Equal(t, "via-http-proxy", strings.TrimSpace(string(out)))

	// Host loopback and metadata addresses are blocked (isolated netns + filtered proxy).
	blockedCmd := exec.Command("curl", "-fsS", srv.URL)
	blockedCmd.Dir = workDir
	require.NoError(t, Wrap(blockedCmd, withCustomHTTPProxy(p)))
	out, err = blockedCmd.CombinedOutput()
	require.Error(t, err, "expected host loopback to be blocked: %s", out)

	// Default WithHTTPProxy also rejects mutually exclusive options and runs cleanly.
	conflictCmd := exec.Command("true")
	conflictCmd.Dir = workDir
	assert.Error(t, Wrap(conflictCmd, WithNetworkProxy(), WithHTTPProxy()))

	metaCmd := exec.Command("curl", "-fsS", "http://169.254.169.254/")
	metaCmd.Dir = workDir
	require.NoError(t, Wrap(metaCmd, WithHTTPProxy()))
	defer Cleanup(metaCmd)
	out, err = metaCmd.CombinedOutput()
	require.Error(t, err, "expected link-local address to be blocked: %s", out)
}

func requireBwrap(t *testing.T) (uint32, uint32) {
	t.Helper()
	var err error
	if syscall.Getuid() != 0 {
		err = errors.New("requires root")
	} else {
		err = Available()
	}
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("bwrap tests must run on CI: %v", err)
		}
		t.Skipf("skipping bwrap test: %v", err)
	}
	uid, gid, err := SandboxUser()
	require.NoError(t, err)
	return uid, gid
}
