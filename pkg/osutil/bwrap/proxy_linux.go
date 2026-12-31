// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package bwrap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/syzkaller/pkg/log"
	"golang.org/x/sync/errgroup"
)

const (
	defaultHandshakeTimeout = 30 * time.Second
	dialTimeout             = 10 * time.Second
	defaultIdleTimeout      = 5 * time.Minute
	maxConnectLine          = 1024
	maxHTTPRequestLine      = 64 << 10
	maxHTTPHeaderBytes      = 64 << 10
	maxHTTPProxyHeaders     = 64
	maxConcurrentConns      = 256
	maxConnsPerSandbox      = 16

	// RFC 1928 Section 6 SOCKS5 reply codes.
	socks5ReplySucceeded         byte = 0x00
	socks5ReplyGeneralFailure    byte = 0x01
	socks5ReplyNotAllowed        byte = 0x02
	socks5ReplyNetworkUnreach    byte = 0x03
	socks5ReplyHostUnreachable   byte = 0x04
	socks5ReplyConnectionRefused byte = 0x05
)

var errProxyDisallowed = errors.New("disallowed proxy target")

var disallowedPrefixes = []netip.Prefix{
	// RFC 1122 "this host on this network".
	netip.MustParsePrefix("0.0.0.0/8"),
	// RFC 6598 shared address space (CGNAT).
	netip.MustParsePrefix("100.64.0.0/10"),
	// Azure WireServer / metadata endpoint.
	netip.MustParsePrefix("168.63.129.16/32"),
	// RFC 6890 IETF protocol assignments.
	netip.MustParsePrefix("192.0.0.0/24"),
	// RFC 5737 documentation (TEST-NET-1, TEST-NET-2, TEST-NET-3).
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	// RFC 7535 AS112-v4, RFC 7450 AMT, RFC 7534 Direct Delegation AS112.
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	// RFC 7526 deprecated 6to4 relay anycast.
	netip.MustParsePrefix("192.88.99.0/24"),
	// RFC 2544 benchmarking.
	netip.MustParsePrefix("198.18.0.0/15"),
	// GCP Restricted and Private Google Access VIPs (restricted/private.googleapis.com).
	netip.MustParsePrefix("199.36.153.4/30"),
	netip.MustParsePrefix("199.36.153.8/30"),
	// RFC 1112 reserved for future use.
	netip.MustParsePrefix("240.0.0.0/4"),
	// RFC 4291 deprecated IPv4-compatible IPv6 addresses.
	netip.MustParsePrefix("::/96"),
	// RFC 2765 SIIT IPv4-translated addresses.
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	// RFC 6052 / RFC 8215 NAT64 prefixes.
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	// RFC 6666 discard-only address block.
	netip.MustParsePrefix("100::/64"),
	// RFC 4380 Teredo tunneling.
	netip.MustParsePrefix("2001::/32"),
	// RFC 7723 / RFC 8155 PCP and TURN anycast.
	netip.MustParsePrefix("2001:1::1/128"),
	netip.MustParsePrefix("2001:1::2/128"),
	// RFC 5180 IPv6 benchmarking.
	netip.MustParsePrefix("2001:2::/48"),
	// RFC 7450 AMT, RFC 7535 AS112-v6.
	netip.MustParsePrefix("2001:3::/32"),
	netip.MustParsePrefix("2001:4:112::/48"),
	// RFC 4843 ORCHID, RFC 7343 ORCHIDv2, RFC 9374 Drone Remote ID.
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:30::/28"),
	// RFC 3849 / RFC 9637 IPv6 documentation.
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	// RFC 3056 6to4 tunneling.
	netip.MustParsePrefix("2002::/16"),
	// RFC 9602 Segment Routing (SRv6) SIDs.
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("2600:2d00:2:1000::/64"),
	netip.MustParsePrefix("2600:2d00:2:2000::/64"),
	// RFC 3879 deprecated IPv6 site-local unicast.
	netip.MustParsePrefix("fec0::/10"),
}

type proxy struct {
	dir              string
	sockPath         string
	scriptPath       string
	httpScriptPath   string
	ln               net.Listener
	ctx              context.Context
	cancel           context.CancelFunc
	done             chan struct{}
	handshakeTimeout time.Duration
	idleTimeout      time.Duration
	dial             func(ctx context.Context, hostPort string) (net.Conn, error)
	globalSem        chan struct{}
	nextSockID       atomic.Uint64
	subMu            sync.Mutex
	subClosers       map[uint64]func()
	subWG            sync.WaitGroup
}

func (p *proxy) handshakeTimeoutOrDefault() time.Duration {
	if p.handshakeTimeout > 0 {
		return p.handshakeTimeout
	}
	return defaultHandshakeTimeout
}

// startDefaultProxy starts a process-wide Unix-socket proxy owned by the sandbox user.
var startDefaultProxy = sync.OnceValues(func() (p *proxy, err error) {
	creds, err := lookupUser()
	if err != nil {
		return nil, err
	}
	// Always use /tmp rather than $TMPDIR: Unix socket paths are limited to 108 bytes,
	// and a custom $TMPDIR may be 0700 owned by root (untraversable by syzkaller).
	dir, err := os.MkdirTemp("/tmp", "syzkaller-proxy-*")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			if p != nil {
				_ = p.Close()
			}
			_ = os.RemoveAll(dir)
		}
	}()
	if err = os.Chmod(dir, 0755); err != nil {
		return nil, err
	}
	if p, err = newProxy(dir, dialProxy); err != nil {
		return nil, err
	}
	if err = os.Chown(p.sockPath, int(creds.uid), int(creds.gid)); err != nil {
		return nil, err
	}
	return p, nil
})

func newProxy(dir string, dial func(ctx context.Context, hostPort string) (net.Conn, error)) (_ *proxy, err error) {
	sockPath := filepath.Join(dir, "proxy.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			ln.Close()
		}
	}()
	if err = os.Chmod(sockPath, 0600); err != nil {
		return nil, err
	}
	// Keep git-proxy.sh alongside proxy.sock for the proxy's lifetime (process-wide, or
	// removed by Close in tests): Wrap only prepares *exec.Cmd, so bwrap --ro-bind-data
	// via cmd.ExtraFiles would leak parent FDs.
	scriptPath := filepath.Join(dir, "git-proxy.sh")
	// Use socat as the top-level process with a dual address (SYSTEM:...!!STDOUT,shut-close)
	// rather than a shell pipeline "(printf ...; exec cat) | exec socat ...", so that no stray
	// cat process outlives socat and keeps git's pipes open.
	// git >= 2.32 closes its write side right after sending the last protocol v2 fetch request
	// and only then reads the pack, so socat must keep forwarding proxy->git data after stdin
	// EOF: its default -t 0.5 would terminate the transfer 0.5s after git's half-close.
	// Conversely, STDOUT defaults to shut-none in socat, so shut-close is required to close
	// git's stdout immediately when the proxy closes the socket first (e.g., on rejection or
	// server EOF); git then fails/exits and closes socat's stdin so socat exits right away.
	// Stalled transfers are bounded by the proxy idle timeout and the git command timeout.
	script := fmt.Sprintf(`#!/bin/sh
sock="/run/.syz_proxy.sock"
if [ ! -S "$sock" ]; then
	sock=%q
fi
host="$1"
port="$2"
case "$host" in
	""|*[!A-Za-z0-9.:_\[\]-]*)
		exit 1
		;;
esac
case "$port" in
	""|*[!0-9]*)
		exit 1
		;;
esac
case "$host" in
	'['*']') ;;
	*:*) host="[$host]" ;;
esac
export SYZ_PROXY_HDR="CONNECT $host:$port"
# -t 86400 (1 day): socat defaults to -t 0.5, waiting only 0.5s after EOF on stdin before
# tearing down the socket. Git protocol v2 closes its write side right after sending the
# fetch request, so socat must keep proxy->git open to receive the pack. Actual timeouts
# are bounded by the proxy idle timeout (5m) and the git command timeout.
# STDOUT,shut-close: STDOUT defaults to shut-none; shut-close ensures socat closes git's
# stdout immediately on EOF from the proxy even while git's stdin is still open.
exec socat -t 86400 'SYSTEM:printenv SYZ_PROXY_HDR && exec cat!!STDOUT,shut-close' "UNIX-CONNECT:$sock"
`, sockPath)
	if err = os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		return nil, err
	}
	httpScriptPath := filepath.Join(dir, "http-proxy.sh")
	const httpScript = `#!/bin/sh
sock="/run/.syz_proxy.sock"
port="3128"
socat -t 86400 "TCP-LISTEN:$port,bind=127.0.0.1,reuseaddr,fork" "UNIX-CONNECT:$sock" </dev/null >/dev/null 2>&1 &
socat_pid=$!
ready=0
i=0
while [ "$i" -lt 250 ]; do
	if ! kill -0 "$socat_pid" 2>/dev/null; then
		echo "bwrap: http proxy bridge exited unexpectedly" >&2
		exit 1
	fi
	while read -r _ local _ state _; do
		if [ "$local" = "0100007F:0C38" ] || [ "$local" = "7F000001:0C38" ]; then
			if [ "$state" = "0A" ]; then
				ready=1
				break
			fi
		fi
	done < /proc/net/tcp
	if [ "$ready" = 1 ]; then
		break
	fi
	sleep 0.02
	i=$((i + 1))
done
if [ "$ready" != 1 ]; then
	echo "bwrap: timed out waiting for http proxy bridge" >&2
	exit 1
fi
exec "$@"
`
	if err = os.WriteFile(httpScriptPath, []byte(httpScript), 0755); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &proxy{
		dir:              dir,
		sockPath:         sockPath,
		scriptPath:       scriptPath,
		httpScriptPath:   httpScriptPath,
		ln:               ln,
		ctx:              ctx,
		cancel:           cancel,
		done:             make(chan struct{}),
		handshakeTimeout: defaultHandshakeTimeout,
		idleTimeout:      defaultIdleTimeout,
		dial:             dial,
		globalSem:        make(chan struct{}, maxConcurrentConns),
		subClosers:       make(map[uint64]func()),
	}
	go p.serve(ctx)
	return p, nil
}

// openSandboxSocket creates a dedicated Unix listener socket for a single sandbox
// invocation with its own per-sandbox concurrency cap so one sandbox cannot starve others.
func (p *proxy) openSandboxSocket(uid, gid uint32, limit int) (string, func(), error) {
	if limit <= 0 {
		limit = maxConnsPerSandbox
	}
	id := p.nextSockID.Add(1)
	sockPath := filepath.Join(p.dir, fmt.Sprintf("s-%d.sock", id))
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return "", nil, err
	}
	if err := os.Chmod(sockPath, 0600); err != nil {
		ln.Close()
		os.Remove(sockPath)
		return "", nil, err
	}
	if uid != 0 {
		if err := os.Chown(sockPath, int(uid), int(gid)); err != nil {
			ln.Close()
			os.Remove(sockPath)
			return "", nil, err
		}
	}
	subCtx, subCancel := context.WithCancel(p.ctx)
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			p.subMu.Lock()
			delete(p.subClosers, id)
			p.subMu.Unlock()
			subCancel()
			_ = ln.Close()
			_ = os.Remove(sockPath)
		})
	}
	p.subMu.Lock()
	if p.ctx.Err() != nil {
		p.subMu.Unlock()
		subCancel()
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return "", nil, p.ctx.Err()
	}
	p.subClosers[id] = cleanup
	p.subWG.Add(1)
	p.subMu.Unlock()

	go func() {
		defer p.subWG.Done()
		p.serveListener(subCtx, ln, limit)
	}()
	return sockPath, cleanup, nil
}

func (p *proxy) Close() error {
	p.cancel()
	p.subMu.Lock()
	closers := make([]func(), 0, len(p.subClosers))
	for _, fn := range p.subClosers {
		closers = append(closers, fn)
	}
	p.subMu.Unlock()
	for _, fn := range closers {
		fn()
	}
	err := p.ln.Close()
	<-p.done
	p.subWG.Wait()
	_ = os.Remove(p.scriptPath)
	_ = os.Remove(p.httpScriptPath)
	return err
}

func (p *proxy) serve(ctx context.Context) {
	defer close(p.done)
	p.serveListener(ctx, p.ln, maxConcurrentConns)
}

func (p *proxy) serveListener(ctx context.Context, ln net.Listener, limit int) {
	var eg errgroup.Group
	eg.SetLimit(limit)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				break
			}
			log.Logf(1, "bwrap proxy: accept failed: %v", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		eg.Go(func() error {
			select {
			case p.globalSem <- struct{}{}:
				defer func() { <-p.globalSem }()
			case <-ctx.Done():
				_ = conn.Close()
				return nil
			}
			p.handleConn(ctx, conn)
			return nil
		})
	}
	_ = eg.Wait()
}

func (p *proxy) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	stopClient := context.AfterFunc(ctx, func() {
		_ = client.Close()
	})
	defer stopClient()

	hsTimeout := p.handshakeTimeoutOrDefault()
	handshakeDeadline := time.Now().Add(hsTimeout)
	_ = client.SetDeadline(handshakeDeadline)
	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	isSocks5 := first[0] == 0x05
	isHTTPConnect := false
	var hostPort string
	if isSocks5 {
		if hostPort, err = readSocks5Request(client, br); err != nil {
			return
		}
	} else {
		line, err := readBoundedLine(br, maxHTTPRequestLine)
		if err != nil {
			return
		}
		fields := bytes.Fields(bytes.TrimRight(line, "\r\n"))
		switch {
		case len(fields) == 2 && bytes.Equal(fields[0], []byte("CONNECT")):
			if len(line) > maxConnectLine {
				return
			}
			hostPort = string(fields[1])
		case len(fields) == 3 && bytes.Equal(fields[0], []byte("CONNECT")) &&
			bytes.HasPrefix(fields[2], []byte("HTTP/1.")):
			if len(line) > maxConnectLine {
				return
			}
			isHTTPConnect = true
			hostPort = string(fields[1])
			if err := discardHTTPHeaders(br); err != nil {
				return
			}
		case len(fields) == 3 && bytes.HasPrefix(fields[2], []byte("HTTP/1.")):
			p.handleHTTPRequest(ctx, client, line, br, handshakeDeadline)
			return
		default:
			return
		}
	}
	dialCtx, cancel := context.WithDeadline(ctx, handshakeDeadline)
	targetConn, err := p.dial(dialCtx, hostPort)
	cancel()
	if err != nil {
		if errors.Is(err, errProxyDisallowed) {
			log.Logf(1, "bwrap proxy: blocked %q: %v", hostPort, err)
		} else {
			log.Logf(1, "bwrap proxy: dial %q failed: %v", hostPort, err)
		}
		if isSocks5 {
			// p.dial may have consumed all of handshakeDeadline; grant a fresh write
			// window so the SOCKS5 error reply is actually delivered to the client.
			_ = client.SetWriteDeadline(time.Now().Add(hsTimeout))
			_, _ = client.Write([]byte{0x05, socks5ReplyCode(err), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		} else if isHTTPConnect {
			_ = client.SetWriteDeadline(time.Now().Add(hsTimeout))
			_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		}
		return
	}
	log.Logf(1, "bwrap proxy: allowed %q", hostPort)
	defer targetConn.Close()
	stopTarget := context.AfterFunc(ctx, func() {
		_ = targetConn.Close()
	})
	defer stopTarget()

	if !writeTunnelHandshakeReply(client, isSocks5, isHTTPConnect, hsTimeout) {
		return
	}
	p.relayConn(client, targetConn, br)
}

func writeTunnelHandshakeReply(client net.Conn, isSocks5, isHTTPConnect bool, hsTimeout time.Duration) bool {
	if isSocks5 {
		_ = client.SetWriteDeadline(time.Now().Add(hsTimeout))
		_, err := client.Write([]byte{0x05, socks5ReplySucceeded, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return err == nil
	}
	if isHTTPConnect {
		_ = client.SetWriteDeadline(time.Now().Add(hsTimeout))
		_, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		return err == nil
	}
	return true
}

func (p *proxy) relayConn(client, targetConn net.Conn, br *bufio.Reader) {
	deadline := time.Now().Add(p.idleTimeout)
	_ = client.SetDeadline(time.Time{})
	_ = client.SetReadDeadline(deadline)
	_ = targetConn.SetReadDeadline(deadline)
	pipe := func(dst, src net.Conn, r io.Reader) {
		_, err := io.Copy(idleWriter{dst: dst, src: src, idle: p.idleTimeout}, r)
		if err == nil {
			// Forward a clean EOF as a half-close and keep the other direction running:
			// git >= 2.32 shuts down its write side after sending the last protocol v2
			// request and then reads the whole pack. The idle timeout still bounds how long
			// the remaining direction can stay open.
			if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
				return
			}
		}
		// Close both ends on errors/timeouts so a half-open peer cannot hold FDs open.
		_ = client.Close()
		_ = targetConn.Close()
	}
	var eg errgroup.Group
	eg.Go(func() error {
		pipe(targetConn, client, br)
		return nil
	})
	pipe(client, targetConn, targetConn)
	_ = eg.Wait()
}

func readBoundedLine(br *bufio.Reader, limit int) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("proxy line too long")
	}
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(out)+len(frag) > limit {
			return nil, errors.New("proxy line too long")
		}
		out = append(out, frag...)
		if err == nil {
			return out, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func discardHTTPHeaders(br *bufio.Reader) error {
	remaining := maxHTTPHeaderBytes
	for range maxHTTPProxyHeaders {
		line, err := readBoundedLine(br, remaining)
		if err != nil {
			return err
		}
		remaining -= len(line)
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return nil
		}
	}
	return errors.New("too many HTTP proxy headers")
}

func readHTTPHeaderBlock(br *bufio.Reader) ([]byte, error) {
	var hdrs bytes.Buffer
	remaining := maxHTTPHeaderBytes
	for range maxHTTPProxyHeaders {
		line, err := readBoundedLine(br, remaining)
		if err != nil {
			return nil, err
		}
		remaining -= len(line)
		hdrs.Write(line)
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return hdrs.Bytes(), nil
		}
	}
	return nil, errors.New("too many HTTP proxy headers")
}

func (p *proxy) handleHTTPRequest(ctx context.Context, client net.Conn, firstLine []byte,
	br *bufio.Reader, handshakeDeadline time.Time) {
	hdrBlock, err := readHTTPHeaderBlock(br)
	if err != nil {
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(io.MultiReader(
		bytes.NewReader(firstLine),
		bytes.NewReader(hdrBlock),
		br,
	)))
	if err != nil {
		return
	}
	defer req.Body.Close()
	if req.URL.Scheme != "http" || req.URL.Host == "" {
		_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		return
	}
	targetHostPort := req.URL.Host
	if req.URL.Port() == "" {
		targetHostPort = net.JoinHostPort(req.URL.Hostname(), "80")
	}
	req.RequestURI = ""
	req.Close = true
	for _, h := range []string{
		"Proxy-Connection", "Proxy-Authorization", "Connection",
		"Keep-Alive", "Upgrade", "TE", "Trailers",
	} {
		req.Header.Del(h)
	}
	reqCtx, cancel := context.WithDeadline(ctx, time.Now().Add(p.idleTimeout))
	defer cancel()
	req = req.WithContext(reqCtx)
	_ = client.SetDeadline(time.Now().Add(p.idleTimeout))
	tr := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			dCtx, dCancel := context.WithDeadline(dialCtx, handshakeDeadline)
			defer dCancel()
			return p.dial(dCtx, targetHostPort)
		},
		MaxResponseHeaderBytes: 1 << 20,
		DisableCompression:     true,
		DisableKeepAlives:      true,
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		log.Logf(1, "bwrap proxy: blocked HTTP %q: %v", targetHostPort, err)
		_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
		return
	}
	defer resp.Body.Close()
	log.Logf(1, "bwrap proxy: allowed HTTP %q", targetHostPort)
	_ = resp.Write(client)
}

type idleWriter struct {
	dst, src net.Conn
	idle     time.Duration
}

func (w idleWriter) Write(b []byte) (int, error) {
	deadline := time.Now().Add(w.idle)
	_ = w.dst.SetWriteDeadline(deadline)
	if len(b) > 0 {
		// Data was just read from src; refresh read deadlines before dst.Write blocks so the
		// opposite direction's Read cannot time out while this write is in progress.
		_ = w.dst.SetReadDeadline(deadline)
		_ = w.src.SetReadDeadline(deadline)
	}
	n, err := w.dst.Write(b)
	if n > 0 && err == nil {
		deadline = time.Now().Add(w.idle)
		_ = w.dst.SetReadDeadline(deadline)
		_ = w.src.SetReadDeadline(deadline)
	}
	return n, err
}

func readSocks5Request(w io.Writer, r io.Reader) (string, error) {
	readN := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		return buf, err
	}
	greet, err := readN(2)
	if err != nil || greet[0] != 0x05 {
		return "", fmt.Errorf("invalid socks5 greeting")
	}
	methods, err := readN(int(greet[1]))
	if err != nil {
		return "", err
	}
	if !slices.Contains(methods, 0x00) {
		_, _ = w.Write([]byte{0x05, 0xff})
		return "", fmt.Errorf("unsupported socks5 auth methods")
	}
	if _, err := w.Write([]byte{0x05, 0x00}); err != nil {
		return "", err
	}
	hdr, err := readN(4)
	if err != nil || hdr[0] != 0x05 || hdr[1] != 0x01 {
		return "", fmt.Errorf("unsupported socks5 command")
	}
	var host string
	switch hdr[3] {
	case 0x01, 0x04:
		ipLen := 4
		if hdr[3] == 0x04 {
			ipLen = 16
		}
		ip, err := readN(ipLen)
		if err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	case 0x03:
		n, err := readN(1)
		if err != nil {
			return "", err
		}
		domain, err := readN(int(n[0]))
		if err != nil {
			return "", err
		}
		host = string(domain)
	default:
		return "", fmt.Errorf("unsupported socks5 address type %d", hdr[3])
	}
	portBuf, err := readN(2)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf)))), nil
}

func checkProxyAddress(ctx context.Context, hostPort string) ([]net.IP, string, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, "", fmt.Errorf("%w %q: %w", errProxyDisallowed, hostPort, err)
	}
	if port, err := strconv.Atoi(portStr); err != nil || (port != 80 && port != 443 && port != 9418) {
		return nil, "", fmt.Errorf("%w: disallowed proxy port %q", errProxyDisallowed, portStr)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, "", fmt.Errorf("failed to resolve %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, "", fmt.Errorf("failed to resolve %q: %w", host, &net.DNSError{
			Err:        "no such host",
			Name:       host,
			IsNotFound: true,
		})
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if err := checkProxyIP(addr.IP); err != nil {
			return nil, "", err
		}
		ips = append(ips, addr.IP)
	}
	return ips, portStr, nil
}

func checkProxyIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("%w: invalid proxy IP %v", errProxyDisallowed, ip)
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: disallowed proxy IP %v", errProxyDisallowed, ip)
	}
	for _, prefix := range disallowedPrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("%w: disallowed proxy IP %v", errProxyDisallowed, ip)
		}
	}
	return nil
}

func socks5ReplyCode(err error) byte {
	switch {
	case errors.Is(err, errProxyDisallowed):
		return socks5ReplyNotAllowed
	case errors.Is(err, syscall.ECONNREFUSED):
		return socks5ReplyConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return socks5ReplyNetworkUnreach
	case errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.EHOSTDOWN),
		errors.Is(err, syscall.ETIMEDOUT),
		errors.Is(err, context.DeadlineExceeded):
		return socks5ReplyHostUnreachable
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return socks5ReplyHostUnreachable
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return socks5ReplyHostUnreachable
	}
	return socks5ReplyGeneralFailure
}

func dialProxy(ctx context.Context, hostPort string) (net.Conn, error) {
	ips, portStr, err := checkProxyAddress(ctx, hostPort)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), portStr))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
