// Copyright 2016 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TODO: strip " (discriminator N)", "constprop", "isra" from function names.

package symbolizer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
)

const (
	addr2LineTimeout = 2 * time.Minute // inactivity timeout waiting for addr2line progress
	maxFramesPerPC   = 1024            // cap inline frames per PC against cyclic DWARF
)

type addr2Line struct {
	target   *targets.Target
	subprocs map[string]*subprocess
	interner Interner
}

type subprocess struct {
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	stdin   io.Closer
	stdout  io.Closer
	input   *bufio.Writer
	scanner *bufio.Scanner
}

func (sub *subprocess) abort() {
	sub.cancel()
	if sub.cmd.Process != nil {
		sub.cmd.Process.Kill()
	}
	sub.stdin.Close()
	sub.stdout.Close()
}

func (s *addr2Line) Symbolize(bin string, pcs ...uint64) ([]Frame, error) {
	sub, err := s.getSubprocess(bin)
	if err != nil {
		return nil, err
	}
	frames, err := symbolizeWithTimeout(&s.interner, sub.input, sub.scanner, pcs, addr2LineTimeout, sub.abort)
	if err != nil {
		s.closeSubprocess(bin)
		return nil, err
	}
	return frames, nil
}

func (s *addr2Line) closeSubprocess(bin string) {
	sub := s.subprocs[bin]
	if sub == nil {
		return
	}
	delete(s.subprocs, bin)
	sub.abort()
	sub.cmd.Wait()
}

func (s *addr2Line) Close() {
	for bin := range s.subprocs {
		s.closeSubprocess(bin)
	}
}

func (s *addr2Line) getSubprocess(bin string) (*subprocess, error) {
	if sub := s.subprocs[bin]; sub != nil {
		return sub, nil
	}
	addr2line, err := s.target.Addr2Line()
	if err != nil {
		return nil, err
	}
	// The sandbox does not preserve the working directory and binds symlink-resolved paths.
	absBin, err := filepath.Abs(bin)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(absBin); err == nil {
		absBin = resolved
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := osutil.CommandContext(ctx, addr2line, "-afi", "-e", absBin)
	if err := osutil.Sandbox(cmd,
		osutil.SandboxMountRO(append(s.target.ToolchainDirs(), absBin)...)); err != nil {
		cancel()
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		stdin.Close()
		stdout.Close()
		return nil, err
	}
	sub := &subprocess{
		cmd:     cmd,
		cancel:  cancel,
		stdin:   stdin,
		stdout:  stdout,
		input:   bufio.NewWriter(stdin),
		scanner: bufio.NewScanner(stdout),
	}
	if s.subprocs == nil {
		s.subprocs = make(map[string]*subprocess)
	}
	s.subprocs[bin] = sub
	return sub, nil
}

func symbolize(interner *Interner, input *bufio.Writer, scanner *bufio.Scanner, pcs []uint64) ([]Frame, error) {
	return symbolizeWithTimeout(interner, input, scanner, pcs, 0, nil)
}

// symbolizeWithTimeout sends pcs to addr2line and parses the resulting frames.
// If abort is non-nil, it is called on timeout or I/O error and must unblock
// pending reads/writes on scanner and input.
func symbolizeWithTimeout(interner *Interner, input *bufio.Writer, scanner *bufio.Scanner,
	pcs []uint64, timeout time.Duration, abort func()) ([]Frame, error) {
	var frames []Frame
	var progress atomic.Int64
	readErr := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			readErr <- err
		}()
		if !scanner.Scan() {
			if err = scanner.Err(); err == nil {
				err = io.EOF
			}
			return
		}
		for range pcs {
			var frames1 []Frame
			frames1, err = parse(interner, scanner)
			if err != nil {
				return
			}
			frames = append(frames, frames1...)
			progress.Add(1)
		}
		for range 2 {
			scanner.Scan()
		}
	}()

	writeErr := make(chan error, 1)
	go func() {
		for _, pc := range pcs {
			if _, err := fmt.Fprintf(input, "0x%x\n", pc); err != nil {
				writeErr <- err
				return
			}
		}
		// Write an invalid PC so that parse doesn't block reading input.
		// The reader goroutine drains the result for this PC.
		if _, err := fmt.Fprintf(input, "0xffffffffffffffff\n"); err != nil {
			writeErr <- err
			return
		}
		writeErr <- input.Flush()
	}()

	var timer *time.Timer
	var timeoutCh <-chan time.Time
	if timeout > 0 {
		timer = time.NewTimer(timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}

	var lastProgress int64
	writeCh, readCh := writeErr, readErr
	drain := func() {
		if abort == nil {
			return
		}
		abort()
		if writeCh != nil {
			<-writeCh
		}
		if readCh != nil {
			<-readCh
		}
	}
	for writeCh != nil || readCh != nil {
		select {
		case err := <-writeCh:
			writeCh = nil
			if err != nil {
				drain()
				return nil, err
			}
		case err := <-readCh:
			readCh = nil
			if err != nil {
				drain()
				return nil, err
			}
		case <-timeoutCh:
			if cur := progress.Load(); cur != lastProgress {
				lastProgress = cur
				timer.Reset(timeout)
				continue
			}
			drain()
			return nil, fmt.Errorf("addr2line timed out after %v", timeout)
		}
	}
	return frames, nil
}

func parse(interner *Interner, s *bufio.Scanner) ([]Frame, error) {
	pc, err := strconv.ParseUint(s.Text(), 0, 64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse pc '%v' in addr2line output: %w", s.Text(), err)
	}
	var frames []Frame
	entries := 0
	for s.Scan() {
		ln := s.Text()
		if len(ln) >= 3 && ln[0] == '0' && ln[1] == 'x' {
			break
		}
		entries++
		if entries > maxFramesPerPC {
			return nil, fmt.Errorf("addr2line returned too many frames (>%d) for pc 0x%x", maxFramesPerPC, pc)
		}
		fn := ln
		if !s.Scan() {
			err := s.Err()
			if err == nil {
				err = io.EOF
			}
			return nil, fmt.Errorf("failed to read file:line from addr2line: %w", err)
		}
		ln = s.Text()
		colon := strings.LastIndexByte(ln, ':')
		if colon == -1 {
			return nil, fmt.Errorf("failed to parse file:line in addr2line output: %v", ln)
		}
		lineEnd := colon + 1
		for lineEnd < len(ln) && ln[lineEnd] >= '0' && ln[lineEnd] <= '9' {
			lineEnd++
		}
		file := ln[:colon]
		line, err := strconv.Atoi(ln[colon+1 : lineEnd])
		if err != nil || fn == "" || fn == "??" || file == "" || file == "??" || line < 0 {
			continue
		}
		if line == 0 {
			line = -1
		}
		frames = append(frames, Frame{
			PC:     pc,
			Func:   interner.Do(fn),
			File:   interner.Do(file),
			Line:   line,
			Inline: true,
		})
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(frames) != 0 {
		frames[len(frames)-1].Inline = false
	}
	return frames, nil
}
