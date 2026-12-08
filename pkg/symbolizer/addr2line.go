// Copyright 2016 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TODO: strip " (discriminator N)", "constprop", "isra" from function names.

package symbolizer

import (
	"bufio"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
)

const defaultAddr2LineTimeout = 30 * time.Second

type addr2Line struct {
	target   *targets.Target
	subprocs map[string]*subprocess
	interner Interner
	timeout  time.Duration
}

type subprocess struct {
	cmd     *exec.Cmd
	stdin   io.Closer
	stdout  io.Closer
	input   *bufio.Writer
	scanner *bufio.Scanner
}

func (s *addr2Line) Symbolize(bin string, pcs ...uint64) ([]Frame, error) {
	sub, err := s.getSubprocess(bin)
	if err != nil {
		return nil, err
	}
	timeout := s.timeout
	if timeout <= 0 {
		timeout = defaultAddr2LineTimeout
	}
	frames, err := symbolizeWithTimeout(&s.interner, sub.input, sub.scanner, pcs, timeout, func() {
		s.closeSubprocess(bin)
	})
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
	sub.stdin.Close()
	sub.stdout.Close()
	sub.cmd.Process.Kill()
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
	cmd := osutil.Command(addr2line, "-afi", "-e", absBin)
	if err := osutil.Sandbox(cmd,
		osutil.SandboxMountRO(append(s.target.ToolchainDirs(), absBin)...)); err != nil {
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		return nil, err
	}
	sub := &subprocess{
		cmd:     cmd,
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

func symbolizeWithTimeout(interner *Interner, input *bufio.Writer, scanner *bufio.Scanner,
	pcs []uint64, timeout time.Duration, onTimeout func()) ([]Frame, error) {
	var frames []Frame
	done := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			done <- err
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
		// We read out result for this PC at the end of the function.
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

	select {
	case err := <-writeErr:
		if err != nil {
			if onTimeout != nil {
				onTimeout()
				<-done
			}
			return nil, err
		}
	case <-timeoutCh:
		if onTimeout != nil {
			onTimeout()
			<-writeErr
			<-done
		}
		return nil, fmt.Errorf("addr2line timed out after %v", timeout)
	}

	select {
	case err := <-done:
		if err != nil {
			return nil, err
		}
		return frames, nil
	case <-timeoutCh:
		if onTimeout != nil {
			onTimeout()
			<-done
		}
		return nil, fmt.Errorf("addr2line timed out after %v", timeout)
	}
}

func parse(interner *Interner, s *bufio.Scanner) ([]Frame, error) {
	pc, err := strconv.ParseUint(s.Text(), 0, 64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse pc '%v' in addr2line output: %w", s.Text(), err)
	}
	var frames []Frame
	for s.Scan() {
		ln := s.Text()
		if len(ln) >= 3 && ln[0] == '0' && ln[1] == 'x' {
			break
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
