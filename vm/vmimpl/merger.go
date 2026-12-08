// Copyright 2016 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vmimpl

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"sync"

	"golang.org/x/sync/errgroup"
)

type OutputType int

const (
	OutputConsole OutputType = iota
	OutputStdout
	OutputStderr
)

type Chunk struct {
	Data []byte
	Type OutputType
}

type decoderState struct {
	done chan struct{} // Closed when the decoder exits.
	err  error
}

type OutputMerger struct {
	Output     chan Chunk
	decoderErr map[string]*decoderState
	teeMu      sync.Mutex
	tee        io.Writer
	wg         sync.WaitGroup
}

type MergerError struct {
	Name string
	R    io.ReadCloser
	Err  error
}

func (err MergerError) Error() string {
	return fmt.Sprintf("failed to read from %v: %v", err.Name, err.Err)
}

func NewOutputMerger(tee io.Writer) *OutputMerger {
	return &OutputMerger{
		Output:     make(chan Chunk, 1000),
		decoderErr: map[string]*decoderState{},
		tee:        tee,
	}
}

func (merger *OutputMerger) Wait() {
	merger.wg.Wait()
	close(merger.Output)
}

// Errors returns a channel that will receive errors from the curretly active decoderErr.
func (merger *OutputMerger) Errors(ctx context.Context) <-chan error {
	eg, egCtx := errgroup.WithContext(ctx)
	for _, decoder := range merger.decoderErr {
		eg.Go(func() error {
			select {
			case <-egCtx.Done():
				return nil
			case <-decoder.done:
				return decoder.err
			}
		})
	}
	ret := make(chan error, 1)
	go func() {
		err := eg.Wait()
		if err != nil {
			ret <- err
		}
		close(ret)
	}()
	return ret
}

func (merger *OutputMerger) Add(name string, typ OutputType, r io.ReadCloser) {
	merger.AddDecoder(name, typ, r, nil)
}

func (merger *OutputMerger) AddDecoder(name string, typ OutputType, r io.ReadCloser,
	decoder func(data []byte) (start, size int, decoded []byte)) {
	state := &decoderState{
		done: make(chan struct{}),
	}
	merger.decoderErr[name] = state
	merger.wg.Go(func() {
		defer close(state.done)
		err := merger.runDecoder(typ, r, decoder)
		state.err = MergerError{name, r, err}
	})
}

const (
	maxMergerLineLen  = 64 << 10 // 64 KiB cap on a single buffered line without newline
	maxMergerProtoLen = 1 << 20  // 1 MiB cap on unparsed decoder buffer
)

func (merger *OutputMerger) writeTee(out []byte) {
	if merger.tee != nil && len(out) > 0 {
		merger.teeMu.Lock()
		merger.tee.Write(out)
		merger.teeMu.Unlock()
	}
}

func (merger *OutputMerger) decodeChunk(typ OutputType, proto, chunk []byte,
	decoder func(data []byte) (start, size int, decoded []byte)) []byte {
	if decoder == nil {
		return proto
	}
	proto = append(proto, chunk...)
	start, size, decoded := decoder(proto)
	proto = proto[start+size:]
	if len(proto) > maxMergerProtoLen {
		copy(proto, proto[len(proto)-maxMergerProtoLen:])
		proto = proto[:maxMergerProtoLen]
	}
	if len(decoded) != 0 {
		merger.Output <- Chunk{decoded, typ} // note: this can block
	}
	return proto
}

func (merger *OutputMerger) appendPending(typ OutputType, pending []byte, teed int, chunk []byte) ([]byte, int) {
	pending = append(pending, chunk...)
	if pos := bytes.LastIndexByte(pending, '\n'); pos != -1 {
		out := pending[:pos+1]
		if len(out) > teed {
			merger.writeTee(out[teed:])
			teed = len(out)
		}
		select {
		case merger.Output <- Chunk{slices.Clone(out), typ}:
			r := copy(pending, pending[pos+1:])
			pending = pending[:r]
			teed = 0
		default:
			if len(pending) >= maxMergerLineLen {
				r := copy(pending, pending[pos+1:])
				pending = pending[:r]
				teed = 0
			}
		}
	}
	if len(pending) >= maxMergerLineLen {
		if len(pending) > teed {
			merger.writeTee(pending[teed:])
		}
		select {
		case merger.Output <- Chunk{slices.Clone(pending), typ}:
		default:
		}
		pending = pending[:0]
		teed = 0
	}
	return pending, teed
}

func (merger *OutputMerger) runDecoder(typ OutputType, r io.ReadCloser,
	decoder func(data []byte) (start, size int, decoded []byte)) error {
	var pending []byte
	var teed int // number of leading bytes in pending already written to merger.tee
	var proto []byte
	var buf [4 << 10]byte
	for {
		n, err := r.Read(buf[:])
		if n != 0 {
			proto = merger.decodeChunk(typ, proto, buf[:n], decoder)
			pending, teed = merger.appendPending(typ, pending, teed, buf[:n])
		}
		if err != nil {
			if len(pending) != 0 {
				if pending[len(pending)-1] != '\n' {
					pending = append(pending, '\n')
				}
				if len(pending) > teed {
					merger.writeTee(pending[teed:])
				}
				select {
				case merger.Output <- Chunk{pending, typ}:
				default:
				}
			}
			r.Close()
			return err
		}
	}
}
