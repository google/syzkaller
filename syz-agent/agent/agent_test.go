// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestServer(t *testing.T, handler func(method string) (any, error),
	execute func(context.Context, *dashapi.AIJobPollResp) (map[string]any, error)) *Server {
	t.Helper()
	dash, err := dashapi.NewCustom("agent-client", "http://dashboard.test", "secret-key",
		http.NewRequest, func(r *http.Request) (*http.Response, error) {
			respPayload, err := handler(r.FormValue("method"))
			if err != nil {
				return nil, err
			}
			var body []byte
			if respPayload != nil {
				if body, err = json.Marshal(respPayload); err != nil {
					return nil, err
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     http.StatusText(http.StatusOK),
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		}, nil, nil)
	require.NoError(t, err)
	return &Server{
		name:            "agent-1",
		cfg:             &Config{},
		dash:            dash,
		overQuotaModels: make(map[string]time.Time),
		execute:         execute,
	}
}

func runPollLoop(t *testing.T, s *Server) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.pollLoop(ctx)
	}()
	return cancel, done
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pollLoop did not exit promptly after context cancellation")
	}
}

func TestPollLoopCancelledDuringJob(t *testing.T) {
	// Run repeatedly to ensure the zero-delay poll path cannot race with ctx cancellation.
	for range 50 {
		var pollCalls, doneCalls atomic.Int32
		started := make(chan struct{})
		s := newTestServer(t, func(method string) (any, error) {
			switch method {
			case "ai_job_poll":
				pollCalls.Add(1)
				return &dashapi.AIJobPollResp{ID: "job-1", Workflow: "repro-c"}, nil
			case "ai_job_done":
				doneCalls.Add(1)
			}
			return nil, nil
		}, func(ctx context.Context, req *dashapi.AIJobPollResp) (map[string]any, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})

		cancel, done := runPollLoop(t, s)
		<-started
		cancel()
		waitDone(t, done)

		assert.Equal(t, int32(1), pollCalls.Load())
		assert.Equal(t, int32(0), doneCalls.Load())
	}
}

func TestPollLoopRepollAndIdleCancel(t *testing.T) {
	var pollCalls, doneCalls atomic.Int32
	idle := make(chan struct{}, 1)
	s := newTestServer(t, func(method string) (any, error) {
		switch method {
		case "ai_job_poll":
			if pollCalls.Add(1) <= 2 {
				return &dashapi.AIJobPollResp{ID: "job", Workflow: "repro-c"}, nil
			}
			select {
			case idle <- struct{}{}:
			default:
			}
			return &dashapi.AIJobPollResp{}, nil
		case "ai_job_done":
			doneCalls.Add(1)
		}
		return nil, nil
	}, func(ctx context.Context, req *dashapi.AIJobPollResp) (map[string]any, error) {
		return map[string]any{"ok": true}, nil
	})

	cancel, done := runPollLoop(t, s)
	defer cancel()
	select {
	case <-idle:
	case <-time.After(2 * time.Second):
		t.Fatal("pollLoop did not immediately repoll after completing jobs")
	}
	cancel()
	waitDone(t, done)

	assert.Equal(t, int32(3), pollCalls.Load())
	assert.Equal(t, int32(2), doneCalls.Load())
}
