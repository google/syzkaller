// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/hubapi"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/syz-hub/state"
)

const (
	maxCompressedBodySize = 64 << 20
	maxDecodedBodySize    = 256 << 20
	minGzipResponseSize   = 512
	bodyReadTimeout       = 10 * time.Minute
	encodingGzip          = "gzip"
	errInternalServer     = "internal server error"
)

var (
	gzipWriterPool = sync.Pool{
		New: func() any {
			return gzip.NewWriter(io.Discard)
		},
	}
	gzipReaderPool sync.Pool
)

func (hub *Hub) apiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+hubapi.PathConnect, hub.httpConnect)
	mux.HandleFunc("POST "+hubapi.PathSync, hub.httpSync)
	return mux
}

func (hub *Hub) httpConnect(w http.ResponseWriter, r *http.Request) {
	name, ok := hub.authenticateRequest(w, r)
	if !ok {
		return
	}
	if hub.connectSem != nil {
		select {
		case hub.connectSem <- struct{}{}:
			defer func() { <-hub.connectSem }()
		case <-r.Context().Done():
			return
		}
	}
	var req hubapi.ConnectReq
	if !decodeAPIRequest(w, r, &req, maxCompressedBodySize, maxDecodedBodySize) {
		return
	}
	if err := hub.connect(name, &req); err != nil {
		http.Error(w, errInternalServer, http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, r, struct{}{})
}

func (hub *Hub) httpSync(w http.ResponseWriter, r *http.Request) {
	name, ok := hub.authenticateRequest(w, r)
	if !ok {
		return
	}
	var req hubapi.SyncReq
	if !decodeAPIRequest(w, r, &req, maxCompressedBodySize, maxDecodedBodySize) {
		return
	}
	resp, err := hub.sync(name, &req)
	if err != nil {
		if errors.Is(err, state.ErrUnconnected) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, errInternalServer, http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, r, resp)
}

func (hub *Hub) authenticateRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	token, ok := parseBearerToken(r.Header.Get("Authorization"))
	if !ok {
		closeAndError(w, "unauthorized", http.StatusUnauthorized)
		return "", false
	}
	name, err := hub.checkManager(r.Header.Get(hubapi.HeaderClient), token, r.Header.Get(hubapi.HeaderManager))
	if err != nil {
		closeAndError(w, err.Error(), http.StatusUnauthorized)
		return "", false
	}
	return name, true
}

func decodeAPIRequest(w http.ResponseWriter, r *http.Request, dst any, maxCompressed, maxDecoded int64) bool {
	// Extend read deadline now that the request is authenticated.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyReadTimeout))
	r.Body = http.MaxBytesReader(w, r.Body, maxCompressed)

	encoding, ok := parseContentEncoding(r.Header.Values("Content-Encoding"))
	if !ok {
		http.Error(w, "unsupported Content-Encoding", http.StatusUnsupportedMediaType)
		return false
	}
	reader := io.Reader(r.Body)
	if encoding == encodingGzip {
		gz, err := getGzipReader(r.Body)
		if err != nil {
			writeBodyReadError(w, "invalid gzip body", err)
			return false
		}
		defer putGzipReader(gz)
		reader = gz
	}

	data, err := io.ReadAll(io.LimitReader(reader, maxDecoded+1))
	if err != nil {
		writeBodyReadError(w, "failed to read request body", err)
		return false
	}
	if int64(len(data)) > maxDecoded {
		closeAndError(w, "request body too large", http.StatusRequestEntityTooLarge)
		return false
	}
	if err := json.Unmarshal(data, dst); err != nil {
		http.Error(w, fmt.Sprintf("invalid JSON body: %v", err), http.StatusBadRequest)
		return false
	}
	return true
}

func parseContentEncoding(values []string) (string, bool) {
	var encoding string
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			part = strings.ToLower(strings.TrimSpace(part))
			if part == "" {
				continue
			}
			if encoding != "" {
				return "", false
			}
			encoding = part
		}
	}
	if encoding != "" && encoding != encodingGzip {
		return "", false
	}
	return encoding, true
}

func getGzipReader(r io.Reader) (*gzip.Reader, error) {
	if pooled := gzipReaderPool.Get(); pooled != nil {
		gz := pooled.(*gzip.Reader)
		if err := gz.Reset(r); err != nil {
			gzipReaderPool.Put(gz)
			return nil, err
		}
		return gz, nil
	}
	return gzip.NewReader(r)
}

func putGzipReader(gz *gzip.Reader) {
	_ = gz.Close()
	gzipReaderPool.Put(gz)
}

func closeAndError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	http.Error(w, msg, code)
}

func writeBodyReadError(w http.ResponseWriter, msg string, err error) {
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		closeAndError(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, fmt.Sprintf("%s: %v", msg, err), http.StatusBadRequest)
}

func writeJSONResponse(w http.ResponseWriter, r *http.Request, resp any) {
	payload, err := json.Marshal(resp)
	if err != nil {
		log.Logf(0, "failed to marshal response: %v", err)
		http.Error(w, errInternalServer, http.StatusInternalServerError)
		return
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if len(payload) >= minGzipResponseSize && acceptsGzip(r) {
		var buf bytes.Buffer
		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(&buf)
		_, writeErr := gz.Write(payload)
		closeErr := gz.Close()
		gz.Reset(io.Discard)
		gzipWriterPool.Put(gz)
		if writeErr != nil || closeErr != nil {
			log.Logf(0, "failed to compress response: %v / %v", writeErr, closeErr)
			http.Error(w, errInternalServer, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Encoding", encodingGzip)
		payload = buf.Bytes()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	if _, err := w.Write(payload); err != nil && !errors.Is(err, context.Canceled) {
		log.Logf(0, "failed to write HTTP response: %v", err)
	}
}

func acceptsGzip(r *http.Request) bool {
	for _, header := range r.Header.Values("Accept-Encoding") {
		for item := range strings.SplitSeq(header, ",") {
			coding, params, _ := strings.Cut(item, ";")
			if !strings.EqualFold(strings.TrimSpace(coding), encodingGzip) {
				continue
			}
			allowed := true
			for param := range strings.SplitSeq(params, ";") {
				k, v, ok := strings.Cut(param, "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q == 0 {
						allowed = false
					}
				}
			}
			if allowed {
				return true
			}
		}
	}
	return false
}

func parseBearerToken(header string) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	return token, true
}
