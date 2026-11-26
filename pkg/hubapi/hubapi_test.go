// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package hubapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClientValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		client    string
		addr      string
		forbidden []string
	}{
		{name: "empty_client", client: "", addr: "https://hub.example.com"},
		{name: "empty_addr", client: "mgr", addr: ""},
		{name: "missing_scheme", client: "mgr", addr: "1.2.3.4:50001"},
		{
			name:      "unsupported_scheme",
			client:    "mgr",
			addr:      "ftp://user:supersecret@hub.example.com",
			forbidden: []string{"user", "supersecret"},
		},
		{name: "missing_host", client: "mgr", addr: "https://"},
		{name: "empty_host_with_port", client: "mgr", addr: "https://:8080"},
		{
			name:      "userinfo_in_url",
			client:    "mgr",
			addr:      "https://user:supersecret@hub.example.com",
			forbidden: []string{"user", "supersecret"},
		},
		{
			name:      "query_in_url",
			client:    "mgr",
			addr:      "https://hub.example.com?token=supersecret",
			forbidden: []string{"supersecret"},
		},
		{name: "trailing_question_mark", client: "mgr", addr: "https://hub.example.com?"},
		{
			name:      "fragment_in_url",
			client:    "mgr",
			addr:      "https://hub.example.com#supersecret",
			forbidden: []string{"supersecret"},
		},
		{name: "bare_fragment", client: "mgr", addr: "https://hub.example.com#"},
		{name: "bare_fragment_with_path", client: "mgr", addr: "https://hub.example.com/prefix#"},
		{
			name:      "invalid_url_syntax",
			client:    "mgr",
			addr:      "https://user:supersecret@hub.example.com/\x7f",
			forbidden: []string{"user", "supersecret"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewClient(tc.client, tc.addr, "secret")
			require.Error(t, err)
			for _, secret := range tc.forbidden {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func TestClientRoundTrip(t *testing.T) {
	t.Parallel()
	var gotConnect ConnectReq
	var gotConnectRaw map[string]any
	var gotConnectClient, gotConnectManager string
	var gotConnectHasManagerHeader bool
	var gotSync SyncReq
	var gotSyncRaw map[string]any
	var gotSyncClient, gotSyncManager string
	wantResp := SyncResp{
		Inputs: []Input{{Domain: "linux/upstream", Prog: []byte("open(0x0)\n")}},
		Repros: [][]byte{[]byte("close(0x0)\n")},
		More:   7,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.Equal(t, "gzip", r.Header.Get("Content-Encoding"))
		switch r.URL.Path {
		case "/redirect/api/connect":
			http.Redirect(w, r, "/prefix/api/connect", http.StatusTemporaryRedirect)
			return
		case "/empty-err/api/connect":
			w.WriteHeader(http.StatusUnauthorized)
			return
		case "/no-content/api/connect":
			w.WriteHeader(http.StatusNoContent)
			return
		case "/html/api/connect":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>proxy</html>"))
			return
		case "/bad-json/api/sync":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{invalid"))
			return
		case "/trailing-garbage/api/sync":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"more":1}TRAILING`))
			return
		case "/corrupt-gzip/api/sync":
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			if err := json.NewEncoder(gz).Encode(&wantResp); err != nil {
				t.Error(err)
				return
			}
			if err := gz.Close(); err != nil {
				t.Error(err)
				return
			}
			raw := buf.Bytes()
			raw[len(raw)-5] ^= 0xff // Corrupt gzip CRC32 trailer.
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}
		if r.Header.Get("Authorization") != "Bearer secret-key" {
			http.Error(w, "unauthorized manager", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/prefix/api/connect":
			gotConnectClient = r.Header.Get("X-Syz-Client")
			_, gotConnectHasManagerHeader = r.Header[http.CanonicalHeaderKey("X-Syz-Manager")]
			gotConnectManager = r.Header.Get("X-Syz-Manager")
			gotConnectRaw = decodeGzipJSON(t, r, &gotConnect)
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write([]byte("{}")); err != nil {
				t.Error(err)
			}
		case "/prefix/api/sync":
			gotSyncClient = r.Header.Get("X-Syz-Client")
			gotSyncManager = r.Header.Get("X-Syz-Manager")
			gotSyncRaw = decodeGzipJSON(t, r, &gotSync)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			if err := json.NewEncoder(gz).Encode(&wantResp); err != nil {
				t.Error(err)
				return
			}
			if err := gz.Close(); err != nil {
				t.Error(err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client, err := NewClient("client1", srv.URL+"/prefix/", "secret-key")
	require.NoError(t, err)

	connectReq := &ConnectReq{
		Manager: "client1-kasan",
		HTTP:    "http://manager:8080",
		Domain:  "linux/kasan",
		Fresh:   true,
		Calls:   []string{"open", "read"},
		Corpus:  [][]byte{[]byte("read(0x0)\n")},
	}
	require.NoError(t, client.Connect(t.Context(), connectReq))
	assert.Equal(t, "client1", gotConnectClient)
	assert.True(t, gotConnectHasManagerHeader)
	assert.Equal(t, "client1-kasan", gotConnectManager)
	wantConnect := *connectReq
	wantConnect.Manager = ""
	assert.Equal(t, wantConnect, gotConnect)
	assert.Equal(t, map[string]any{
		"http":   "http://manager:8080",
		"domain": "linux/kasan",
		"fresh":  true,
		"calls":  []any{"open", "read"},
		"corpus": []any{base64.StdEncoding.EncodeToString([]byte("read(0x0)\n"))},
	}, gotConnectRaw)

	// Empty Manager omits X-Syz-Manager header.
	require.NoError(t, client.Connect(t.Context(), &ConnectReq{}))
	assert.False(t, gotConnectHasManagerHeader)

	syncReq := &SyncReq{
		Manager:    "client1-kasan",
		NeedRepros: true,
		Repros:     [][]byte{[]byte("open(0x2)\n")},
	}
	gotResp, err := client.Sync(t.Context(), syncReq)
	require.NoError(t, err)
	assert.Equal(t, "client1", gotSyncClient)
	assert.Equal(t, "client1-kasan", gotSyncManager)
	wantSync := *syncReq
	wantSync.Manager = ""
	assert.Equal(t, wantSync, gotSync)
	assert.Equal(t, map[string]any{
		"need_repros": true,
		"repros":      []any{base64.StdEncoding.EncodeToString([]byte("open(0x2)\n"))},
	}, gotSyncRaw)
	assert.Equal(t, &wantResp, gotResp)

	require.Error(t, client.Connect(t.Context(), nil))
	_, err = client.Sync(t.Context(), nil)
	require.Error(t, err)

	badClient, err := NewClient("client1", srv.URL+"/prefix", "wrong-key")
	require.NoError(t, err)
	err = badClient.Connect(t.Context(), &ConnectReq{Manager: "client1"})
	require.ErrorContains(t, err, "401 Unauthorized: unauthorized manager")

	emptyErrClient, err := NewClient("client1", srv.URL+"/empty-err", "secret-key")
	require.NoError(t, err)
	err = emptyErrClient.Connect(t.Context(), &ConnectReq{Manager: "client1"})
	require.ErrorContains(t, err, "401 Unauthorized")
	assert.NotContains(t, err.Error(), "401 Unauthorized:")

	noContentClient, err := NewClient("client1", srv.URL+"/no-content", "secret-key")
	require.NoError(t, err)
	err = noContentClient.Connect(t.Context(), &ConnectReq{Manager: "client1"})
	require.ErrorContains(t, err, "204 No Content")

	htmlClient, err := NewClient("client1", srv.URL+"/html", "secret-key")
	require.NoError(t, err)
	err = htmlClient.Connect(t.Context(), &ConnectReq{Manager: "client1"})
	require.ErrorContains(t, err, "unexpected response content-type")

	badJSONClient, err := NewClient("client1", srv.URL+"/bad-json", "secret-key")
	require.NoError(t, err)
	_, err = badJSONClient.Sync(t.Context(), &SyncReq{Manager: "client1"})
	require.ErrorContains(t, err, "unmarshal response")

	trailingClient, err := NewClient("client1", srv.URL+"/trailing-garbage", "secret-key")
	require.NoError(t, err)
	_, err = trailingClient.Sync(t.Context(), &SyncReq{Manager: "client1"})
	require.ErrorContains(t, err, "unmarshal response")

	corruptGzipClient, err := NewClient("client1", srv.URL+"/corrupt-gzip", "secret-key")
	require.NoError(t, err)
	_, err = corruptGzipClient.Sync(t.Context(), &SyncReq{Manager: "client1"})
	require.ErrorContains(t, err, "unmarshal response")

	redirectClient, err := NewClient("client1", srv.URL+"/redirect", "secret-key")
	require.NoError(t, err)
	err = redirectClient.Connect(t.Context(), &ConnectReq{Manager: "client1"})
	require.ErrorContains(t, err, "unexpected redirect")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, client.Connect(ctx, &ConnectReq{Manager: "client1"}), context.Canceled)
}

func TestDecodeJSONBody(t *testing.T) {
	t.Parallel()
	var resp SyncResp
	require.NoError(t, decodeJSONBody(strings.NewReader(`{"more":3}`+"\n"), 16, &resp))
	assert.Equal(t, 3, resp.More)

	err := decodeJSONBody(strings.NewReader(`{"more":3}{}`), 64, &resp)
	require.ErrorContains(t, err, "unexpected trailing data")

	err = decodeJSONBody(strings.NewReader(`{"more":1234567890}`), 10, &resp)
	require.ErrorContains(t, err, "exceeds 10 bytes limit")

	err = decodeJSONBody(strings.NewReader(`{"more":3}          `), 10, &resp)
	require.ErrorContains(t, err, "exceeds 10 bytes limit")
}

func TestWithHTTPClientDefaultsAndOAuth(t *testing.T) {
	t.Parallel()
	makeJWT := func(exp time.Time) string {
		claimsJSON, err := json.Marshal(struct {
			Exp int64 `json:"exp"`
		}{
			Exp: exp.Unix(),
		})
		require.NoError(t, err)
		return "hdr." + base64.RawURLEncoding.EncodeToString(claimsJSON) + ".sig"
	}
	expiredJWT := makeJWT(time.Now().Add(-time.Hour))
	freshJWT := makeJWT(time.Now().Add(time.Hour))

	var gotAuth, gotClient, gotManager string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/api/connect" {
			http.Redirect(w, r, "/api/connect", http.StatusFound)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotClient = r.Header.Get(HeaderClient)
		gotManager = r.Header.Get(HeaderManager)
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("{}")); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)

	var metadataCalls int
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "metadata.google.internal" {
			metadataCalls++
			tok := freshJWT
			if metadataCalls == 1 {
				tok = expiredJWT
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(tok)),
			}, nil
		}
		return http.DefaultTransport.RoundTrip(req)
	})

	callerClient := &http.Client{Transport: transport}
	client, err := NewClient("oauth-client", srv.URL, "", WithHTTPClient(callerClient))
	require.NoError(t, err)
	assert.Equal(t, 1, metadataCalls)
	// Caller's http.Client must not be mutated; client must still get default timeout & redirect check.
	assert.Zero(t, callerClient.Timeout)
	assert.Nil(t, callerClient.CheckRedirect)
	assert.Equal(t, 10*time.Minute, client.httpClient.Timeout)
	assert.NotNil(t, client.httpClient.CheckRedirect)

	// Already-canceled context returns before triggering a metadata token refresh.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, client.Connect(canceledCtx, &ConnectReq{Manager: "oauth-client-mgr"}), context.Canceled)
	assert.Equal(t, 1, metadataCalls)

	require.NoError(t, client.Connect(t.Context(), &ConnectReq{
		Manager: "oauth-client-mgr",
		Calls:   []string{"open"},
	}))
	assert.Equal(t, 2, metadataCalls)
	assert.Equal(t, "Bearer "+freshJWT, gotAuth)
	assert.Equal(t, "oauth-client", gotClient)
	assert.Equal(t, "oauth-client-mgr", gotManager)

	// Redirect rejection still applies when WithHTTPClient leaves CheckRedirect nil.
	redirectClient, err := NewClient("oauth-client", srv.URL+"/redirect", "secret",
		WithHTTPClient(&http.Client{Transport: transport}))
	require.NoError(t, err)
	err = redirectClient.Connect(t.Context(), &ConnectReq{Manager: "oauth-client-mgr"})
	require.ErrorContains(t, err, "unexpected redirect")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func decodeGzipJSON(t *testing.T, r *http.Request, dst any) map[string]any {
	t.Helper()
	gz, err := gzip.NewReader(r.Body)
	if err != nil {
		t.Error(err)
		return nil
	}
	defer gz.Close()
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Error(err)
		return nil
	}
	if err := json.Unmarshal(data, dst); err != nil {
		t.Error(err)
		return nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Error(err)
		return nil
	}
	return raw
}
