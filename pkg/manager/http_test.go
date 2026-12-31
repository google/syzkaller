// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package manager

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHttpTemplates(t *testing.T) {
	for i, typ := range templTypes {
		t.Run(fmt.Sprintf("%v_%T", i, typ.data), func(t *testing.T) {
			data := testutil.RandValue(t, typ.data)
			if err := typ.templ.Execute(io.Discard, data); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSecurityPolicy(t *testing.T) {
	serv := &HTTPServer{Cfg: &mgrconfig.Config{Name: "test"}}
	policyRe := regexp.MustCompile(`^script-src 'nonce-(\w+)'; object-src 'none'; base-uri 'none'$`)
	nonces := make(map[string]bool)
	for _, handler := range []http.HandlerFunc{serv.httpMain, serv.httpMain, serv.httpConfig, serv.httpSyscalls} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodGet, "/", nil))
		assert.Equal(t, http.StatusOK, w.Code)
		match := policyRe.FindStringSubmatch(w.Header().Get("Content-Security-Policy"))
		require.NotNil(t, match)
		nonce, body := match[1], w.Body.String()
		assert.False(t, nonces[nonce], "nonce is reused")
		nonces[nonce] = true
		assert.NotZero(t, strings.Count(body, "<script"))
		assert.Equal(t, strings.Count(body, "<script"), strings.Count(body, `<script nonce="`+nonce+`">`))
	}
}

// Inline event handlers and javascript: links are blocked by the Content-Security-Policy header.
func TestNoInlineHandlers(t *testing.T) {
	files, err := htmlFiles.ReadDir("html")
	require.NoError(t, err)
	inlineRe := regexp.MustCompile(`\son\w+=|javascript:`)
	for _, file := range files {
		data, err := htmlFiles.ReadFile("html/" + file.Name())
		require.NoError(t, err)
		assert.Empty(t, inlineRe.FindAllString(string(data), -1), "%v", file.Name())
	}
}

func TestLocalRedirectURL(t *testing.T) {
	tests := map[string]string{
		"/stats?x=1":           "/stats?x=1",
		"/":                    "/",
		"https://evil.example": "/",
		"//evil.example":       "/",
		"///evil.example":      "/",
		"/\\evil.example":      "/",
		"javascript:alert(1)":  "/",
	}
	for in, want := range tests {
		if got := localRedirectURL(in); got != want {
			t.Errorf("localRedirectURL(%q) = %q, want %q", in, got, want)
		}
	}
}
