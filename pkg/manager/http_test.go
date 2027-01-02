// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package manager

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestHTTPConfigHidesKeys(t *testing.T) {
	cfg := &mgrconfig.Config{
		Name:            "test-manager",
		HubClient:       "test-hub-client",
		HubKey:          "test-hub-secret",
		DashboardClient: "test-dashboard-client",
		DashboardKey:    "test-dashboard-secret",
	}
	orig := *cfg
	serv := &HTTPServer{Cfg: cfg}
	for _, url := range []string{"/config", "/config?raw=1"} {
		t.Run(url, func(t *testing.T) {
			w := httptest.NewRecorder()
			serv.httpConfig(w, httptest.NewRequest(http.MethodGet, url, nil))
			require.Equal(t, http.StatusOK, w.Code)
			body := w.Body.String()
			assert.NotContains(t, body, cfg.HubKey)
			assert.NotContains(t, body, cfg.DashboardKey)
			assert.Contains(t, body, "hub_key")
			assert.Contains(t, body, "dashboard_key")
			assert.Contains(t, body, cfg.HubClient)
			assert.Contains(t, body, cfg.DashboardClient)
			// The manager itself still needs the real keys.
			assert.Equal(t, orig, *cfg)
		})
	}
}
