// Copyright 2022 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package pages provides embedded HTML, CSS, and JavaScript assets and template helpers for dashboard pages.
package pages

import (
	"crypto/rand"
	_ "embed" // for go:embed directives
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"

	"github.com/google/syzkaller/pkg/html"
)

func Create(page string) *template.Template {
	return create(page, getHeadTemplate())
}

// CreateWithNonce creates a page that can be sent with the header set by SetSecurityPolicy.
// The data passed to the template must have a Nonce field.
func CreateWithNonce(page string) *template.Template {
	head := strings.Replace(getHeadTemplate(), "<script>", `<script nonce="{{.Nonce}}">`, 1)
	return create(page, head)
}

func create(page, head string) *template.Template {
	page = strings.Replace(page, "{{HEAD}}", head, 1)
	return template.Must(template.New("").Funcs(html.Funcs).Parse(page))
}

// SetSecurityPolicy tells the browser to run only the scripts that have the returned nonce.
// Other inline scripts, inline event handlers and javascript: links don't work on the page.
func SetSecurityPolicy(w http.ResponseWriter) string {
	nonce := rand.Text()
	w.Header().Set("Content-Security-Policy",
		fmt.Sprintf("script-src 'nonce-%v'; object-src 'none'; base-uri 'none'", nonce))
	return nonce
}

func CreateFromFS(fs fs.FS, patterns ...string) *template.Template {
	t := template.Must(template.New("syz-head").Funcs(html.Funcs).Parse(getHeadTemplate()))
	return template.Must(t.New("").Funcs(html.Funcs).ParseFS(fs, patterns...))
}

func getHeadTemplate() string {
	const headTempl = `<style type="text/css" media="screen">%v</style><script>%v</script>`
	return fmt.Sprintf(headTempl, style, js)
}

//go:embed style.css
var style string

//go:embed common.js
var js string
