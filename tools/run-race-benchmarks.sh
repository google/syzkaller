#!/usr/bin/env bash
# Copyright 2026 syzkaller project authors. All rights reserved.
# Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

set -euo pipefail

# Passing -bench to `go test ./...` forces all packages to run serially, leaving
# multi-core runners idle. Run benchmarks only on packages that define them to
# avoid paying the per-package -race startup cost on every package.
GO="${GO:-go}"

TEST_PKGS="$(CGO_ENABLED=1 "$GO" list -race -f \
	'{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{range .TestGoFiles}} {{$.Dir}}/{{.}}{{end}}{{range .XTestGoFiles}} {{$.Dir}}/{{.}}{{end}}{{end}}' \
	./...)"

BENCH_PKGS=()
while read -r pkg files; do
	if [ -n "$files" ] && grep -q '^func Benchmark' $files; then
		BENCH_PKGS+=("$pkg")
	fi
done <<< "$TEST_PKGS"

if [ "${#BENCH_PKGS[@]}" -gt 0 ]; then
	CGO_ENABLED=1 SYZ_SKIP_DEV_APPSERVER_TESTS=1 "$GO" test \
		-race -short -vet=off '-run=^$' -bench=.* -benchtime=.2s \
		"${BENCH_PKGS[@]}"
fi
