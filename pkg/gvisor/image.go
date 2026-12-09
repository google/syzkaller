// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package gvisor contains helpers for working with gVisor images.
package gvisor

import (
	"archive/tar"
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/google/syzkaller/pkg/osutil"
)

const (
	maxExtractEntries = 256
	maxExtractFile    = 512 << 20                // 512 MiB per file
	maxExtractTotal   = 2 << 30                  // 2 GiB total extracted bytes
	maxExtractHeader  = 1 << 20                  // 1 MiB header/PAX budget per tar entry
	maxExtractStream  = maxExtractTotal + 64<<20 // 2 GiB + 64 MiB tar framing overhead
)

type boundedTarReader struct {
	r            io.Reader
	totalRem     int64
	headerRem    int64
	headerActive bool
	maxTotal     int64
	maxHeader    int64
	err          error
}

func newBoundedTarReader(r io.Reader, maxTotal, maxHeader int64) *boundedTarReader {
	return &boundedTarReader{
		r:         r,
		totalRem:  maxTotal,
		maxTotal:  maxTotal,
		maxHeader: maxHeader,
	}
}

func (b *boundedTarReader) startHeader() {
	b.headerRem = b.maxHeader
	b.headerActive = true
}

func (b *boundedTarReader) endHeader() {
	b.headerActive = false
}

func (b *boundedTarReader) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	limit := b.totalRem
	if b.headerActive && b.headerRem < limit {
		limit = b.headerRem
	}
	limit = max(limit, 0)
	buf := p
	if int64(len(buf)) > limit+1 {
		buf = buf[:limit+1]
	}
	n, err := b.r.Read(buf)
	if n > 0 {
		n64 := int64(n)
		if n64 > b.totalRem {
			b.err = fmt.Errorf("tar stream exceeds maximum decompressed size (%d bytes)", b.maxTotal)
			return 0, b.err
		}
		b.totalRem -= n64
		if b.headerActive {
			if n64 > b.headerRem {
				b.err = fmt.Errorf("tar entry headers exceed maximum size (%d bytes)", b.maxHeader)
				return 0, b.err
			}
			b.headerRem -= n64
		}
	}
	return n, err
}

// Extract extracts a gVisor release tarball (plain tar, gzip, or bzip2) into `dir`
// using a bounded pure-Go tar extractor confined via os.OpenRoot, and returns the
// path to `runsc` in it. Only regular files and directories are extracted; symlinks,
// hard links, special files, and escaping paths are rejected.
func Extract(image, dir string) (string, error) {
	f, err := os.Open(image)
	if err != nil {
		return "", fmt.Errorf("failed to open gVisor image %v: %w", image, err)
	}
	defer f.Close()
	return extractArchive(f, image, dir, maxExtractStream, maxExtractHeader)
}

func openArchiveStream(r io.Reader, image string, maxBytes int64) (io.Reader, func(), error) {
	br := bufio.NewReader(io.LimitReader(r, maxBytes))
	magic, err := br.Peek(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("failed to read gVisor image %v header: %w", image, err)
	}
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decompress gzip gVisor image %v: %w", image, err)
		}
		return gr, func() { gr.Close() }, nil
	case len(magic) >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h':
		return bzip2.NewReader(br), func() {}, nil
	default:
		return br, func() {}, nil
	}
}

func extractArchive(r io.Reader, image, dir string, maxStream, maxHeader int64) (string, error) {
	if err := osutil.MkdirAll(dir); err != nil {
		return "", err
	}
	tarStream, closeStream, err := openArchiveStream(r, image, maxStream+maxHeader)
	if err != nil {
		return "", err
	}
	defer closeStream()

	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	bounded := newBoundedTarReader(tarStream, maxStream, maxHeader)
	tr := tar.NewReader(bounded)
	var entries int
	var totalBytes int64
	foundRunsc := false

	for {
		bounded.startHeader()
		hdr, err := tr.Next()
		bounded.endHeader()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("failed to extract gVisor image %v (must be a gVisor release tarball): %w", image, err)
		}
		entries++
		if entries > maxExtractEntries {
			return "", fmt.Errorf("gVisor image %v exceeds maximum entry count (%d)", image, maxExtractEntries)
		}
		isRunsc, err := extractTarEntry(root, tr, hdr, image, &totalBytes)
		if err != nil {
			return "", err
		}
		if isRunsc {
			foundRunsc = true
		}
	}

	if !foundRunsc {
		return "", fmt.Errorf("gVisor image %v does not contain expected `runsc` binary", image)
	}
	return filepath.Join(dir, "runsc"), nil
}

func extractTarEntry(root *os.Root, tr *tar.Reader, hdr *tar.Header, image string, totalBytes *int64) (bool, error) {
	if hdr.Typeflag == tar.TypeXGlobalHeader {
		return false, nil
	}
	cleanName := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
	if cleanName == "." {
		if hdr.Typeflag == tar.TypeDir {
			return false, nil
		}
		return false, fmt.Errorf("gVisor image %v contains invalid path %q", image, hdr.Name)
	}
	relPath := filepath.FromSlash(cleanName)
	if !filepath.IsLocal(relPath) {
		return false, fmt.Errorf("gVisor image %v contains invalid path %q", image, hdr.Name)
	}
	switch hdr.Typeflag {
	case tar.TypeDir:
		if err := root.MkdirAll(relPath, osutil.DefaultDirPerm); err != nil {
			return false, fmt.Errorf("failed to create dir %q from gVisor image: %w", relPath, err)
		}
		return false, nil
	case tar.TypeReg:
		return extractTarRegularFile(root, tr, hdr, image, cleanName, relPath, totalBytes)
	default:
		return false, fmt.Errorf("gVisor image %v contains unsupported entry %q (type %q)", image, hdr.Name, hdr.Typeflag)
	}
}

func extractTarRegularFile(root *os.Root, tr *tar.Reader, hdr *tar.Header,
	image, cleanName, relPath string, totalBytes *int64) (bool, error) {
	if hdr.Size < 0 || hdr.Size > maxExtractFile {
		return false, fmt.Errorf("gVisor image %v entry %q exceeds size limit", image, hdr.Name)
	}
	if *totalBytes+hdr.Size > maxExtractTotal {
		return false, fmt.Errorf("gVisor image %v exceeds total extracted size limit", image)
	}
	if parent := filepath.Dir(relPath); parent != "." {
		if err := root.MkdirAll(parent, osutil.DefaultDirPerm); err != nil {
			return false, fmt.Errorf("failed to create parent dir for %q: %w", relPath, err)
		}
	}
	perm := fs.FileMode(osutil.DefaultFilePerm)
	if hdr.Mode&0111 != 0 || cleanName == "runsc" {
		perm = osutil.DefaultExecPerm
	}
	out, err := root.OpenFile(relPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return false, fmt.Errorf("failed to create %q from gVisor image: %w", relPath, err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(tr, maxExtractFile+1))
	closeErr := out.Close()
	if copyErr != nil {
		return false, fmt.Errorf("failed to extract %q from gVisor image: %w", relPath, copyErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("failed to close %q from gVisor image: %w", relPath, closeErr)
	}
	if n > maxExtractFile {
		return false, fmt.Errorf("gVisor image %v entry %q exceeds size limit", image, hdr.Name)
	}
	*totalBytes += n
	if *totalBytes > maxExtractTotal {
		return false, fmt.Errorf("gVisor image %v exceeds total extracted size limit", image)
	}
	return cleanName == "runsc", nil
}
