// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package gvisor

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtract(t *testing.T) {
	dir := t.TempDir()
	extractDir := filepath.Join(dir, "extracted")

	// Make a fake release tarball.
	release := filepath.Join(dir, "release")
	files := map[string]string{
		"runsc":                    "runsc",
		"other":                    "other",
		"gvisor-bin/gvisor_sentry": "gvisor_sentry",
		"gvisor-bin/dir/nested":    "nested",
	}
	require.NoError(t, osutil.FillDirectory(release, files))
	tarball := filepath.Join(dir, "image")
	f, err := os.Create(tarball)
	require.NoError(t, err)
	require.NoError(t, osutil.TarGzDirectory(release, f))
	require.NoError(t, f.Close())

	// Extract twice to ensure that extracting over an existing dir works.
	for range 2 {
		got, err := Extract(tarball, extractDir)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(extractDir, "runsc"), got)
		for file, content := range files {
			data, err := os.ReadFile(filepath.Join(extractDir, filepath.FromSlash(file)))
			require.NoError(t, err, file)
			require.Equal(t, content, string(data), file)
		}
	}
}

func TestExtractRejectsUnsafeEntries(t *testing.T) {
	cases := []struct {
		name string
		hdr  *tar.Header
	}{
		{
			name: "path traversal",
			hdr: &tar.Header{
				Name:     "../escape",
				Mode:     0644,
				Size:     4,
				Typeflag: tar.TypeReg,
			},
		},
		{
			name: "absolute path",
			hdr: &tar.Header{
				Name:     "/tmp/escape",
				Mode:     0644,
				Size:     4,
				Typeflag: tar.TypeReg,
			},
		},
		{
			name: "symlink",
			hdr: &tar.Header{
				Name:     "runsc",
				Linkname: "/bin/sh",
				Typeflag: tar.TypeSymlink,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tarPath := filepath.Join(dir, "bad.tar")
			f, err := os.Create(tarPath)
			require.NoError(t, err)
			tw := tar.NewWriter(f)
			require.NoError(t, tw.WriteHeader(tc.hdr))
			if tc.hdr.Typeflag == tar.TypeReg {
				_, err = tw.Write([]byte("data"))
				require.NoError(t, err)
			}
			require.NoError(t, tw.Close())
			require.NoError(t, f.Close())

			_, err = Extract(tarPath, filepath.Join(dir, "out"))
			require.Error(t, err)
		})
	}
}

func writeRawUSTARHeader(t *testing.T, w io.Writer, name string, typeflag byte, size int64) {
	t.Helper()
	var blk [512]byte
	copy(blk[0:100], name)
	copy(blk[100:108], "0000644\x00")
	copy(blk[108:116], "0000000\x00")
	copy(blk[116:124], "0000000\x00")
	copy(blk[124:136], fmt.Sprintf("%011o\x00", size))
	copy(blk[136:148], "00000000000\x00")
	for i := 148; i < 156; i++ {
		blk[i] = ' '
	}
	blk[156] = typeflag
	copy(blk[257:263], "ustar\x00")
	copy(blk[263:265], "00")
	var sum int
	for _, b := range blk {
		sum += int(b)
	}
	copy(blk[148:156], fmt.Sprintf("%06o\x00 ", sum))
	_, err := w.Write(blk[:])
	require.NoError(t, err)
}

func makePAXRecord(key, value string) []byte {
	body := fmt.Sprintf(" %s=%s\n", key, value)
	n := len(body) + 1
	for {
		rec := fmt.Sprintf("%d%s", n, body)
		if len(rec) == n {
			return []byte(rec)
		}
		n = len(rec)
	}
}

func TestExtractBounds(t *testing.T) {
	t.Run("large preceding non-runsc entry succeeds", func(t *testing.T) {
		dir := t.TempDir()
		tarPath := filepath.Join(dir, "release.tar.gz")
		f, err := os.Create(tarPath)
		require.NoError(t, err)
		gw := gzip.NewWriter(f)
		tw := tar.NewWriter(gw)
		// Non-block-aligned entry larger than maxExtractHeader (1 MiB).
		bigPayload := bytes.Repeat([]byte("G"), (2<<20)+137)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     "gvisor-bin/large-helper",
			Mode:     0755,
			Size:     int64(len(bigPayload)),
			Typeflag: tar.TypeReg,
		}))
		_, err = tw.Write(bigPayload)
		require.NoError(t, err)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     "runsc",
			Mode:     0755,
			Size:     int64(len("runsc-bin")),
			Typeflag: tar.TypeReg,
		}))
		_, err = tw.Write([]byte("runsc-bin"))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())
		require.NoError(t, f.Close())

		outDir := filepath.Join(dir, "out")
		got, err := Extract(tarPath, outDir)
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(outDir, "runsc"), got)
		runscData, err := os.ReadFile(got)
		require.NoError(t, err)
		assert.Equal(t, "runsc-bin", string(runscData))
		helperData, err := os.ReadFile(filepath.Join(outDir, "gvisor-bin", "large-helper"))
		require.NoError(t, err)
		assert.Len(t, helperData, len(bigPayload))
	})

	t.Run("consecutive PAX headers rejected", func(t *testing.T) {
		dir := t.TempDir()
		tarPath := filepath.Join(dir, "pax.tar.gz")
		f, err := os.Create(tarPath)
		require.NoError(t, err)
		gw := gzip.NewWriter(f)
		paxPayload := makePAXRecord("comment", strings.Repeat("x", 4000))
		padLen := (512 - len(paxPayload)%512) % 512
		pad := make([]byte, padLen)
		for range 600 {
			writeRawUSTARHeader(t, gw, "PaxHeaders.0/file", tar.TypeXHeader, int64(len(paxPayload)))
			_, err = gw.Write(paxPayload)
			require.NoError(t, err)
			if padLen > 0 {
				_, err = gw.Write(pad)
				require.NoError(t, err)
			}
		}
		tw := tar.NewWriter(gw)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     "runsc",
			Mode:     0755,
			Size:     5,
			Typeflag: tar.TypeReg,
		}))
		_, err = tw.Write([]byte("runsc"))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())
		require.NoError(t, f.Close())

		_, err = Extract(tarPath, filepath.Join(dir, "out"))
		require.Error(t, err)
		assert.ErrorContains(t, err, "tar entry headers exceed maximum size")
	})

	t.Run("total decompressed stream limit rejected", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		chunk := make([]byte, 1<<20)
		for i := range 5 {
			require.NoError(t, tw.WriteHeader(&tar.Header{
				Name:     fmt.Sprintf("f%d", i),
				Mode:     0644,
				Size:     int64(len(chunk)),
				Typeflag: tar.TypeReg,
			}))
			_, err := tw.Write(chunk)
			require.NoError(t, err)
		}
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     "runsc",
			Mode:     0755,
			Size:     5,
			Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write([]byte("runsc"))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())

		_, err = extractArchive(bytes.NewReader(buf.Bytes()), "oversized.tar.gz",
			filepath.Join(t.TempDir(), "out"), 4<<20, maxExtractHeader)
		require.Error(t, err)
		assert.ErrorContains(t, err, "tar stream exceeds maximum decompressed size")
	})
}
