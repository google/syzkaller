// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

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

func TestCuttlefishSandboxRootHelpers(t *testing.T) {
	outer := t.TempDir()
	outsideFile := filepath.Join(outer, "outside")
	require.NoError(t, osutil.WriteFile(outsideFile, []byte("outside-data")))

	kernelDir := filepath.Join(outer, "kernel")
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "dist")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "out", "mod")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "bazel-out", "virtual_device_x86_64_config")))

	// Plant escaping symlinks in config, headers archive, and module output.
	require.NoError(t, os.Symlink(outsideFile,
		filepath.Join(kernelDir, "bazel-out", "virtual_device_x86_64_config", ".config")))
	require.NoError(t, os.Symlink(outsideFile,
		filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz")))
	require.NoError(t, os.Symlink(outsideFile,
		filepath.Join(kernelDir, "out", "mod", "escape.ko")))

	root, err := osutil.OpenSandboxRoot(kernelDir)
	require.NoError(t, err)
	defer root.Close()

	// Symlink .config must be ignored by findCuttlefishConfig.
	_, err = findCuttlefishConfig(root)
	require.Error(t, err)

	// Regular .config inside the root must be found.
	realCfg := filepath.Join(kernelDir, "bazel-out", "virtual_device_x86_64_config_real", ".config")
	require.NoError(t, osutil.MkdirAll(filepath.Dir(realCfg)))
	require.NoError(t, osutil.WriteFile(realCfg, []byte("CONFIG_TEST=y\n")))
	cfgRel, err := findCuttlefishConfig(root)
	require.NoError(t, err)
	assert.Equal(t, "bazel-out/virtual_device_x86_64_config_real/.config", cfgRel)

	// Symlink kernel-headers.tar.gz escaping root must be rejected.
	var cf cuttlefish
	_, err = cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
	require.Error(t, err)

	// Valid kernel-headers.tar.gz inside root must be parsed.
	require.NoError(t, os.Remove(filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz")))
	writeTestHeadersTarGz(t, filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz"),
		`#define LINUX_COMPILER "clang version 19.0.0"`+"\n")
	compilerID, err := cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
	require.NoError(t, err)
	assert.Equal(t, "clang version 19.0.0", compilerID)

	// copyModuleFiles must skip symlink .ko files and copy only regular .ko files.
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, "out", "mod", "ok.ko"), []byte("moddata")))
	outDir := t.TempDir()
	require.NoError(t, copyModuleFiles(root, "out", outDir))
	assert.NoFileExists(t, filepath.Join(outDir, "escape.ko"))
	data, err := os.ReadFile(filepath.Join(outDir, "ok.ko"))
	require.NoError(t, err)
	assert.Equal(t, []byte("moddata"), data)
}

func TestCuttlefishRunBuildSandboxed(t *testing.T) {
	osutil.RequireSandbox(t)
	kernelDir := osutil.SandboxTempDir(t)
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "build")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, ".git")))
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, ".git", "config"), []byte("[core]\n")))
	script := `#!/bin/sh
set -e
if [ "$(id -u)" = "0" ]; then
	echo "running as root" >&2
	exit 1
fi
if touch .git/tampered 2>/dev/null; then
	echo ".git is writable" >&2
	exit 1
fi
printf '%s:%s:%s' "$OUT_DIR" "$DIST_DIR" "$BUILD_CONFIG" > build.marker
`
	scriptPath := filepath.Join(kernelDir, "build", "build.sh")
	require.NoError(t, osutil.WriteExecFile(scriptPath, []byte(script)))
	require.NoError(t, osutil.SandboxChown(kernelDir))

	var cf cuttlefish
	require.NoError(t, cf.runBuild(kernelDir, "test.config"))
	data, err := os.ReadFile(filepath.Join(kernelDir, "build.marker"))
	require.NoError(t, err)
	assert.Equal(t, "out:dist:test.config", string(data))
	assert.NoFileExists(t, filepath.Join(kernelDir, ".git", "tampered"))
}

func writeTestHeadersTarGz(t *testing.T, dst, compileH string) {
	t.Helper()
	f, err := os.Create(dst)
	require.NoError(t, err)
	defer f.Close()
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: "include/generated/compile.h",
		Mode: 0644,
		Size: int64(len(compileH)),
	}))
	_, err = tw.Write([]byte(compileH))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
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

func writePAXSparseEntry(t *testing.T, w io.Writer, name string, realSize int64) {
	t.Helper()
	var pax bytes.Buffer
	pax.Write(makePAXRecord("GNU.sparse.major", "0"))
	pax.Write(makePAXRecord("GNU.sparse.minor", "1"))
	pax.Write(makePAXRecord("GNU.sparse.name", name))
	pax.Write(makePAXRecord("GNU.sparse.realsize", fmt.Sprintf("%d", realSize)))
	pax.Write(makePAXRecord("GNU.sparse.numblocks", "0"))
	pax.Write(makePAXRecord("GNU.sparse.map", ""))
	paxBytes := pax.Bytes()

	writeRawUSTARHeader(t, w, "PaxHeaders.0/"+name, tar.TypeXHeader, int64(len(paxBytes)))
	_, err := w.Write(paxBytes)
	require.NoError(t, err)
	if pad := (512 - len(paxBytes)%512) % 512; pad > 0 {
		_, err = w.Write(make([]byte, pad))
		require.NoError(t, err)
	}
	writeRawUSTARHeader(t, w, name, tar.TypeReg, 0)
}

func TestCuttlefishReadCompilerBounds(t *testing.T) {
	const compileH = `#define LINUX_COMPILER "clang version 19.0.0"` + "\n"

	t.Run("large preceding regular file succeeds", func(t *testing.T) {
		kernelDir := t.TempDir()
		require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "dist")))
		archivePath := filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz")

		f, err := os.Create(archivePath)
		require.NoError(t, err)
		gw := gzip.NewWriter(f)
		tw := tar.NewWriter(gw)
		// Non-block-aligned payload larger than maxCuttlefishTarHeaderBytes (1 MiB).
		bigPayload := bytes.Repeat([]byte("A"), (2<<20)+137)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: "include/large_header.h",
			Mode: 0644,
			Size: int64(len(bigPayload)),
		}))
		_, err = tw.Write(bigPayload)
		require.NoError(t, err)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: "include/generated/compile.h",
			Mode: 0644,
			Size: int64(len(compileH)),
		}))
		_, err = tw.Write([]byte(compileH))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())
		require.NoError(t, f.Close())

		root, err := osutil.OpenSandboxRoot(kernelDir)
		require.NoError(t, err)
		defer root.Close()

		var cf cuttlefish
		got, err := cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
		require.NoError(t, err)
		assert.Equal(t, "clang version 19.0.0", got)
	})

	t.Run("consecutive PAX headers rejected", func(t *testing.T) {
		kernelDir := t.TempDir()
		require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "dist")))
		archivePath := filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz")

		f, err := os.Create(archivePath)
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
			Name: "include/generated/compile.h",
			Mode: 0644,
			Size: int64(len(compileH)),
		}))
		_, err = tw.Write([]byte(compileH))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())
		require.NoError(t, f.Close())

		root, err := osutil.OpenSandboxRoot(kernelDir)
		require.NoError(t, err)
		defer root.Close()

		var cf cuttlefish
		_, err = cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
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
				Name: fmt.Sprintf("include/f%d.h", i),
				Mode: 0644,
				Size: int64(len(chunk)),
			}))
			_, err := tw.Write(chunk)
			require.NoError(t, err)
		}
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: "include/generated/compile.h",
			Mode: 0644,
			Size: int64(len(compileH)),
		}))
		_, err := tw.Write([]byte(compileH))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())

		_, err = readCuttlefishCompiler(bytes.NewReader(buf.Bytes()), "dist/kernel-headers.tar.gz",
			4<<20, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.Error(t, err)
		assert.ErrorContains(t, err, "exceeds maximum decompressed size")
	})

	t.Run("entry count limit rejected", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		for i := range 5 {
			require.NoError(t, tw.WriteHeader(&tar.Header{
				Name: fmt.Sprintf("include/f%d.h", i),
				Mode: 0644,
				Size: 0,
			}))
		}
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())

		_, err := readCuttlefishCompiler(bytes.NewReader(buf.Bytes()), "dist/kernel-headers.tar.gz",
			maxCuttlefishTarStreamBytes, maxCuttlefishTarHeaderBytes, 3)
		require.Error(t, err)
		assert.ErrorContains(t, err, "exceeds maximum entry count")
	})

	t.Run("sparse entries within limit succeed", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		writePAXSparseEntry(t, gw, "include/sparse_small.h", 64<<10)
		tw := tar.NewWriter(gw)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: "include/generated/compile.h",
			Mode: 0644,
			Size: int64(len(compileH)),
		}))
		_, err := tw.Write([]byte(compileH))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())

		got, err := readCuttlefishCompiler(bytes.NewReader(buf.Bytes()), "dist/kernel-headers.tar.gz",
			4<<20, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.NoError(t, err)
		assert.Equal(t, "clang version 19.0.0", got)
	})

	t.Run("sparse entries count against decompressed size limit", func(t *testing.T) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		for i := range 200 {
			writePAXSparseEntry(t, gw, fmt.Sprintf("include/sparse_%d.h", i), 3<<20)
		}
		tw := tar.NewWriter(gw)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: "include/generated/compile.h",
			Mode: 0644,
			Size: int64(len(compileH)),
		}))
		_, err := tw.Write([]byte(compileH))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())

		_, err = readCuttlefishCompiler(bytes.NewReader(buf.Bytes()), "dist/kernel-headers.tar.gz",
			4<<20, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.Error(t, err)
		assert.ErrorContains(t, err, "exceeds maximum decompressed size")
	})

	t.Run("production sparse entries count against decompressed size limit", func(t *testing.T) {
		kernelDir := t.TempDir()
		require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "dist")))
		archivePath := filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz")

		f, err := os.Create(archivePath)
		require.NoError(t, err)
		gw := gzip.NewWriter(f)
		for i := range 16 {
			writePAXSparseEntry(t, gw, fmt.Sprintf("include/sparse_%d.h", i), 500<<20)
		}
		tw := tar.NewWriter(gw)
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: "include/generated/compile.h",
			Mode: 0644,
			Size: int64(len(compileH)),
		}))
		_, err = tw.Write([]byte(compileH))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
		require.NoError(t, gw.Close())
		require.NoError(t, f.Close())

		root, err := osutil.OpenSandboxRoot(kernelDir)
		require.NoError(t, err)
		defer root.Close()

		var cf cuttlefish
		_, err = cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
		require.Error(t, err)
		assert.ErrorContains(t, err, "exceeds maximum decompressed size")
	})
}
