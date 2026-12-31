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
	"slices"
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

	t.Run("findCuttlefishConfig", func(t *testing.T) {
		kernelDir := t.TempDir()
		cfgDir := filepath.Join(kernelDir, "bazel-out", "virtual_device_x86_64_config")
		require.NoError(t, osutil.MkdirAll(cfgDir))
		require.NoError(t, os.Symlink(outsideFile, filepath.Join(cfgDir, ".config")))

		root := openTestSandboxRoot(t, kernelDir)
		// Symlink .config must be ignored.
		_, err := findCuttlefishConfig(root)
		require.Error(t, err)

		// Regular .config inside the root must be found.
		realCfg := filepath.Join(kernelDir, "bazel-out", "virtual_device_x86_64_config_real", ".config")
		require.NoError(t, osutil.MkdirAll(filepath.Dir(realCfg)))
		require.NoError(t, osutil.WriteFile(realCfg, []byte("CONFIG_TEST=y\n")))
		cfgRel, err := findCuttlefishConfig(root)
		require.NoError(t, err)
		assert.Equal(t, "bazel-out/virtual_device_x86_64_config_real/.config", cfgRel)
	})

	t.Run("readCompiler", func(t *testing.T) {
		kernelDir := t.TempDir()
		require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "dist")))
		archivePath := filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz")
		require.NoError(t, os.Symlink(outsideFile, archivePath))

		root := openTestSandboxRoot(t, kernelDir)
		var cf cuttlefish
		// Symlink escaping root must be rejected.
		_, err := cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
		require.Error(t, err)

		// Valid kernel-headers.tar.gz inside root must be parsed.
		require.NoError(t, os.Remove(archivePath))
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			appendCompileHeader(t, gw, `#define LINUX_COMPILER "clang version 19.0.0"`+"\n")
		})
		require.NoError(t, osutil.WriteFile(archivePath, data))
		compilerID, err := cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
		require.NoError(t, err)
		assert.Equal(t, "clang version 19.0.0", compilerID)
	})

	t.Run("copyModuleFiles", func(t *testing.T) {
		kernelDir := t.TempDir()
		require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "out", "mod")))
		require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "out", "staging")))
		require.NoError(t, os.Symlink(outsideFile, filepath.Join(kernelDir, "out", "mod", "escape.ko")))
		require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, "out", "staging", "skip.ko"), []byte("stripped")))
		require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, "out", "mod", "ok.ko"), []byte("moddata")))

		root := openTestSandboxRoot(t, kernelDir)
		outDir := t.TempDir()
		require.NoError(t, copyModuleFiles(root, "out", outDir))
		assert.NoFileExists(t, filepath.Join(outDir, "escape.ko"))
		assert.NoFileExists(t, filepath.Join(outDir, "skip.ko"))
		data, err := os.ReadFile(filepath.Join(outDir, "ok.ko"))
		require.NoError(t, err)
		assert.Equal(t, []byte("moddata"), data)

		// Enforce module file count and cumulative size limits.
		require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, "out", "mod", "second.ko"), []byte("moddata2")))
		err = copyModuleFilesLimited(root, "out", t.TempDir(), 1, maxModuleTotalBytes)
		require.ErrorContains(t, err, "exceed maximum count")
		err = copyModuleFilesLimited(root, "out", t.TempDir(), maxModuleFiles, 10)
		require.ErrorContains(t, err, "exceed maximum total size")
	})
}

func TestCuttlefishRunBuildSandboxed(t *testing.T) {
	osutil.RequireSandbox(t)
	kernelDir := osutil.SandboxTempDir(t)
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "build")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, ".git")))
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, ".git", "config"), []byte("[core]\n")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, ".repo")))
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, ".repo", "manifest.xml"), []byte("<manifest/>\n")))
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
if touch .repo/tampered 2>/dev/null; then
	echo ".repo is writable" >&2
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
	assert.NoFileExists(t, filepath.Join(kernelDir, ".repo", "tampered"))
}

func TestCuttlefishReadCompilerBounds(t *testing.T) {
	const compileH = `#define LINUX_COMPILER "clang version 19.0.0"` + "\n"

	t.Run("large preceding regular file succeeds", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			tw := tar.NewWriter(gw)
			// Non-block-aligned payload larger than maxCuttlefishTarHeaderBytes (1 MiB).
			bigPayload := bytes.Repeat([]byte("A"), (2<<20)+137)
			writeTarRegFile(t, tw, "include/large_header.h", bigPayload)
			writeTarRegFile(t, tw, "include/generated/compile.h", []byte(compileH))
			require.NoError(t, tw.Close())
		})
		got, err := readCompilerFromSandboxTarGz(t, data)
		require.NoError(t, err)
		assert.Equal(t, "clang version 19.0.0", got)
	})

	t.Run("consecutive PAX headers rejected", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			paxPayload := makePAXRecord("comment", strings.Repeat("x", 4000))
			for range 600 {
				writePAXHeader(t, gw, "PaxHeaders.0/file", paxPayload)
			}
			appendCompileHeader(t, gw, compileH)
		})
		_, err := readCompilerFromSandboxTarGz(t, data)
		require.ErrorContains(t, err, "tar entry headers exceed maximum size")
	})

	t.Run("total decompressed stream limit rejected", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			tw := tar.NewWriter(gw)
			chunk := make([]byte, 1<<20)
			for i := range 5 {
				writeTarRegFile(t, tw, fmt.Sprintf("include/f%d.h", i), chunk)
			}
			writeTarRegFile(t, tw, "include/generated/compile.h", []byte(compileH))
			require.NoError(t, tw.Close())
		})
		_, err := readCuttlefishCompiler(bytes.NewReader(data), "dist/kernel-headers.tar.gz",
			4<<20, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.ErrorContains(t, err, "exceeds maximum decompressed size")
	})

	t.Run("entry count limit rejected", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			tw := tar.NewWriter(gw)
			for i := range 5 {
				writeTarRegFile(t, tw, fmt.Sprintf("include/f%d.h", i), nil)
			}
			require.NoError(t, tw.Close())
		})
		_, err := readCuttlefishCompiler(bytes.NewReader(data), "dist/kernel-headers.tar.gz",
			maxCuttlefishTarStreamBytes, maxCuttlefishTarHeaderBytes, 3)
		require.ErrorContains(t, err, "exceeds maximum entry count")
	})

	t.Run("oversized compile.h rejected", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			tw := tar.NewWriter(gw)
			big := bytes.Repeat([]byte("A"), maxCuttlefishCompileHeaderBytes+1)
			writeTarRegFile(t, tw, "include/generated/compile.h", big)
			require.NoError(t, tw.Close())
		})
		_, err := readCuttlefishCompiler(bytes.NewReader(data), "dist/kernel-headers.tar.gz",
			maxCuttlefishTarStreamBytes, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.ErrorContains(t, err, "include/generated/compile.h exceeds maximum size")
	})

	t.Run("symlink compile.h skipped", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			tw := tar.NewWriter(gw)
			require.NoError(t, tw.WriteHeader(&tar.Header{
				Name:     "include/generated/compile.h",
				Typeflag: tar.TypeSymlink,
				Linkname: "/etc/passwd",
			}))
			writeTarRegFile(t, tw, "other/compile.h", []byte(compileH))
			require.NoError(t, tw.Close())
		})
		got, err := readCuttlefishCompiler(bytes.NewReader(data), "dist/kernel-headers.tar.gz",
			maxCuttlefishTarStreamBytes, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.NoError(t, err)
		assert.Equal(t, "clang version 19.0.0", got)
	})

	t.Run("sparse entries within limit succeed", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			writePAXSparseEntry(t, gw, "include/sparse_small.h", 64<<10)
			appendCompileHeader(t, gw, compileH)
		})
		got, err := readCuttlefishCompiler(bytes.NewReader(data), "dist/kernel-headers.tar.gz",
			4<<20, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.NoError(t, err)
		assert.Equal(t, "clang version 19.0.0", got)
	})

	t.Run("sparse entries count against decompressed size limit", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			for i := range 200 {
				writePAXSparseEntry(t, gw, fmt.Sprintf("include/sparse_%d.h", i), 3<<20)
			}
			appendCompileHeader(t, gw, compileH)
		})
		_, err := readCuttlefishCompiler(bytes.NewReader(data), "dist/kernel-headers.tar.gz",
			4<<20, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
		require.ErrorContains(t, err, "exceeds maximum decompressed size")
	})

	t.Run("production sparse entries count against decompressed size limit", func(t *testing.T) {
		data := buildTestTarGz(t, func(gw *gzip.Writer) {
			for i := range 16 {
				writePAXSparseEntry(t, gw, fmt.Sprintf("include/sparse_%d.h", i), 500<<20)
			}
			appendCompileHeader(t, gw, compileH)
		})
		_, err := readCompilerFromSandboxTarGz(t, data)
		require.ErrorContains(t, err, "exceeds maximum decompressed size")
	})
}

func openTestSandboxRoot(t *testing.T, dir string) *osutil.SandboxRoot {
	t.Helper()
	root, err := osutil.OpenSandboxRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	return root
}

func buildTestTarGz(t *testing.T, write func(*gzip.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	write(gw)
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

func readCompilerFromSandboxTarGz(t *testing.T, data []byte) (string, error) {
	t.Helper()
	kernelDir := t.TempDir()
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "dist")))
	archivePath := filepath.Join(kernelDir, "dist", "kernel-headers.tar.gz")
	require.NoError(t, osutil.WriteFile(archivePath, data))
	root := openTestSandboxRoot(t, kernelDir)
	var cf cuttlefish
	return cf.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
}

func writeTarRegFile(t *testing.T, tw *tar.Writer, name string, data []byte) {
	t.Helper()
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0644,
		Size: int64(len(data)),
	}))
	if len(data) > 0 {
		_, err := tw.Write(data)
		require.NoError(t, err)
	}
}

func appendCompileHeader(t *testing.T, w io.Writer, compileH string) {
	t.Helper()
	tw := tar.NewWriter(w)
	writeTarRegFile(t, tw, "include/generated/compile.h", []byte(compileH))
	require.NoError(t, tw.Close())
}

// writeRawUSTARHeader emits a 512-byte USTAR header directly because Go's tar.Writer
// cannot synthesize arbitrary TypeXHeader / GNU sparse 0.1 records needed by bounds tests.
func writeRawUSTARHeader(t *testing.T, w io.Writer, name string, typeflag byte, size int64) {
	t.Helper()
	var blk [512]byte
	copy(blk[0:100], name)                             // name
	copy(blk[100:108], "0000644\x00")                  // mode
	copy(blk[108:116], "0000000\x00")                  // uid
	copy(blk[116:124], "0000000\x00")                  // gid
	copy(blk[124:136], fmt.Sprintf("%011o\x00", size)) // size
	copy(blk[136:148], "00000000000\x00")              // mtime
	copy(blk[148:156], "        ")                     // checksum placeholder
	blk[156] = typeflag                                // typeflag
	copy(blk[257:263], "ustar\x00")                    // magic
	copy(blk[263:265], "00")                           // version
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

func writePAXHeader(t *testing.T, w io.Writer, name string, payload []byte) {
	t.Helper()
	writeRawUSTARHeader(t, w, name, tar.TypeXHeader, int64(len(payload)))
	_, err := w.Write(payload)
	require.NoError(t, err)
	if pad := (512 - len(payload)%512) % 512; pad > 0 {
		_, err = w.Write(make([]byte, pad))
		require.NoError(t, err)
	}
}

func writePAXSparseEntry(t *testing.T, w io.Writer, name string, realSize int64) {
	t.Helper()
	paxBytes := slices.Concat(
		makePAXRecord("GNU.sparse.major", "0"),
		makePAXRecord("GNU.sparse.minor", "1"),
		makePAXRecord("GNU.sparse.name", name),
		makePAXRecord("GNU.sparse.realsize", fmt.Sprintf("%d", realSize)),
		makePAXRecord("GNU.sparse.numblocks", "0"),
		makePAXRecord("GNU.sparse.map", ""),
	)
	writePAXHeader(t, w, "PaxHeaders.0/"+name, paxBytes)
	writeRawUSTARHeader(t, w, name, tar.TypeReg, 0)
}
