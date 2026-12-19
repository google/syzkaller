// Copyright 2022 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
)

const (
	kernelConfig                    = "common/build.config.gki_kasan.x86_64"
	moduleConfig                    = "common-modules/virtual-device/build.config.virtual_device_kasan.x86_64"
	bazelTarget                     = "//common-modules/virtual-device:virtual_device_x86_64_dist"
	maxCuttlefishCompileHeaderBytes = 1 << 20   // 1 MiB
	maxCuttlefishTarStreamBytes     = 512 << 20 // 512 MiB total decompressed stream
	maxCuttlefishTarHeaderBytes     = 1 << 20   // 1 MiB header/PAX budget per tar entry
	maxCuttlefishTarEntries         = 100000
	maxCuttlefishWalkEntries        = 500000
)

var cuttlefishConfigRe = regexp.MustCompile(`virtual_device_x86_64_config.*/\.config$`)

type cuttlefish struct{}

// cuttlefishSandboxOpts mounts kernelDir read-write while keeping .git (with alternates)
// and .repo metadata read-only so untrusted build scripts/targets cannot tamper with
// repository config, hooks, or alternates trusted by subsequent git commands.
func cuttlefishSandboxOpts(kernelDir string, extraEnv ...string) []osutil.SandboxOption {
	opts := []osutil.SandboxOption{osutil.SandboxMountRW(kernelDir)}
	if roDirs := vcs.GitReadOnlyDirs(kernelDir); len(roDirs) > 0 {
		opts = append(opts, osutil.SandboxMountRO(roDirs...))
	}
	if repoDir := filepath.Join(kernelDir, ".repo"); osutil.IsExist(repoDir) {
		opts = append(opts, osutil.SandboxMountRO(repoDir))
	}
	if len(extraEnv) > 0 {
		opts = append(opts, osutil.SandboxEnv(extraEnv...))
	}
	return opts
}

func (c cuttlefish) runBuild(kernelDir, buildConfig string) error {
	cmd := osutil.Command("build/build.sh")
	cmd.Dir = kernelDir
	opts := cuttlefishSandboxOpts(kernelDir,
		"OUT_DIR=out",
		"DIST_DIR=dist",
		fmt.Sprintf("BUILD_CONFIG=%s", buildConfig),
	)
	if err := osutil.Sandbox(cmd, opts...); err != nil {
		return &InfraError{Title: fmt.Sprintf("failed to sandbox build command: %v", err)}
	}
	_, err := osutil.Run(time.Hour, cmd)
	return BwrapInfraError(err)
}

func (c cuttlefish) runBazel(kernelDir string) error {
	cmd := osutil.Command("tools/bazel", "run", "--kasan", bazelTarget, "--", "--dist_dir=dist")
	cmd.Dir = kernelDir
	// Cuttlefish GKI Bazel checkouts vendor dependencies offline, and JVM/Bazel does not
	// support libcurl's socks5h:// Unix-socket proxy URL set by SandboxAllowNet anyway.
	if err := osutil.Sandbox(cmd, cuttlefishSandboxOpts(kernelDir)...); err != nil {
		return &InfraError{Title: fmt.Sprintf("failed to sandbox build command: %v", err)}
	}
	_, err := osutil.Run(time.Hour, cmd)
	return BwrapInfraError(err)
}

// byteLimitReader enforces two byte budgets on an underlying tar stream: a cumulative
// totalRem cap across the entire archive and an optional per-entry headerRem cap armed
// while tar.Reader.Next reads headers/PAX metadata.
type byteLimitReader struct {
	r            io.Reader
	totalRem     int64
	headerRem    int64
	headerActive bool
	maxTotal     int64
	maxHeader    int64
	err          error
}

func (b *byteLimitReader) charge(n int64) error {
	if n <= 0 {
		return nil
	}
	if n > b.totalRem {
		b.err = fmt.Errorf("tar stream exceeds maximum decompressed size (%d bytes)", b.maxTotal)
		return b.err
	}
	b.totalRem -= n
	return nil
}

func (b *byteLimitReader) Read(p []byte) (int, error) {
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
	// Allow up to limit+1 bytes so an exact-limit read succeeds while any 1-byte overflow fails immediately.
	if int64(len(buf)) > limit+1 {
		buf = buf[:limit+1]
	}
	n, err := b.r.Read(buf)
	if n > 0 {
		n64 := int64(n)
		if chargeErr := b.charge(n64); chargeErr != nil {
			return 0, chargeErr
		}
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

// boundedTarReader wraps tar.Reader to bound decompressed stream bytes (including
// virtual sparse-file bytes), per-entry header/PAX metadata, and total entry count.
type boundedTarReader struct {
	lr         *byteLimitReader
	tr         *tar.Reader
	maxEntries int
	entries    int
	prevSize   int64
}

func newBoundedTarReader(r io.Reader, maxTotal, maxHeader int64, maxEntries int) *boundedTarReader {
	lr := &byteLimitReader{
		r:         r,
		totalRem:  maxTotal,
		maxTotal:  maxTotal,
		maxHeader: maxHeader,
	}
	return &boundedTarReader{
		lr:         lr,
		tr:         tar.NewReader(lr),
		maxEntries: maxEntries,
	}
}

func (b *boundedTarReader) Read(p []byte) (int, error) {
	return b.tr.Read(p)
}

func (b *boundedTarReader) next() (*tar.Header, error) {
	if err := b.drainPrev(); err != nil {
		return nil, err
	}
	b.lr.headerRem = b.lr.maxHeader
	b.lr.headerActive = true
	h, err := b.tr.Next()
	b.lr.headerActive = false
	if err != nil {
		return nil, err
	}
	b.entries++
	if b.entries > b.maxEntries {
		return nil, fmt.Errorf("tar archive exceeds maximum entry count (%d)", b.maxEntries)
	}
	if h.Size < 0 {
		return nil, fmt.Errorf("tar entry %q has invalid negative size %d", h.Name, h.Size)
	}
	if h.Size > b.lr.totalRem {
		return nil, fmt.Errorf("tar stream exceeds maximum decompressed size (%d bytes)", b.lr.maxTotal)
	}
	b.prevSize = h.Size
	return h, nil
}

func (b *boundedTarReader) drainPrev() error {
	if b.prevSize == 0 {
		return nil
	}
	b.prevSize = 0
	// Drain the skipped entry body with the per-header budget disarmed so the next
	// tr.Next call only charges headers/PAX metadata (plus <=511B padding) against
	// maxHeader, while charging both physical stream bytes and any virtual sparse-file
	// bytes against maxTotal.
	rem := b.lr.totalRem
	n, err := io.Copy(io.Discard, io.LimitReader(b.tr, rem+1))
	if err != nil {
		return err
	}
	if n > rem {
		return fmt.Errorf("tar stream exceeds maximum decompressed size (%d bytes)", b.lr.maxTotal)
	}
	physDelta := rem - b.lr.totalRem
	return b.lr.charge(n - physDelta)
}

func (c cuttlefish) readCompiler(root *osutil.SandboxRoot, relArchivePath string) (string, error) {
	f, err := root.Open(relArchivePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	return readCuttlefishCompiler(f, relArchivePath,
		maxCuttlefishTarStreamBytes, maxCuttlefishTarHeaderBytes, maxCuttlefishTarEntries)
}

func readCuttlefishCompiler(r io.Reader, relArchivePath string,
	maxStream, maxHeader int64, maxEntries int) (string, error) {
	// Cap compressed input to maxStream+maxHeader (allowing up to a full incompressible archive).
	gr, err := gzip.NewReader(io.LimitReader(r, maxStream+maxHeader))
	if err != nil {
		return "", err
	}
	defer gr.Close()
	gr.Multistream(false)

	tr := newBoundedTarReader(gr, maxStream, maxHeader, maxEntries)
	for {
		h, err := tr.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("archive %s: %w", relArchivePath, err)
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != "compile.h" {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxCuttlefishCompileHeaderBytes+1))
		if err != nil {
			return "", err
		}
		if len(data) > maxCuttlefishCompileHeaderBytes {
			return "", fmt.Errorf("include/generated/compile.h exceeds maximum size of %d bytes",
				maxCuttlefishCompileHeaderBytes)
		}
		result := linuxCompilerRegexp.FindSubmatch(data)
		if result == nil {
			return "", fmt.Errorf("include/generated/compile.h does not contain build information")
		}
		return string(result[1]), nil
	}

	return "", fmt.Errorf("archive %s doesn't contain include/generated/compile.h", relArchivePath)
}

func findCuttlefishConfig(root *osutil.SandboxRoot) (string, error) {
	var found string
	visited := 0
	err := root.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		visited++
		if visited > maxCuttlefishWalkEntries {
			return fmt.Errorf("exceeded maximum walk entry count (%d)", maxCuttlefishWalkEntries)
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".repo":
				return fs.SkipDir
			}
			switch p {
			case "common", "prebuilts", "external", "build", "tools", "dist":
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || d.Name() != ".config" {
			return nil
		}
		if cuttlefishConfigRe.MatchString(p) {
			found = p
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("failed to find build config: %w", err)
	}
	if found == "" {
		return "", fmt.Errorf("failed to find build config matching %s", cuttlefishConfigRe)
	}
	return found, nil
}

func (c cuttlefish) build(params Params) (ImageDetails, error) {
	var details ImageDetails

	if params.CmdlineFile != "" {
		return details, fmt.Errorf("cmdline file is not supported for android cuttlefish images")
	}
	if params.SysctlFile != "" {
		return details, fmt.Errorf("sysctl file is not supported for android cuttlefish images")
	}

	root, err := osutil.OpenSandboxRoot(params.KernelDir)
	if err != nil {
		return details, err
	}
	defer root.Close()

	var configRel string
	// Clean output directory if it exists.
	if err := os.RemoveAll(filepath.Join(params.KernelDir, "out")); err != nil {
		return details, fmt.Errorf("failed to clean before kernel build: %w", err)
	}
	// Default to build.sh if compiler is not specified.
	if params.Compiler == "bazel" {
		if err := c.runBazel(params.KernelDir); err != nil {
			return details, fmt.Errorf("failed to build kernel: %w", err)
		}
		configRel, err = findCuttlefishConfig(root)
		if err != nil {
			return details, err
		}
	} else {
		if err := c.runBuild(params.KernelDir, kernelConfig); err != nil {
			return details, fmt.Errorf("failed to build kernel: %w", err)
		}
		if err := c.runBuild(params.KernelDir, moduleConfig); err != nil {
			return details, fmt.Errorf("failed to build modules: %w", err)
		}
		configRel = filepath.Join("out", "common", ".config")
	}

	bzImageRel := filepath.Join("dist", "bzImage")
	vmlinuxRel := filepath.Join("dist", "vmlinux")
	initramfsRel := filepath.Join("dist", "initramfs.img")

	details.CompilerID, err = c.readCompiler(root, filepath.Join("dist", "kernel-headers.tar.gz"))
	if err != nil {
		return details, err
	}

	if err := embedFiles(params, func(mountDir string) error {
		homeDir := filepath.Join(mountDir, "root")

		if err := root.CopyFileTo(bzImageRel, filepath.Join(homeDir, "bzImage")); err != nil {
			return err
		}
		if err := root.CopyFileTo(vmlinuxRel, filepath.Join(homeDir, "vmlinux")); err != nil {
			return err
		}
		if err := root.CopyFileTo(initramfsRel, filepath.Join(homeDir, "initramfs.img")); err != nil {
			return err
		}

		return nil
	}); err != nil {
		return details, err
	}

	outputVmlinux := filepath.Join(params.OutputDir, "obj", "vmlinux")
	if err := root.CopyFileTo(vmlinuxRel, outputVmlinux); err != nil {
		return details, err
	}
	if err := root.CopyFileTo(initramfsRel, filepath.Join(params.OutputDir, "obj", "initrd")); err != nil {
		return details, err
	}
	if err := root.CopyFileTo(configRel, filepath.Join(params.OutputDir, "kernel.config")); err != nil {
		return details, err
	}
	if err := copyModuleFiles(root, "out", params.OutputDir); err != nil {
		return details, err
	}

	details.Signature, err = elfBinarySignature(outputVmlinux, params.Tracer)
	if err != nil {
		return details, fmt.Errorf("failed to generate signature: %w", err)
	}

	return details, nil
}

func (c cuttlefish) clean(params Params) error {
	if err := os.RemoveAll(filepath.Join(params.KernelDir, "out")); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(params.KernelDir, "dist"))
}
