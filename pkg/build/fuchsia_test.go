// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package build

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFuchsiaBuildSandboxed(t *testing.T) {
	osutil.RequireSandbox(t)
	outerDir := osutil.SandboxTempDir(t)
	outsideFile := filepath.Join(outerDir, "outside.txt")
	require.NoError(t, osutil.WriteFile(outsideFile, []byte("outside")))
	require.NoError(t, os.Chmod(outsideFile, 0600))

	kernelDir := filepath.Join(outerDir, "fuchsia")
	outputDir := filepath.Join(outerDir, "out")
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, "scripts")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(kernelDir, ".git")))
	require.NoError(t, osutil.WriteFile(filepath.Join(kernelDir, ".git", "config"), []byte("[core]\n")))
	require.NoError(t, osutil.MkdirAll(filepath.Join(outputDir, "obj")))

	fxScript := `#!/bin/sh
set -e
if [ "$(id -u)" = "0" ]; then
	echo "fx running as root" >&2
	exit 1
fi
if touch .git/tampered 2>/dev/null; then
	echo ".git is writable in fx" >&2
	exit 1
fi
if [ "$1" = "clean-build" ]; then
	mkdir -p out/x64/host_x64 out/x64/obj/build/images/fuchsia/fuchsia out/x64/kernel_x64-kasan
	printf 'zbi-in' > out/x64/fuchsia.zbi
	printf 'fvm-in' > out/x64/obj/build/images/fuchsia/fuchsia/fvm.blk
	printf 'elf-in' > out/x64/kernel_x64-kasan/zircon.elf
	printf 'mb-in' > out/x64/multiboot.bin
	cat > out/x64/host_x64/zbi << 'EOF'
#!/bin/sh
set -e
if [ "$(id -u)" = "0" ]; then
	echo "zbi running as root" >&2
	exit 1
fi
if touch .git/tampered 2>/dev/null; then
	echo ".git writable in zbi" >&2
	exit 1
fi
out=""
while [ "$#" -gt 0 ]; do
	if [ "$1" = "-o" ]; then
		out="$2"
		shift 2
		continue
	fi
	shift
done
printf 'zbi-out' > "$out"
EOF
	chmod +x out/x64/host_x64/zbi
	cat > out/x64/host_x64/fvm << 'EOF'
#!/bin/sh
set -e
if [ "$(id -u)" = "0" ]; then
	echo "fvm running as root" >&2
	exit 1
fi
if touch .git/tampered 2>/dev/null; then
	echo ".git writable in fvm" >&2
	exit 1
fi
printf -- '-extended' >> "$1"
EOF
	chmod +x out/x64/host_x64/fvm
fi
`
	require.NoError(t, osutil.WriteExecFile(filepath.Join(kernelDir, "scripts", "fx"), []byte(fxScript)))
	require.NoError(t, osutil.SandboxChown(kernelDir))

	// Staging directories must ignore a forbidden TMPDIR (such as /var/tmp).
	t.Setenv("TMPDIR", "/var/tmp")

	var fu fuchsia
	_, err := fu.build(Params{
		TargetOS:   targets.Fuchsia,
		TargetArch: targets.AMD64,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
	})
	require.NoError(t, err)

	initrd, err := os.ReadFile(filepath.Join(outputDir, "initrd"))
	require.NoError(t, err)
	assert.Equal(t, "zbi-out", string(initrd))

	image, err := os.ReadFile(filepath.Join(outputDir, "image"))
	require.NoError(t, err)
	assert.Equal(t, "fvm-in-extended", string(image))

	kernel, err := os.ReadFile(filepath.Join(outputDir, "kernel"))
	require.NoError(t, err)
	assert.Equal(t, "mb-in", string(kernel))

	assert.NoFileExists(t, filepath.Join(kernelDir, ".git", "tampered"))

	// Escaping symlink in multiboot.bin must fail extraction via SandboxRoot.
	require.NoError(t, os.Remove(filepath.Join(kernelDir, "out", "x64", "multiboot.bin")))
	require.NoError(t, os.Symlink(outsideFile, filepath.Join(kernelDir, "out", "x64", "multiboot.bin")))
	fxKeepLink := "#!/bin/sh\nexit 0\n"
	require.NoError(t, osutil.WriteExecFile(filepath.Join(kernelDir, "scripts", "fx"), []byte(fxKeepLink)))
	_, err = fu.build(Params{
		TargetOS:   targets.Fuchsia,
		TargetArch: targets.AMD64,
		KernelDir:  kernelDir,
		OutputDir:  outputDir,
	})
	require.Error(t, err)
}
