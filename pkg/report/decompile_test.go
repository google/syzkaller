// Copyright 2021 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package report

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseObjdumpOutput(t *testing.T) {
	rawResponse := `
/tmp/binary:     file format binary


Disassembly of section .data:

00000000 <.data>:
   0:   55                      push   %ebp
   1:   53                      push   %ebx
   2:   31 c0                   xor    %eax,%eax
   4:   e8 f5 bf f7 ff          call   0xfff7bffe
   9:   ff                      (bad)
`
	opcodes := objdumpParseOutput([]byte(rawResponse))
	expected := []DecompiledOpcode{
		{
			Offset:          0,
			Instruction:     "push   %ebp",
			FullDescription: "   0:   55                      push   %ebp",
		},
		{
			Offset:          1,
			Instruction:     "push   %ebx",
			FullDescription: "   1:   53                      push   %ebx",
		},
		{
			Offset:          2,
			Instruction:     "xor    %eax,%eax",
			FullDescription: "   2:   31 c0                   xor    %eax,%eax",
		},
		{
			Offset:          4,
			Instruction:     "call   0xfff7bffe",
			FullDescription: "   4:   e8 f5 bf f7 ff          call   0xfff7bffe",
		},
		{
			Offset:          9,
			Instruction:     "(bad)",
			IsBad:           true,
			FullDescription: "   9:   ff                      (bad)",
		},
	}
	if !reflect.DeepEqual(opcodes, expected) {
		t.Errorf("expected: %#v, got: %#v", expected, opcodes)
	}
}

func TestDecompileOpcodesSandbox(t *testing.T) {
	osutil.RequireSandbox(t)
	target := targets.Get(targets.Linux, targets.AMD64)

	t.Run("real", func(t *testing.T) {
		// Verify decompilation works even when $TMPDIR points to a bwrap-forbidden path.
		t.Setenv("TMPDIR", "/var/tmp")
		opcodes, err := DecompileOpcodes([]byte{0x55, 0x53, 0x31, 0xc0}, 0, target)
		require.NoError(t, err)
		require.Len(t, opcodes, 3)
		assert.Equal(t, "push   %rbp", opcodes[0].Instruction)
		assert.Equal(t, "push   %rbx", opcodes[1].Instruction)
		assert.Equal(t, "xor    %eax,%eax", opcodes[2].Instruction)
	})

	t.Run("isolation", func(t *testing.T) {
		dir := osutil.SandboxTempDir(t)
		secret := filepath.Join(dir, "secret")
		require.NoError(t, os.WriteFile(secret, []byte("topsecret"), 0644))

		stubObjdump := filepath.Join(dir, "fake-objdump")
		script := fmt.Sprintf(`#!/bin/sh
set -eu
for last; do true; done
[ "$(id -u)" != "0" ]
[ "$(cat "$last")" = "U" ]
[ ! -e '%s' ]
! (echo x >> "$last") 2>/dev/null
cat <<'EOF'
   0:   55                      push   %%rbp
EOF
`, secret)
		require.NoError(t, osutil.WriteExecFile(stubObjdump, []byte(script)))

		stubTarget := *target
		stubTarget.Objdump = stubObjdump
		opcodes, err := DecompileOpcodes([]byte{0x55}, 0, &stubTarget)
		require.NoError(t, err)
		require.Len(t, opcodes, 1)
		assert.Equal(t, "push   %rbp", opcodes[0].Instruction)
	})

	t.Run("disabled", func(t *testing.T) {
		t.Setenv("SYZ_DISABLE_SANDBOXING", "yes")
		opcodes, err := DecompileOpcodes([]byte{0x55}, 0, target)
		require.NoError(t, err)
		require.Len(t, opcodes, 1)
		assert.Equal(t, "push   %rbp", opcodes[0].Instruction)
	})
}
