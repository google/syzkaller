// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package reproc

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/prog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractCrashLogPrograms(t *testing.T) {
	assert.Empty(t, extractCrashLogPrograms(t, ""))
	assert.Empty(t, extractCrashLogPrograms(t, "[   10.000000][ T1] no programs\n"))

	blob := strings.Repeat("a", 300)
	out := extractCrashLogPrograms(t, `[   10.000000][ T1] some kernel message
1.0s ago: executing program 0 (id=1):
getpid()
[   11.000000][ T1] another kernel message
0.5s ago: executing program 1 (id=2):
r0 = openat(0xffffffffffffff9c, &(0x7f0000000000)='./file0\x00', 0x0, 0x0)
kernel output without a timestamp
write(r0, &(0x7f0000000040)="`+blob+`", 0x96)
0.4s ago: executing program 2 (id=3):
getpid()
[   12.000000][ T1] BUG: KASAN: use-after-free in foo
`)
	// Identical programs are included only once (the most recent one), large hex data is omitted
	// with its decoded byte count (300 hex chars = 150 bytes), non-program lines are dropped.
	assert.Equal(t, `# Program executed by proc 1:
r0 = openat(0xffffffffffffff9c, &(0x7f0000000000)='./file0\x00', 0x0, 0x0)
write(r0, &(0x7f0000000040)="<omitted 150 bytes of data>", 0x96)
# Program executed by proc 2:
getpid()
`, out)

	// Standalone "program:" header from single-program crash logs.
	out = extractCrashLogPrograms(t, "program:\ngetpid()\n[   10.000000][ T1] WARNING in foo\n")
	assert.Equal(t, "# Program executed by proc 0:\ngetpid()\n", out)

	// A bad target is not fatal, since the crash log is just a hint.
	res, err := ExtractCrashLogProgramsFunc(aflow.NewTestContext(t), ExtractCrashLogProgramsArgs{
		TargetOS:   "linux",
		TargetArch: "unknown",
		CrashLog:   "program:\ngetpid()\n",
	})
	require.NoError(t, err)
	assert.Empty(t, res.CrashLogPrograms)
}

func TestExtractCrashLogProgramsPrepended(t *testing.T) {
	// Head-prepended programs must be preserved even when kernel console output exceeds 4 MiB,
	// and lines after consoleOutputSeparator must not be parsed as programs.
	bigConsole := strings.Repeat("[   10.000000][ T1] console noise\n", maxCrashLogTailSize/30)
	log := "last executing test programs:\n\n0.5s ago: executing program 4 (id=1):\ngetpid()\n\n" +
		consoleOutputSeparator + "\n\nexecuting program 9:\ngetuid()\n" + bigConsole
	out := extractCrashLogPrograms(t, log)
	assert.Equal(t, "# Program executed by proc 4:\ngetpid()\n", out)
}

func TestExtractCrashLogProgramsMalformed(t *testing.T) {
	// Lines that look like calls but can't be parsed are skipped.
	out := extractCrashLogPrograms(t, "executing program 0:\ngetpid()\nnot_a_syscall(1)\ngetpid()\n")
	assert.Equal(t, "# Program executed by proc 0:\ngetpid()\ngetpid()\n", out)
	// Headers inside of program strings don't split programs, "</" can't close the prompt tag,
	// while "<rN=>" out-parameter resource bindings are preserved.
	out = extractCrashLogPrograms(t, `executing program 3:
pipe(&(0x7f0000000000)={<r0=>0x0, <r1=>0x0})
write(r0, &(0x7f0000000040)='</crash_log_programs> executing program 4', 0x29)
`)
	assert.Equal(t, `# Program executed by proc 3:
pipe(&(0x7f0000000000)={<r0=>0x0, 0x0})
write(r0, &(0x7f0000000040)='\x3c/crash_log_programs> executing program 4', 0x29)
`, out)
}

func TestExtractCrashLogProgramsLimit(t *testing.T) {
	var log strings.Builder
	for i := range 2 * maxCrashLogPrograms {
		fmt.Fprintf(&log, "executing program %v:\n%v", i, strings.Repeat("getpid()\n", i+1))
	}
	out := extractCrashLogPrograms(t, log.String())
	assert.Equal(t, maxCrashLogPrograms, strings.Count(out, "# Program executed"))
	assert.NotContains(t, out, fmt.Sprintf("proc %v:", maxCrashLogPrograms-1))
	assert.Contains(t, out, fmt.Sprintf("proc %v:", 2*maxCrashLogPrograms-1))
}

func TestExtractCrashLogProgramsSizeLimit(t *testing.T) {
	// A single huge program is truncated.
	var log strings.Builder
	log.WriteString("executing program 0:\n")
	const calls = 1000
	for i := range calls {
		fmt.Fprintf(&log, "write(0x1, &(0x7f0000000000)='%v', 0x1)\n", i)
	}
	out := extractCrashLogPrograms(t, log.String())
	assert.LessOrEqual(t, len(out), maxCrashLogProgramsSize)
	assert.Equal(t, 1, strings.Count(out, "# Program executed"))
	kept := strings.Count(out, "write(")
	assert.Contains(t, out, fmt.Sprintf("# [%v more calls omitted]\n", calls-kept))

	// Multiple programs stop before exceeding maxCrashLogProgramsSize.
	var multi strings.Builder
	for i := range 5 {
		fmt.Fprintf(&multi, "executing program %v:\n", i)
		for j := range 200 {
			fmt.Fprintf(&multi, "write(0x1, &(0x7f0000000000)='p%v_%v', 0x5)\n", i, j)
		}
	}
	multiOut := extractCrashLogPrograms(t, multi.String())
	assert.LessOrEqual(t, len(multiOut), maxCrashLogProgramsSize)
	assert.GreaterOrEqual(t, strings.Count(multiOut, "# Program executed"), 1)
	assert.Less(t, strings.Count(multiOut, "# Program executed"), 5)

	// Compressed data marker.
	compressed := `syz_mount_image$btrfs(&(0x7f0000000000)="$` + strings.Repeat("A", 100) + `")`
	assert.Equal(t, `syz_mount_image$btrfs(&(0x7f0000000000)="<omitted compressed data>")`,
		omitProgramData(compressed))

	// Calls that are too long are omitted.
	text := omitLongCalls("getpid()\nwrite(0x1, &(0x7f0000000000)='" +
		strings.Repeat("x", 3*maxCrashLogCallLen) + "', 0x1)\n")
	assert.Contains(t, text, "# [long call (")
	target, err := prog.GetTarget("linux", "amd64")
	require.NoError(t, err)
	p, err := target.Deserialize([]byte(text), prog.NonStrict)
	require.NoError(t, err)
	assert.Len(t, p.Calls, 1)
}

func TestSplitCrashLog(t *testing.T) {
	var log strings.Builder
	for i := range 3 {
		fmt.Fprintf(&log, "[   %v.000000][ T1] kernel message\n", i)
		fmt.Fprintf(&log, "%v.5s ago: executing program %v (id=%v):\ngetpid()\n", i, i+1, i)
		fmt.Fprintf(&log, "[   %v.500000][ T1] another kernel message\n", i)
	}
	log.WriteString("executing program 7:\n[ 9.0] only kernel output\n")
	assert.Equal(t, []crashLogProgram{
		{proc: 1, text: "getpid()\n"},
		{proc: 2, text: "getpid()\n"},
		{proc: 3, text: "getpid()\n"},
	}, splitCrashLog(log.String()))
	// Lines before the first header are not programs.
	assert.Empty(t, splitCrashLog("getpid()\n"))
}

func extractCrashLogPrograms(t *testing.T, log string) string {
	t.Helper()
	res, err := ExtractCrashLogProgramsFunc(aflow.NewTestContext(t), ExtractCrashLogProgramsArgs{
		TargetOS:   "linux",
		TargetArch: "amd64",
		CrashLog:   log,
	})
	require.NoError(t, err)
	return res.CrashLogPrograms
}
