// Copyright 2015 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package csource

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/syzkaller/executor"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/testutil"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	// csource tests consume too much memory under race detector (>1GB),
	// and periodically timeout on Travis. So we skip them.
	if testutil.RaceEnabled {
		for _, arg := range os.Args[1:] {
			if strings.Contains(arg, "-test.short") {
				fmt.Printf("skipping race testing in short mode\n")
				os.Exit(0)
			}
		}
	}
}

func TestGenerate(t *testing.T) {
	t.Parallel()
	checked := make(map[string]bool)
	for _, target := range prog.AllTargets() {
		// Auto-generated descriptions currently do not properly mark arch-specific syscalls, see
		// https://github.com/google/syzkaller/issues/5410#issuecomment-3570190241.
		// Until it's fixed, let's remove these syscalls from csource tests.
		ct := target.NoAutoChoiceTable()
		sysTarget := targets.Get(target.OS, target.Arch)
		if runtime.GOOS != sysTarget.BuildOS {
			continue
		}
		t.Run(target.OS+"/"+target.Arch, func(t *testing.T) {
			if err := sysTarget.BrokenCompiler; err != "" {
				t.Skipf("target compiler is broken: %v", err)
			}
			full := !checked[target.OS]
			if full || !testing.Short() {
				checked[target.OS] = true
				t.Parallel()
				testTarget(t, target, full, ct)
			}
			testPseudoSyscalls(t, target, ct)
		})
	}
}

func testPseudoSyscalls(t *testing.T, target *prog.Target, ct *prog.ChoiceTable) {
	// Use options that are as minimal as possible.
	// We want to ensure that the code can always be compiled.
	opts := Options{
		Slowdown: 1,
	}
	rs := testutil.RandSource(t)
	for _, meta := range target.PseudoSyscalls() {
		if meta.Attrs.KFuzzTest {
			// KFuzzTest syscalls are generated and serialized in a very special way.
			continue
		}
		p := target.GenSampleProg(meta, rs, ct)
		t.Run(fmt.Sprintf("single_%s", meta.CallName), func(t *testing.T) {
			t.Parallel()
			testOne(t, p, opts)
		})
	}
}

func testTarget(t *testing.T, target *prog.Target, full bool, ct *prog.ChoiceTable) {
	rs := testutil.RandSource(t)
	p := target.Generate(rs, 10, ct)
	// Turns out that fully minimized program can trigger new interesting warnings,
	// e.g. about NULL arguments for functions that require non-NULL arguments in syz_ functions.
	// We could append both AllSyzProg as-is and a minimized version of it,
	// but this makes the NULL argument warnings go away (they showed up in ".constprop" versions).
	// Testing 2 programs takes too long since we have lots of options permutations and OS/arch.
	// So we use the as-is in short tests and minimized version in full tests.
	syzProg := target.GenerateAllSyzProg(rs, ct)
	var opts []Options
	if !full || testing.Short() {
		p.Calls = append(p.Calls, syzProg.Calls...)
		opts = allOptionsSingle(target.OS)
		opts = append(opts, ExecutorOpts)
	} else {
		minimized, _ := prog.Minimize(syzProg, -1, prog.MinimizeCorpus, func(p *prog.Prog, call int) bool {
			return len(p.Calls) == len(syzProg.Calls)
		})
		p.Calls = append(p.Calls, minimized.Calls...)
		opts = allOptionsPermutations(target.OS)
	}
	// Test various call properties.
	if len(p.Calls) > 0 {
		p.Calls[0].Props.FailNth = 1
	}
	if len(p.Calls) > 1 {
		p.Calls[1].Props.Async = true
	}
	if len(p.Calls) > 2 {
		p.Calls[2].Props.Rerun = 4
	}
	for opti, opts := range opts {
		if testing.Short() && opts.HandleSegv {
			// HandleSegv can radically increase compilation time/memory consumption on large programs.
			// For example, for one program captured from this test enabling HandleSegv increases
			// compilation time from 1.94s to 104.73s and memory consumption from 136MB to 8116MB.
			continue
		}
		t.Run(fmt.Sprintf("%v", opti), func(t *testing.T) {
			t.Parallel()
			testOne(t, p, opts)
		})
	}
}

var failedTests atomic.Uint32

func testOne(t *testing.T, p *prog.Prog, opts Options) {
	// Each failure produces lots of output (including full C source).
	// Frequently lots of tests fail at the same, which produces/tmp/log
	// tens of thounds of lines of output. Limit amount of output.
	maxFailures := uint32(10)
	if os.Getenv("CI") != "" {
		maxFailures = 1
	}
	if failedTests.Load() > maxFailures {
		return
	}
	src, err := Write(p, opts)
	if err != nil {
		if failedTests.Add(1) > maxFailures {
			t.Fatal()
		}
		t.Logf("opts: %+v\nprogram:\n%s", opts, p.Serialize())
		t.Fatalf("%v", err)
	}
	// Executor headers are embedded into the C source. Make sure there are no leftover include guards.
	matches := regexp.MustCompile(`(?m)^#define\s+\S+_H\s*\n`).FindAllString(string(src), -1)
	require.Empty(t, matches, "source contains leftover include guards: %v\nopts: %+v\nprogram:\n%s",
		matches, opts, p.Serialize())
	bin, err := Build(p.Target, src)
	if err != nil {
		if failedTests.Add(1) > maxFailures {
			t.Fatal()
		}
		t.Logf("opts: %+v\nprogram:\n%s", opts, p.Serialize())
		t.Fatalf("%v", err)
	}
	defer os.Remove(bin)
}

func TestExecutorMacros(t *testing.T) {
	// Ensure that executor does not mis-spell any of the SYZ_* macros.
	target, _ := prog.GetTarget(targets.TestOS, targets.TestArch64)
	p := target.Generate(rand.NewSource(0), 1, target.DefaultChoiceTable())
	expected := commonDefines(p, Options{})
	expected["SYZ_EXECUTOR"] = true
	expected["SYZ_HAVE_SETUP_LOOP"] = true
	expected["SYZ_HAVE_RESET_LOOP"] = true
	expected["SYZ_HAVE_SETUP_TEST"] = true
	expected["SYZ_TEST_COMMON_EXT_EXAMPLE"] = true
	macros := regexp.MustCompile("SYZ_[A-Za-z0-9_]+").FindAllString(string(executor.CommonHeader), -1)
	for _, macro := range macros {
		if strings.HasPrefix(macro, "SYZ_HAVE_") {
			continue
		}
		assert.Contains(t, expected, macro)
	}
}

func TestSource(t *testing.T) {
	t.Parallel()

	target32, err := prog.GetTarget(targets.TestOS, targets.TestArch32)
	if err != nil {
		t.Fatal(err)
	}

	target64, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	if err != nil {
		t.Fatal(err)
	}

	type Test struct {
		input  string
		output string
		target *prog.Target // target64 by default.
	}
	tests := []Test{
		{
			input: `
r0 = csource0(0x1)
csource1(r0)
`,
			output: `
res = syscall(SYS_csource0, /*num=*/1);
if (res != -1)
	r[0] = res;
syscall(SYS_csource1, /*fd=*/r[0]);
`,
		},
		{
			input: `
csource2(&AUTO="12345678")
csource3(&AUTO)
csource4(&AUTO)
csource5(&AUTO)
csource6(&AUTO)
`,
			output: fmt.Sprintf(`
NONFAILING(memcpy((void*)0x%x, "\x12\x34\x56\x78", 4));
syscall(SYS_csource2, /*buf=*/0x%xul);
NONFAILING(memset((void*)0x%x, 0, 10));
syscall(SYS_csource3, /*buf=*/0x%xul);
NONFAILING(memset((void*)0x%x, 48, 10));
syscall(SYS_csource4, /*buf=*/0x%xul);
NONFAILING(memcpy((void*)0x%x, "0101010101", 10));
syscall(SYS_csource5, /*buf=*/0x%xul);
NONFAILING(memcpy((void*)0x%x, "101010101010", 12));
syscall(SYS_csource6, /*buf=*/0x%xul);
`,
				target64.DataOffset+0x40, target64.DataOffset+0x40,
				target64.DataOffset+0x80, target64.DataOffset+0x80,
				target64.DataOffset+0xc0, target64.DataOffset+0xc0,
				target64.DataOffset+0x100, target64.DataOffset+0x100,
				target64.DataOffset+0x140, target64.DataOffset+0x140),
		},
		{
			input: `
csource7(0x0)
csource7(0x1)
csource7(0x2)
csource7(0x3)
csource7(0x4)
csource7(0x5)
`,
			output: `
syscall(SYS_csource7, /*flag=*/0ul);
syscall(SYS_csource7, /*flag=BIT_0*/1ul);
syscall(SYS_csource7, /*flag=BIT_1*/2ul);
syscall(SYS_csource7, /*flag=BIT_0_AND_1*/3ul);
syscall(SYS_csource7, /*flag=*/4ul);
syscall(SYS_csource7, /*flag=BIT_0|0x4*/5ul);
`,
		},

		{
			input: `
csource0(0xffffffff)
csource8(0xffffffffffffffff)
`,
			output: `
syscall(SYS_csource0, /*num=*/(intptr_t)-1);
syscall(SYS_csource8, /*num=*/(intptr_t)-1);
`,
		},
		{
			input: `
csource0(0xffffffff)
csource8(0xffffffffffffffff)
`,
			output: `
syscall(SYS_csource0, /*num=*/(intptr_t)-1);
syscall(SYS_csource8, /*num=*/(intptr_t)-1);
`,
			target: target32,
		},
	}
	for i, test := range tests {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if test.target == nil {
				test.target = target64
			}
			p, err := test.target.Deserialize([]byte(test.input), prog.Strict)
			require.NoError(t, err)
			ctx := &context{
				p:         p,
				target:    test.target,
				sysTarget: targets.Get(test.target.OS, test.target.Arch),
			}
			// Disable comment generation, as it's not the focus of these tests.
			// This simplifies the expected output. For tests covering comments, see
			// /pkg/csource/syscall_generation_test.go.
			calls, _, err := ctx.generateProgCalls(p, false, false)
			require.NoError(t, err)
			got := regexp.MustCompile(`(\n|^)\t`).ReplaceAllString(strings.Join(calls, ""), "\n")
			require.True(t, test.output == got, "input:\n%v\nwant:\n%v\ngot:\n%v", test.input, test.output, got)
		})
	}
}

func TestPostProcessCallRewriteWordAnchored(t *testing.T) {
	t.Parallel()
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	ctx := &context{
		opts:      Options{HandleSegv: true},
		target:    target,
		sysTarget: targets.Get(target.OS, target.Arch),
	}
	// The call-rewrite replacements (fail/exitf/debug/doexit/PRINTF/NONFAILING)
	// are word-anchored, so a helper whose name ends in one of those tokens (e.g.
	// a *_mp_fail() or *_doexit() function) is left intact while the real
	// fail()/exitf()/debug()/doexit() calls are rewritten or stripped.
	const in = `static long test_mp_fail(long a)
{
	return a;
}

void repro(void)
{
	fail("boom");
	exitf("bye");
	debug("dbg");
	doexit(2);
	test_mp_fail(1);
	my_doexit(0);
}
`
	got := string(ctx.postProcess([]byte(in)))
	// The helper whose name ends in "fail" must survive intact.
	assert.Contains(t, got, "test_mp_fail(long a)")
	assert.Contains(t, got, "test_mp_fail(1)")
	// Real fail()/exitf() calls are still rewritten to exit(1).
	assert.NotContains(t, got, `fail("boom")`)
	assert.NotContains(t, got, `exitf("bye")`)
	assert.Equal(t, 2, strings.Count(got, "exit(1);"))
	// debug() calls are still stripped.
	assert.NotContains(t, got, `debug("dbg")`)
	// A helper ending in "doexit" survives; a real doexit() is rewritten to exit().
	assert.Contains(t, got, "my_doexit(0)")
	assert.NotContains(t, got, "my_exit(0)")
	assert.Contains(t, got, "exit(2);")
}

func generateSandboxFunctionSignatureTestCase(t *testing.T, sandbox string, sandboxArg int, expected, message string) {
	actual := generateSandboxFunctionSignature(sandbox, sandboxArg)
	assert.Equal(t, actual, expected, message)
}

func TestGenerateSandboxFunctionSignature(t *testing.T) {
	// This test-case intentionally omits the following edge cases:
	// - sandbox name as whitespaces, tabs
	// - control chars \r, \n and unprintables
	// - unsuitable chars - punctuation, emojis, '#', '*', etc
	// - character case mismatching function prototype defined in common_linux.h.
	//   For example 'do_sandbox_android' and 'AnDroid'.
	// - non english letters, unicode compound characters
	// and focuses on correct handling of sandboxes supporting and not 'sandbox_arg'
	// config setting.
	generateSandboxFunctionSignatureTestCase(t,
		"",        // sandbox name
		0,         // sandbox arg
		"loop();", // expected
		"Empty sandbox name should produce 'loop();'")

	generateSandboxFunctionSignatureTestCase(t,
		"abrakadabra",               // sandbox name
		0,                           // sandbox arg
		"do_sandbox_abrakadabra();", // expected
		"Empty sandbox name should produce 'loop();'")

	generateSandboxFunctionSignatureTestCase(t,
		"android",                    // sandbox name
		-1234,                        // sandbox arg
		"do_sandbox_android(-1234);", // expected
		"Android sandbox function requires an argument")
}

func TestWriteLLM(t *testing.T) {
	t.Parallel()
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	sysTarget := targets.Get(target.OS, target.Arch)
	if sysTarget.BrokenCompiler != "" {
		t.Skipf("compiler is broken: %v", sysTarget.BrokenCompiler)
	}

	p, err := target.Deserialize([]byte(`
r0 = csource0(0x1)
csource1(r0)
`), prog.Strict)
	require.NoError(t, err)

	src, err := WriteLLM(p)
	require.NoError(t, err)
	require.NotEmpty(t, src)

	require.Contains(t, string(src), "csource0 arguments:")
	require.NotContains(t, string(src), "loop()")
	require.NotContains(t, string(src), "do_sandbox_")

	mainIndex := strings.Index(string(src), "int main(")
	syscallIndex := strings.LastIndex(string(src), "csource0")
	require.NotEqual(t, -1, syscallIndex, "csource0 call not found in output")

	require.Greater(t, syscallIndex, mainIndex, "syscall appears before main()!")

	bin, err := Build(p.Target, src)
	require.NoError(t, err)
	defer os.Remove(bin)
}

func TestWriteLLM_PreservesInjectionCalls(t *testing.T) {
	t.Parallel()
	sysTarget := targets.Get(targets.Linux, targets.AMD64)
	if runtime.GOOS != sysTarget.BuildOS || sysTarget.BrokenCompiler != "" {
		t.Skipf("cannot preprocess linux/amd64 on %v (broken compiler: %v)", runtime.GOOS, sysTarget.BrokenCompiler)
	}
	target, err := prog.GetTarget(targets.Linux, targets.AMD64)
	require.NoError(t, err)

	p, err := target.Deserialize([]byte(`
syz_emit_ethernet(0x10, &(0x7f0000000100)=ANY=[@ANYBLOB="ffffffffffffaabbccddeeff88ca5b50"], 0x0)
syz_extract_tcp_res(&(0x7f0000000200), 0x1, 0x1)
syz_emit_vhci(&(0x7f0000000300)=ANY=[@ANYBLOB="040100"], 0x3)
`), prog.NonStrict)
	require.NoError(t, err)

	llmSrc, err := WriteLLM(p)
	require.NoError(t, err)
	assert.Contains(t, string(llmSrc), "syz_emit_ethernet(")
	assert.Contains(t, string(llmSrc), "syz_extract_tcp_res(")
	assert.Contains(t, string(llmSrc), "syz_emit_vhci(")
	assert.NotContains(t, string(llmSrc), "initialize_tun")
	assert.NotContains(t, string(llmSrc), "do_sandbox_")

	// Regular Write still filters these calls when NetInjection/VhciInjection are disabled.
	plainSrc, err := Write(p, Options{Sandbox: "", Procs: 1, Slowdown: 1})
	require.NoError(t, err)
	assert.NotContains(t, string(plainSrc), "syz_emit_ethernet(")
	assert.NotContains(t, string(plainSrc), "syz_extract_tcp_res(")
	assert.NotContains(t, string(plainSrc), "syz_emit_vhci(")
}

func TestBuildSandbox(t *testing.T) {
	osutil.RequireSandbox(t)
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64)
	require.NoError(t, err)
	if broken := targets.Get(target.OS, target.Arch).BrokenCompiler; broken != "" {
		t.Skipf("target compiler is broken: %v", broken)
	}

	bin, err := Build(target, []byte("int main(void) { return 0; }\n"))
	require.NoError(t, err)
	assert.False(t, osutil.IsSandboxOwned(t, bin))
	out, err := osutil.RunCmd(time.Minute, "", bin)
	require.NoError(t, err, "output: %s", out)
	require.NoError(t, os.Remove(bin))

	// The compiler must not be able to read host files outside the sandbox via #include or .incbin.
	// Use 0644 in a world-traversable dir so DAC alone would permit uid=2000 to read it without bwrap.
	secret := filepath.Join(osutil.SandboxTempDir(t), "secret.h")
	const secretContent = "TOP_SECRET_MARKER_VALUE"
	require.NoError(t, os.WriteFile(secret, []byte(secretContent+"\n"), 0644))
	includeSrc := fmt.Sprintf("#include %q\nint main(void) { return 0; }\n", secret)
	incbinSrc := fmt.Sprintf("__asm__(%q);\nint main(void) { return 0; }\n", fmt.Sprintf(".incbin %q", secret))
	for _, src := range []string{includeSrc, incbinSrc} {
		leakedBin, err := Build(target, []byte(src))
		if err == nil {
			require.NoError(t, os.Remove(leakedBin))
		}
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secretContent)
	}

	// A forbidden $TMPDIR (e.g. /var/tmp) must not break sandboxed compilation.
	t.Run("tmpdir_var_tmp", func(t *testing.T) {
		t.Setenv("TMPDIR", "/var/tmp")
		varTmpBin, err := Build(target, []byte("int main(void) { return 0; }\n"))
		require.NoError(t, err)
		defer os.Remove(varTmpBin)
		out, err := osutil.RunCmd(time.Minute, "", varTmpBin)
		require.NoError(t, err, "output: %s", out)
	})

	// Sanity-check that incbinSrc is valid C/asm that embeds secretContent when unsandboxed.
	t.Run("disabled", func(t *testing.T) {
		t.Setenv("SYZ_DISABLE_SANDBOXING", "yes")
		leakedBin, err := Build(target, []byte(incbinSrc))
		require.NoError(t, err)
		defer os.Remove(leakedBin)
		binData, err := os.ReadFile(leakedBin)
		require.NoError(t, err)
		assert.Contains(t, string(binData), secretContent)
	})
}
