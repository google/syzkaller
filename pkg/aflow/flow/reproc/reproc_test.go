// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package reproc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"text/template"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/backend"
	"github.com/google/syzkaller/pkg/aflow/trajectory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatCFunc(t *testing.T) {
	ctx := aflow.NewTestContext(t)
	args := FormatCArgs{CandidateReproC: "int main() { return 0; }"}
	res, err := FormatCFunc(ctx, args)
	assert.NoError(t, err)
	assert.NotEmpty(t, res.FormattedReproC)
}

func TestTruncateLogFunc(t *testing.T) {
	ctx := aflow.NewTestContext(t)
	var straceLines []string
	for i := range 250 {
		straceLines = append(straceLines, fmt.Sprintf("syscall(%d) = 0", i))
	}
	args := TruncateLogArgs{
		ConsoleOutput:        "line1\nline2\nline3",
		StraceOutput:         strings.Join(straceLines, "\n"),
		CandidateCrashReport: "report",
	}
	res, err := TruncateLogFunc(ctx, args)
	assert.NoError(t, err)
	assert.Equal(t, "line1\nline2\nline3", res.TruncatedConsoleOutput)
	assert.Equal(t, "report", res.TruncatedCrashReport)
	gotLines := strings.Split(res.TruncatedStraceOutput, "\n")
	assert.Equal(t, 201, len(gotLines))
	assert.Equal(t, "syscall(0) = 0", gotLines[0])
	assert.Equal(t, "... [truncated 50 lines] ...", gotLines[100])
	assert.Equal(t, "syscall(249) = 0", gotLines[200])
}

func TestLoopControllerFunc(t *testing.T) {
	ctx := aflow.NewTestContext(t)

	// Case 1: Success.
	args := LoopControllerArgs{
		Feedback:             "good",
		TitleMatches:         true,
		CandidateReproduced:  true,
		FormattedReproC:      "code",
		CandidateBugTitle:    "title",
		CandidateCrashReport: "report",
	}
	res, err := LoopControllerFunc(ctx, args)
	assert.NoError(t, err)
	assert.Equal(t, "", res.ContinueSignal)
	assert.Equal(t, "code", res.ReproC)
	assert.True(t, res.Reproduced)
	assert.Equal(t, "good", res.EquivalenceAnalysis)

	// Case 2: Collision.
	args = LoopControllerArgs{
		Feedback:            "collision",
		TitleMatches:        false,
		CandidateReproduced: true,
		CandidateBugTitle:   "wrong title",
	}
	res, err = LoopControllerFunc(ctx, args)
	assert.NoError(t, err)
	assert.Equal(t, "continue", res.ContinueSignal)
	assert.Contains(t, res.OracleFeedback, "Collision detected")
	assert.Equal(t, "Collision detected: candidate reproducer triggered a crash with title \"wrong title\", "+
		"which does not match the expected bug.\ncollision", res.LatestOracleFeedback)

	// Case 3: Successful Probe Run.
	args = LoopControllerArgs{
		Feedback:             "probe successful",
		IsProbe:              true,
		TestError:            "",
		CandidateReproduced:  false,
		ProbePassed:          true,
		CapabilitiesVerified: false,
	}
	res, err = LoopControllerFunc(ctx, args)
	assert.NoError(t, err)
	assert.True(t, res.CapabilitiesVerified)

	// Case 4: Failed Probe Run due to compilation or run error.
	args = LoopControllerArgs{
		Feedback:             "probe failed",
		IsProbe:              true,
		TestError:            "compilation failed",
		CandidateReproduced:  false,
		ProbePassed:          false,
		CapabilitiesVerified: false,
	}
	res, err = LoopControllerFunc(ctx, args)
	assert.NoError(t, err)
	assert.False(t, res.CapabilitiesVerified)

	// Case 5: Preserve previously successful ProbeSuccessful state.
	args = LoopControllerArgs{
		Feedback:             "new run",
		IsProbe:              false,
		CandidateReproduced:  false,
		CapabilitiesVerified: true,
		OracleFeedback:       "=== Attempt 1 ===\nold run",
	}
	res, err = LoopControllerFunc(ctx, args)
	assert.NoError(t, err)
	assert.True(t, res.CapabilitiesVerified)
	assert.Equal(t, "=== Attempt 1 ===\nold run\n\n=== Attempt 2 ===\nnew run", res.OracleFeedback)
	assert.Equal(t, "new run", res.LatestOracleFeedback)

	// Case 6: Terminal error propagation.
	args = LoopControllerArgs{
		Feedback:            "hard environment failure",
		IsProbe:             true,
		CandidateReproduced: false,
		TerminalError:       "missing /dev/kvm",
	}
	res, err = LoopControllerFunc(ctx, args)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "terminal environment failure: missing /dev/kvm")
	assert.Equal(t, "", res.ContinueSignal)
}

func TestExtractCCode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "with c block",
			input:    "Here is the code:\n```c\nint main() { return 0; }\n```\nHope it works.",
			expected: "int main() { return 0; }\n",
		},
		{
			name:     "with plain block",
			input:    "Here is the code:\n```\nint main() { return 0; }\n```\nHope it works.",
			expected: "int main() { return 0; }\n",
		},
		{
			name:     "no block",
			input:    "int main() { return 0; }",
			expected: "int main() { return 0; }",
		},
		{
			name:     "multiple blocks",
			input:    "```c\nblock 1\n```\n```c\nblock 2\n```",
			expected: "block 1\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := extractCCode(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestValidateOracleOutputs(t *testing.T) {
	ctx := aflow.NewTestContext(t)

	// Case 1: Probe phase, success.
	state := OracleValidationState{IsProbe: true}
	res := OracleResult{ProbePassed: true}
	_, err := validateOracleOutputs(ctx, state, res)
	assert.NoError(t, err)

	// Case 2: Probe phase, failure without feedback or terminal error -> should fail validation.
	res = OracleResult{ProbePassed: false}
	_, err = validateOracleOutputs(ctx, state, res)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "you must provide Feedback explaining what failed")

	// Case 3: Probe phase, failure with feedback -> success.
	res = OracleResult{ProbePassed: false, Feedback: "some feedback"}
	_, err = validateOracleOutputs(ctx, state, res)
	assert.NoError(t, err)

	// Case 4: Probe phase, terminal error set but ProbePassed is true -> should fail validation.
	res = OracleResult{ProbePassed: true, TerminalError: "missing /dev/kvm"}
	_, err = validateOracleOutputs(ctx, state, res)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "TerminalError is set, so ProbePassed must be false")

	// Case 5: Repro phase, reproduced and matched -> success.
	state = OracleValidationState{IsProbe: false, CandidateReproduced: true}
	res = OracleResult{TitleMatches: true}
	_, err = validateOracleOutputs(ctx, state, res)
	assert.NoError(t, err)

	// Case 6: Repro phase, reproduced but collision without feedback -> should fail validation.
	res = OracleResult{TitleMatches: false}
	_, err = validateOracleOutputs(ctx, state, res)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "collision detected")
	assert.Contains(t, err.Error(), "you must provide Feedback")

	// Case 7: Repro phase, reproduced but collision with feedback -> success.
	res = OracleResult{TitleMatches: false, Feedback: "collision feedback"}
	_, err = validateOracleOutputs(ctx, state, res)
	assert.NoError(t, err)

	// Case 8: Repro phase, not reproduced and no feedback/terminal error -> should fail validation.
	state = OracleValidationState{IsProbe: false, CandidateReproduced: false}
	res = OracleResult{}
	_, err = validateOracleOutputs(ctx, state, res)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "reproduction failed")
	assert.Contains(t, err.Error(), "you must provide Feedback")
}

func TestPrepareTriggerBugDescription(t *testing.T) {
	ctx := aflow.NewTestContext(t)

	validTests := []struct {
		name         string
		targetDesc   string
		checkSymbols []string
		kernelConfig string
		wantDesc     string
	}{
		{
			name:         "no_sanitizers",
			targetDesc:   "  Inspect netlink_sendmsg for a bug.  \n",
			kernelConfig: "CONFIG_NET=y\n",
			wantDesc:     "Inspect netlink_sendmsg for a bug.",
		},
		{
			name:         "single_sanitizer_with_check_symbols",
			targetDesc:   "Inspect netlink_sendmsg for a bug.",
			checkSymbols: []string{"netlink_sendmsg.constprop.0", "__x64_sys_ioctl"},
			kernelConfig: "CONFIG_KASAN=y\n",
			wantDesc: `Inspect netlink_sendmsg for a bug.

The target kernel is built with KASAN. Aim for a failure this kernel can detect.`,
		},
		{
			name:         "multiple_sanitizers_deterministic_crlf_multiline",
			targetDesc:   "Investigate commit abc123:\n- removed lock check\n+ direct deref",
			kernelConfig: "CONFIG_UBSAN=y\r\nCONFIG_KMSAN=y\r\nCONFIG_KCSAN=y\r\nCONFIG_KASAN=y\r\n",
			wantDesc: `Investigate commit abc123:
- removed lock check
+ direct deref

The target kernel is built with KASAN, KMSAN, KCSAN, UBSAN. Aim for a failure this kernel can detect.`,
		},
		{
			name:       "comments_modules_and_substrings_ignored",
			targetDesc: "Inspect subsystem io_uring.",
			kernelConfig: strings.Join([]string{
				"# CONFIG_KASAN is not set",
				"CONFIG_KASAN=m",
				"CONFIG_KASAN_GENERIC=y",
				"CONFIG_KASAN_INLINE=y",
				"CONFIG_KMSAN=n",
				"CONFIG_UBSAN_BOUNDS=y",
			}, "\n"),
			wantDesc: "Inspect subsystem io_uring.",
		},
		{
			name:         "kmemleak_excluded",
			targetDesc:   "Inspect open.",
			kernelConfig: "CONFIG_DEBUG_KMEMLEAK=y\nCONFIG_KASAN=y\n",
			wantDesc: `Inspect open.

The target kernel is built with KASAN. Aim for a failure this kernel can detect.`,
		},
		{
			name:         "kmemleak_only_excluded",
			targetDesc:   "Inspect open.",
			kernelConfig: "CONFIG_DEBUG_KMEMLEAK=y\n",
			wantDesc:     "Inspect open.",
		},
	}

	for _, tc := range validTests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := prepareTriggerBugDescriptionFunc(ctx, prepareTriggerBugDescriptionArgs{
				TargetDescription: tc.targetDesc,
				CheckSymbols:      tc.checkSymbols,
				KernelConfig:      tc.kernelConfig,
			})
			require.NoError(t, err)
			assert.Equal(t, tc.wantDesc, res.BugDescription)
		})
	}

	invalidTests := []struct {
		name         string
		targetDesc   string
		checkSymbols []string
	}{
		{name: "empty_target", targetDesc: ""},
		{name: "whitespace_target", targetDesc: "  \n\t  "},
		{name: "empty_check_symbol", targetDesc: "ok", checkSymbols: []string{""}},
		{name: "space_check_symbol", targetDesc: "ok", checkSymbols: []string{"bad name"}},
		{name: "leading_digit_check_symbol", targetDesc: "ok", checkSymbols: []string{"123func"}},
		{name: "newline_check_symbol", targetDesc: "ok", checkSymbols: []string{"foo\nbar"}},
		{name: "trailing_dot_check_symbol", targetDesc: "ok", checkSymbols: []string{"open."}},
		{name: "second_invalid", targetDesc: "ok", checkSymbols: []string{"open", "bad name"}},
	}

	for _, tc := range invalidTests {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			_, err := prepareTriggerBugDescriptionFunc(ctx, prepareTriggerBugDescriptionArgs{
				TargetDescription: tc.targetDesc,
				CheckSymbols:      tc.checkSymbols,
				KernelConfig:      "CONFIG_KASAN=y\n",
			})
			require.Error(t, err)
			assert.True(t, aflow.IsFlowError(err), "expected FlowError for %s, got %v", tc.name, err)
		})
	}
}

func TestOracleInstruction(t *testing.T) {
	render := func(data map[string]any) string {
		t.Helper()
		tmpl, err := template.New("test").Option("missingkey=error").Parse(oracleInstruction)
		require.NoError(t, err)
		var buf bytes.Buffer
		require.NoError(t, tmpl.Execute(&buf, data))
		return buf.String()
	}

	// repro-c (TriggerBug == false) keeps exact-title wrap-up, equivalence, and expected-bug matching.
	for _, isProbe := range []bool{true, false} {
		for _, bugExplanation := range []string{"", "prior analysis"} {
			t.Run(fmt.Sprintf("repro_c/probe=%v/explanation=%v", isProbe, bugExplanation != ""), func(t *testing.T) {
				got := render(map[string]any{
					"IsProbe":        isProbe,
					"TriggerBug":     false,
					"BugExplanation": bugExplanation,
				})
				assert.Contains(t, got, "if the crash titles\n  match exactly")
				assert.NotContains(t, got, "matching the target described in the bug description")
				assert.NotContains(t, got, "'/dev/kmsg'")
				if bugExplanation != "" {
					assert.Contains(t, got, "evaluate crash equivalence")
					assert.NotContains(t, got, "as an initial hypothesis")
				} else {
					assert.NotContains(t, got, "Root Cause Analysis")
				}
				if !isProbe {
					assert.Contains(t, got, "Determine if the triggered crash matches the expected bug.")
					assert.NotContains(t, got, "manifesting in a caller or callee")
				}
			})
		}
	}

	// trigger-bug (TriggerBug == true) uses target-based matching and rejects console/sysrq writes.
	for _, isProbe := range []bool{true, false} {
		for _, bugExplanation := range []string{"", "initial hypothesis"} {
			t.Run(fmt.Sprintf("trigger_bug/probe=%v/explanation=%v", isProbe, bugExplanation != ""), func(t *testing.T) {
				got := render(map[string]any{
					"IsProbe":        isProbe,
					"TriggerBug":     true,
					"BugExplanation": bugExplanation,
				})
				assert.Contains(t, got, "matching the target described in the bug description")
				assert.Contains(t, got, "Never set 'TitleMatches' or 'ProbePassed' to true if 'Executed C Program' writes to")
				assert.Contains(t, got, "'/dev/kmsg'")
				assert.Contains(t, got, "'/proc/sysrq-trigger'")
				assert.Contains(t, got, "Kernel fault injection is allowed")
				assert.NotContains(t, got, "if the crash titles\n  match exactly")
				assert.NotContains(t, got, "evaluate crash equivalence")
				if bugExplanation != "" {
					assert.Contains(t, got, "as an initial hypothesis")
					assert.Contains(t, got, "do NOT use it to reject 'TitleMatches'")
				} else {
					assert.NotContains(t, got, "Root Cause Analysis")
				}
				if !isProbe {
					assert.Contains(t, got, "manifesting in a caller or callee")
					assert.NotContains(t, got, "Determine if the triggered crash matches the expected bug.")
				}
			})
		}
	}
}

func TestWorkflowRegistration(t *testing.T) {
	reproC := aflow.Flows[string(ai.WorkflowReproC)]
	require.NotNil(t, reproC)
	assert.Equal(t, true, reproC.Consts["NeedStrace"])
	assert.Equal(t, false, reproC.Consts["ConsoleOnlyCrash"])
	assert.Equal(t, false, reproC.Consts["TriggerBug"])

	triggerBug := aflow.Flows[string(ai.WorkflowTriggerBug)]
	require.NotNil(t, triggerBug)
	assert.Equal(t, true, triggerBug.Consts["NeedStrace"])
	assert.Equal(t, true, triggerBug.Consts["ConsoleOnlyCrash"])
	assert.Equal(t, true, triggerBug.Consts["TriggerBug"])
	assert.Equal(t, "", triggerBug.Consts["RootCauseAnalysis"])

	// Verify embedded commonInputs and optional CheckSymbols work with aflow checkInputs.
	common := map[string]any{
		"AgentName":    "agent",
		"TargetOS":     "linux",
		"TargetArch":   "amd64",
		"KernelRepo":   "https://example.com/linux.git",
		"KernelCommit": "0123456789abcdef",
		"KernelConfig": "CONFIG_KASAN=y\n",
		"Image":        "/tmp/image",
		"Type":         "qemu",
		"VM":           json.RawMessage("{}"),
		"Syzkaller":    "/tmp/syz",
		"StraceBin":    "/usr/bin/strace",
	}
	reproCInputs := map[string]any{"BugDescription": "bug"}
	maps.Copy(reproCInputs, common)
	triggerBugInputs := map[string]any{"TargetDescription": "Inspect netlink_sendmsg for a bug."}
	maps.Copy(triggerBugInputs, common)
	triggerBugWithCheckSymbols := map[string]any{
		"TargetDescription": "Inspect netlink_sendmsg for a bug.",
		"CheckSymbols":      []string{"netlink_sendmsg"},
	}
	maps.Copy(triggerBugWithCheckSymbols, common)
	for _, tc := range []struct {
		name   string
		flow   *aflow.Flow
		inputs map[string]any
	}{
		{name: "repro-c", flow: reproC, inputs: reproCInputs},
		{name: "trigger-bug", flow: triggerBug, inputs: triggerBugInputs},
		{name: "trigger-bug-with-check-symbols", flow: triggerBug, inputs: triggerBugWithCheckSymbols},
	} {
		t.Run("inputs/"+tc.name, func(t *testing.T) {
			_, err := tc.flow.Execute(context.Background(), tc.inputs, aflow.ExecuteOptions{
				Provider: &dummyProvider{},
				OnEvent:  func(span *trajectory.Span) error { return nil },
			})
			require.ErrorContains(t, err, "stop before LLM")
		})
	}
}

func TestOnMaxAttemptsNotReproduced(t *testing.T) {
	aflow.TestAction(t, onMaxAttemptsNotReproduced, "", struct{}{},
		notReproducedResult{Reproduced: false, OtherCrashReports: nil}, "")
}

type dummyProvider struct{}

func (p *dummyProvider) Client(ctx context.Context) (backend.Client, error) {
	return nil, errors.New("stop before LLM")
}

func (p *dummyProvider) Models(ctx context.Context) ([]string, error) { return nil, nil }

func (p *dummyProvider) ResolveModels(category backend.ModelCategory) []string {
	return []string{"model1"}
}

func (p *dummyProvider) Close() error { return nil }
