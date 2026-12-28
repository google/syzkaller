// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package patching

import (
	"testing"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidatePatchReviewerOutputs(t *testing.T) {
	tests := []struct {
		name      string
		outputs   patchReviewerOutputs
		wantError string
	}{
		{
			name: "approved with no comments",
			outputs: patchReviewerOutputs{
				ReviewApproved: true,
				ReviewComments: nil,
			},
		},
		{
			name: "rejected with comments",
			outputs: patchReviewerOutputs{
				ReviewApproved: false,
				ReviewComments: []string{"fix memory leak"},
			},
		},
		{
			name: "rejected with empty comments",
			outputs: patchReviewerOutputs{
				ReviewApproved: false,
				ReviewComments: []string{},
			},
			wantError: "ReviewComments cannot be empty when ReviewApproved is false",
		},
		{
			name: "rejected with whitespace comments",
			outputs: patchReviewerOutputs{
				ReviewApproved: false,
				ReviewComments: []string{"   ", "\t"},
			},
			wantError: "ReviewComments cannot be empty when ReviewApproved is false",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := validatePatchReviewerOutputs(nil, struct{}{}, tt.outputs)
			if tt.wantError != "" {
				require.EqualError(t, err, tt.wantError)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.outputs, got)
			}
		})
	}
}

func TestEvaluatePatchReview(t *testing.T) {
	tests := []struct {
		name       string
		args       patchReviewerOutputs
		wantResult reviewEvaluation
	}{
		{
			name: "approved",
			args: patchReviewerOutputs{
				ReviewApproved: true,
				ReviewComments: []string{"minor note"},
			},
			wantResult: reviewEvaluation{},
		},
		{
			name: "rejected with bullet formatting and trimming",
			args: patchReviewerOutputs{
				ReviewApproved: false,
				ReviewComments: []string{
					"- already has bullet",
					"* asterisk bullet",
					"plain comment",
					"   ",
					"-  ",
				},
			},
			wantResult: reviewEvaluation{
				NeedsIteration: true,
				ReviewFeedback: "- already has bullet\n- asterisk bullet\n- plain comment",
			},
		},
		{
			name: "rejected with only whitespace comments",
			args: patchReviewerOutputs{
				ReviewApproved: false,
				ReviewComments: []string{"  ", "- "},
			},
			wantResult: reviewEvaluation{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			aflow.TestAction(t, evaluatePatchReview, "", tt.args, tt.wantResult, "")
		})
	}
}

func TestSetTestFailure(t *testing.T) {
	aflow.TestAction(t, setTestFailure, "", struct{}{}, testFailureOutputs{
		NeedsIteration: true,
	}, "")
}

func TestPatchGenerationLoopVariants(t *testing.T) {
	// Verify loop without reviewer targets TestError.
	loopNoReview := patchGenerationLoop(patchGenerationConfig{
		GeneratorModel: aflow.DeepReasoningModel,
		Instruction:    "instruction",
		Prompt:         "prompt",
	})
	require.NotNil(t, loopNoReview)

	// Verify loop with reviewer targets NeedsIteration.
	loopWithReview := patchGenerationLoop(patchGenerationConfig{
		GeneratorModel: aflow.CoreModel,
		Instruction:    "instruction",
		Prompt:         "prompt",
		ReviewerPrompt: reviewerPrompt,
	})
	require.NotNil(t, loopWithReview)
}

func TestValidateFixesHashes(t *testing.T) {
	baseDir := t.TempDir()
	repo := vcs.MakeTestRepo(t, baseDir)
	repo.Git("checkout", "-b", "branch-a")
	commitA := repo.CommitChange("commit A")
	repo.Git("checkout", "-b", "branch-b")
	commitB := repo.CommitChange("commit B")
	repo.Git("checkout", "branch-a")

	state := fixesFinderState{
		KernelSrc:    baseDir,
		KernelCommit: commitA.Hash,
	}

	got, err := validateFixesHashes(nil, state, fixesFinderArgs{FixesHash: ""})
	require.NoError(t, err)
	require.Equal(t, "", got.FixesHash)

	got, err = validateFixesHashes(nil, state, fixesFinderArgs{FixesHash: commitA.Hash[:12]})
	require.NoError(t, err)
	require.Equal(t, commitA.Hash, got.FixesHash)

	_, err = validateFixesHashes(nil, state, fixesFinderArgs{FixesHash: "0000000000000000000000000000000000000000"})
	require.ErrorContains(t, err, "not found in the repository")

	_, err = validateFixesHashes(nil, state, fixesFinderArgs{FixesHash: commitB.Hash})
	require.ErrorContains(t, err, "is not reachable from the current commit")

	// A bad KernelCommit is not an LLM mistake and must not be reported as BadCallError.
	badState := fixesFinderState{
		KernelSrc:    baseDir,
		KernelCommit: "invalid-kernel-commit",
	}
	_, err = validateFixesHashes(nil, badState, fixesFinderArgs{FixesHash: commitA.Hash})
	require.Error(t, err)
	require.NotContains(t, err.Error(), "is not reachable from the current commit")
}

func TestValidatePatchDescription(t *testing.T) {
	got, err := validatePatchDescription("net: fix bug\n\n\tindented line\n")
	require.NoError(t, err)
	assert.Equal(t, "net: fix bug\n\n\tindented line\n", got)

	_, err = validatePatchDescription("net: fix — bug\r\n\nIt’s a\u00a0path — crash\x07!")
	require.Error(t, err)
	require.IsType(t, aflow.BadCallError(""), err)
	assert.Equal(t,
		`PatchDescription must contain only printable ASCII characters (plus tabs and newlines); `+
			`found: '—' (U+2014), '\r' (U+000D), '’' (U+2019), '\u00a0' (U+00A0), '\a' (U+0007). `+
			`Replace all non-ASCII or control characters with plain ASCII equivalents.`,
		err.Error())

	_, err = validatePatchDescription("net: fix bug in `foo()`\n\nCall `bar()` instead.")
	require.Error(t, err)
	require.IsType(t, aflow.BadCallError(""), err)
	assert.Equal(t,
		"PatchDescription must not contain backticks (`); use plain text without Markdown formatting.",
		err.Error())

	_, err = validatePatchDescription("net: fix — bug in `foo()`")
	require.Error(t, err)
	require.IsType(t, aflow.BadCallError(""), err)
	assert.Contains(t, err.Error(), "printable ASCII")
	assert.Contains(t, err.Error(), "backticks")
}

func TestValidatePatchDescriptionTags(t *testing.T) {
	tests := []struct {
		name     string
		desc     string
		wantTags string
	}{
		{
			name: "tags are rejected",
			desc: `net: fix bug

Body.

Fixes: 826915b6b65e ("net: add bug")
Cc: stable@vger.kernel.org # 95f76f51937f
Fixes: 95f76f51937f ("net: add another bug")
Reported-by: A <a@b.org>
Closes: https://syzkaller.appspot.com/bug?extid=1
Link: https://lore.kernel.org/1
Co-developed-by: A <a@b.org>`,
			wantTags: "Fixes, Cc, Reported-by, Closes, Link, Co-developed-by",
		},
		{
			name:     "case and indentation are ignored",
			desc:     "net: fix bug\n\nBody.\n\n  signed-off-by: A <a@b.org>\n",
			wantTags: "signed-off-by",
		},
		{
			name: "similar text is accepted",
			desc: `link: fix bug

The commit has a wrong Fixes: tag. This patch fixes: foo.
The object is used by: foo.

Call Trace:
 foo+0x1/0x2`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := validatePatchDescription(test.desc)
			if test.wantTags == "" {
				require.NoError(t, err)
				assert.Equal(t, test.desc, got)
				return
			}
			require.Error(t, err)
			require.IsType(t, aflow.BadCallError(""), err)
			assert.Equal(t, "PatchDescription must not contain commit tags, found: "+test.wantTags+". "+
				"Leave them out of the description, tags are added to the patch at a later step.", err.Error())
		})
	}
}
