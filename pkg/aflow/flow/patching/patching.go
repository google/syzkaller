// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package patching provides workflows for automated kernel patch generation and verification.
package patching

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/aflow/action/actionsyzlang"
	"github.com/google/syzkaller/pkg/aflow/action/crash"
	"github.com/google/syzkaller/pkg/aflow/action/kernel"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/flow/common"
	"github.com/google/syzkaller/pkg/aflow/tool/codeeditor"
	"github.com/google/syzkaller/pkg/aflow/tool/codesearcher"
	"github.com/google/syzkaller/pkg/aflow/tool/gitlog"
	"github.com/google/syzkaller/pkg/aflow/tool/grepper"
	"github.com/google/syzkaller/pkg/aflow/tool/patchdiff"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/vcs"
)

var codeAccessTools = aflow.Tools(codesearcher.Tools, grepper.Tool, gitlog.Tools)

type Inputs struct {
	AgentName    string
	TargetOS     string
	TargetArch   string
	TargetVMArch string `json:",omitempty"`
	ReproOpts    string
	ReproSyz     string
	ReproC       string
	KernelConfig string

	// Same as in the manager config.
	Syzkaller string
	Image     string
	Type      string
	VM        json.RawMessage

	// Parameters used to pick the base commit for the patch.
	// The workflow first fetches BaseRepository/BaseBranch,
	// and then uses BaseCommit to pick the exact commit.
	// BaseCommit can be either:
	//  - exact commit hash (for testing/local running)
	//  - "HEAD": use the current branch HEAD
	//  - "RC": use the latest release/release candidate tag in the branch
	BaseRepository string
	BaseBranch     string
	BaseCommit     string
	StraceBin      string

	// Optional prior analysis results from other workflows on the same bug.
	// If present, the agents verify and build on them instead of starting from scratch.
	RootCauseAnalysis  string      `json:",omitempty"`
	RootCauseCommit    string      `json:",omitempty"`
	BisectCauseCommits []ai.Commit `json:",omitempty"`
}

func init() {
	aflow.Register[Inputs, ai.PatchingOutputs](
		ai.WorkflowPatching,
		"generate a kernel patch fixing a provided bug reproducer",
		&aflow.Flow{
			Consts: map[string]any{
				"NeedStrace": false,
				"Sandbox":    "none",
				"Snapshot":   false,
				// For convenience of the patch-iteration workflow.
				"ReviewedBy":  []string{},
				"AckedBy":     []string{},
				"TestedBy":    []string{},
				"ReportedBy":  []string{},
				"SuggestedBy": []string{},
			},
			Root: aflow.Pipeline(
				baseCommitPicker,
				actionsyzlang.CreateSimplifiedCRepro,
				kernel.Checkout,
				kernel.Build,
				// Ensure we can reproduce the crash (and the build boots).
				crash.Reproduce,
				codesearcher.PrepareIndex,
				&aflow.LLMAgent{
					Name:        "debugger",
					Model:       aflow.DeepReasoningModel,
					Reply:       "BugExplanation",
					Instruction: debuggingInstruction,
					Prompt:      debuggingPrompt,
					Tools:       codeAccessTools,
				},
				&aflow.LLMAgent{
					Name:        "history-explorer",
					Model:       aflow.CoreModel,
					Reply:       "HistoricalContext",
					Instruction: historyExplorerInstruction,
					Prompt:      historyExplorerPrompt,
					Tools:       codeAccessTools,
				},
				&aflow.LLMAgent{
					Name:        "patch-planner",
					Model:       aflow.DeepReasoningModel,
					Reply:       "PatchPlan",
					Instruction: plannerInstruction,
					Prompt:      plannerPrompt,
					Tools:       codeAccessTools,
				},
				kernel.CheckoutScratch,
				patchGenerationLoop(patchGenerationConfig{
					GeneratorModel: aflow.CoreModel,
					Instruction:    patchInstruction,
					Prompt:         patchPrompt,
					ReviewerPrompt: reviewerPrompt,
				}),
				patchRefinementLoop(true),
				&aflow.LLMAgent{
					Name:        "fixes-finder",
					Model:       aflow.CoreModel,
					Outputs:     aflow.ValidatedLLMOutputs[fixesFinderArgs](validateFixesHashes),
					Instruction: patchingFixesInstruction,
					Prompt:      fixesPrompt,
					Tools:       codeAccessTools,
				},
				formatFixes,
				getMaintainers,
				getRecentCommits,
				&aflow.LLMAgent{
					Name:  "description-generator",
					Model: aflow.CoreModel,
					ValidatedReply: aflow.LLMReply("PatchDescription",
						func(ctx *aflow.Context, state struct{}, reply string) (string, error) {
							return validatePatchDescription(reply)
						}),
					Instruction: descriptionInstruction,
					Prompt:      descriptionPrompt,
					Tools:       codeAccessTools,
				},
			),
		})
}

const debuggingInstruction = `
You are an experienced Linux kernel developer tasked with debugging a kernel crash root cause.
You need to provide a detailed explanation of the root cause for another developer to be
able to write a fix for the bug based on your explanation. Include all relevant details
into the response: function/struct/field/etc names, code snippets, line numbers,
macro/enum values, etc.

{{if .RootCauseAnalysis}}
A previous root cause analysis of this bug is provided{{if .RootCauseCommit}} (at commit {{.RootCauseCommit}}){{end}}.
Do NOT re-debug the bug from scratch if this analysis is already accurate. Instead, use it as
your starting point: verify its key claims against the current source tree (commit {{.KernelCommit}})
and the reproduced crash report, update any drifted line numbers or code details, fill in any
missing details needed to write a fix, and correct anything that turns out to be inaccurate.
{{end}}
{{if .BisectCauseCommits}}
A previous AI cause bisection identified candidate bug-introducing commit(s). Inspect them with
{{.toolGitShow}} if helpful to understand what change introduced the bug and what invariant was
broken, while verifying that they actually explain the crash.
{{end}}
{{if titleIsKASANNullDeref .ReproducedBugTitle}}
Note: under KASAN NULL-derefs on the source level don't happen around the actual 0 address,
they happen on the KASAN shadow memory around address dfff800000000000 or dffffc0000000000.
Don't be confused by that. Look for the like at the top of the report that tells
the access address and size.
{{end}}
` + common.InstructionDontMakeAssumptionsAboutSourceCode

const debuggingPrompt = `
The crash is:

{{.ReproducedCrashReport}}

The following C code is a draft of the vulnerable syscall sequence. Keep in mind that
it may lack the precise threading, sandboxing, and some arguments of a working reproducer:

{{.SimplifiedCRepro}}
` + commonFaultInjectionPrompt + priorRootCausePrompt + priorBisectCausePrompt

const priorRootCausePrompt = `
{{if .RootCauseAnalysis}}
A previous root cause analysis of this bug{{if .RootCauseCommit}} (at commit {{.RootCauseCommit}}){{end}} concluded:

{{.RootCauseAnalysis}}
{{end}}`

const priorBisectCausePrompt = `
{{if .BisectCauseCommits}}
A previous AI cause bisection identified the following bug-introducing commit(s):
{{range $c := .BisectCauseCommits}}
- {{$c.Hash}} {{$c.Title}}
{{end}}
{{end}}`

const historyExplorerInstruction = `
You are an experienced Linux kernel developer researching prior art for fixing a kernel bug.
You are given a bug explanation. This explanation details the root cause of the bug resulting
from debugging, but does not provide the final fix strategy. Your goal is to explore how
similar bugs were fixed in the past in the same subsystem or files.

CRITICAL: Do NOT attempt to debug the issue further or write a patch for it yourself.
Your ONLY objective is to research and provide the necessary historical context.

Use the {{.toolGitLog}} tool with the Since parameter set to "3 years" to focus on recent history.
Search for commits that address issues with similar root causes (e.g. similar missing locks,
incorrect refcounting, or similar error path bugs) in the affected files.

Your final reply must summarize your findings: what idioms, locking rules, or common patterns
should be followed when writing a fix for this bug based on how previous similar bugs were addressed.
If you find no relevant past fixes, clearly state that.
` + common.InstructionDontMakeAssumptionsAboutSourceCode

const historyExplorerPrompt = `
The crash is:

{{.ReproducedCrashReport}}

The explanation of the root cause of the bug is:

{{.BugExplanation}}
`

var plannerInstruction = `
Design the fix strategy for a Linux kernel bug before implementation.
You are given a crash report, a detailed root cause explanation, and historical context on how similar bugs were
fixed in the subsystem.

Your goal is to design a concrete, single-patch implementation plan for another developer who will write and test
the code. Evaluate candidate approaches against the architectural design guidelines below and pick the best one
that fits a single, standalone patch.

Frequently the same coding mistake is done in several locations in the source code. Check if the fix should be
extended to similar cases in the same file or closely related files in the same subsystem, and include them in
the plan if they fit a single logical patch (do not expand to a large kernel-wide refactoring).
` + commonPatchInstruction + `
Your final reply must be a concise, actionable implementation plan specifying:
1. The chosen fix approach and why it satisfies the subsystem's invariants and lifecycle rules.
2. The exact files, functions, and structs to modify, and the specific changes to make in each.
3. Any caller updates, locking/refcounting details, or error-unwinding ordering to follow.

` + common.Prompt(prompts, "prompts/design_instruction.md")

const plannerPrompt = `
The crash that corresponds to the bug is:

{{.ReproducedCrashReport}}

The explanation of the root cause of the bug is:

{{.BugExplanation}}

{{if .HistoricalContext}}
Historical context on how similar bugs were fixed in the past:

{{.HistoricalContext}}
{{end}}
` + commonFaultInjectionPrompt

// This part is shared between patching and patch-iteration.
const commonFaultInjectionPrompt = `

{{if .ReproducedFaultInjection}}
The reproducer uses fault injection to force allocation failure at a specific point.
These injected failures often exercise rarely used error-handling paths,
so the bug is frequently in that error handling.
The following fault injection report(s) show what was injected:

{{.ReproducedFaultInjection}}
{{end}}
`

const patchInstruction = `
You are an experienced Linux kernel developer tasked with implementing a fix for a kernel bug.
You will be given a crash report, an explanation of the root cause, historical context on how
similar bugs were fixed in the past, and a concrete implementation plan.

Use the {{.toolCodeeditor}} tool to do code edits.
Note: you will not see your changes when looking at the code using codesearch tools.
Use the {{.toolPatchDiff}} tool to review the modifications you applied.

Follow the provided implementation plan directly. Do not re-debug the root cause, re-explore
git history, or redesign the fix from scratch unless concrete evidence in the target functions,
a build/test failure, or reviewer feedback shows that the planned approach cannot work. If a
test failure or reviewer feedback conflicts with the initial implementation plan, the test
failure or reviewer feedback takes precedence.

Work incrementally. Inspect only the target code you need to edit, apply your changes with
{{.toolCodeeditor}} promptly, and verify them with {{.toolPatchDiff}}. Your conversation
history may be summarized and raw tool outputs discarded, while the source tree is your only
durable memory: edits persist, but research does not. You can always revise earlier edits.

Your final reply should contain explanation of what you did in the patch and why
(details not present in the initial explanation of the bug).
` + commonPatchInstruction

// This part is shared between patching and patch-iteration.
const commonPatchInstruction = `

If you are changing post-conditions of a function, consider all callers of the functions,
and if they need to be updated to handle new post-conditions. For example, if you make
a function that previously never returned a NULL, return NULL, consider if callers
need to be updated to handle NULL return value.

{{if titleIsWarning .ReproducedBugTitle}}
If you will end up removing the WARN_ON macro because the condition can legitimately happen,
add a pr_err/dev_err/... (whatever is the macro for printing runtime errors used in the file)
call that logs that the unlikely condition has happened. The pr_err/dev_err/... message
must not include "WARNING" nor "BUG" strings.
{{end}}
`

const patchPrompt = `
The crash that corresponds to the bug is:

{{.ReproducedCrashReport}}

The explanation of the root cause of the bug is:

{{.BugExplanation}}

{{if .HistoricalContext}}
Historical context on how similar bugs were fixed in the past:

{{.HistoricalContext}}
{{end}}

The implementation plan for the fix is:

{{.PatchPlan}}

{{if .TestError}}

Another developer tried to fix this bug, and come up with the following strategy for fixing:

{{.PatchExplanation}}

{{/* A TestError without PatchDiff means the previous invocation did not generate any patch. */}}
{{if .PatchDiff}}
and the following patch:

{{.PatchDiff}}

However, the patch testing failed with the following error:

{{.TestError}}

If the error is fixable, and the fix patch is correct overall,
then create a new fixed patch based on the provided one with the errors fixed.
If the error points to a fundamental issue with the approach in the patch
(or in the initial implementation plan), then create a new patch from scratch.
Note: in both cases the source tree does not contain the patch yet
(so if you want to create a new fixed patch, you need to recreate it
in its entirety from scratch using the {{.toolCodeeditor}} tool).
{{else}}
If the strategy looks reasonable to you, proceed with patch generation.
{{end}}
{{else if .ReviewFeedback}}

Another developer tried to fix this bug with the following strategy:

{{.PatchExplanation}}

and the following patch:

{{.PatchDiff}}

However, a senior maintainer reviewed the patch and requested architectural/design revisions:

{{.ReviewFeedback}}

Revise the patch to eliminate these architectural flaws, satisfy maintainer invariants,
and address all reviewer feedback. Where the reviewer feedback conflicts with the initial
implementation plan above, follow the reviewer feedback.
Note: the source tree does not contain the patch yet (so you need to recreate the complete,
revised patch from scratch using the {{.toolCodeeditor}} tool).
{{end}}
` + commonFaultInjectionPrompt

const descriptionInstruction = `
You are an experienced Linux kernel developer tasked with writing a commit description for
a kernel bug fixing commit. The description should start with a one-line summary,
and then include description of the bug being fixed, and how it's fixed by the provided patch.
The one-line summary should describe the change being made, rather than mention the tool that
detected the bug.

Note: the code access tools show the source tree without the patch applied, so the patch diff
is the only source for what the patch changes. Use the tools to verify claims about the
existing code (callers, locks, return values, etc) that are not evident from the diff itself.

Your final reply should contain only the text of the commit description.
` + commonPatchDescriptionInstruction

// This part is shared between patching and patch-iteration.
const commonPatchDescriptionInstruction = `

The one-line summary must be not longer than 72 characters.

Use plain ASCII characters only (no Unicode punctuation or symbols such as em-dashes,
curly quotes, arrows, or non-breaking spaces).

Use plain text only: do not use Markdown formatting (no backticks around identifiers or code,
no bold, no headings, no fenced code blocks).

The description must not contain lines starting with '#' because they will be dropped by git as comments.
The description must not contain lines starting with '--' or '---' (including inline code diffs)
because they may confuse git/patch utilities.

Write only the description itself, without commit tags/trailers (Fixes, Cc, Reported-by, Closes, Link,
Signed-off-by, etc). The final patch will have the necessary tags, but they are determined separately
and added at a later step. The texts provided to you (e.g. the additional description of the patch)
may suggest adding some tags; ignore such suggestions.
If the patch depends on another commit in a way that matters for backporting, explain that in prose.

IMPORTANT: Do not wrap lines manually (e.g., at 80 characters); we will reformat the text
automatically, so keep paragraphs as single lines without newlines.

Keep the description concise and easy to read. Aim for 2-4 short paragraphs:
1. Problem: what goes wrong, under what conditions, and the observable kernel failure.
2. Fix: what the patch changes (in imperative mood) and why it fixes the bug. Summarize it
   at a high level rather than narrating the diff line by line.
3. Risks or side effects (optional): briefly note non-obvious trade-offs, locking or behavior
   implications, or why callers remain safe, only if relevant. Do not invent risks.
Use simple, direct language. Avoid filler, academic jargon, and exhaustive call-chain
walkthroughs that list every intermediate helper function; name only the key functions,
structs, and locks needed to understand the bug and the fix.

Be strictly factual. Treat the provided patch diff as the source of truth for what the patch
changes, even if other provided texts (explanations, a previous description) say otherwise.
Never describe changes that are not present in the diff, and do not speculate about unverified
consequences or security impact.

Generally try to phrase the description without mentioning syzkaller
(avoid phrases like "the bug was triggered by syzkaller" or "the bug was triggered by fuzzer", etc).
How the bug was triggered is generally an irrelevant detail.
Any bug triggered by a fuzzer can also be triggered by a malicious user, or a buggy program.

Do not paste raw crash logs or full call stacks: they bloat the description.
Explain the bug and the triggering flow in prose. If the crash report helps to recognize the bug,
you may quote its most relevant part: the report title line and the key stack frames
(about 10 lines at most), without timestamps, register dumps, hex offsets, and file paths.

{{if titleIsWarning .ReproducedBugTitle}}
If the patch removes the WARN_ON macro, refer to the fact that WARN_ON
must not be used for conditions that can legitimately happen, and that pr_err
should be used instead if necessary.

Don't assume that panic_on_warn is set, and that WARNINGs are fatal.
While panic_on_warn may be set when the bug was reproduced, it's generally not set on production systems.
{{end}}
`

const descriptionPrompt = `
The crash that corresponds to the bug is:

{{.ReproducedCrashReport}}

{{if .OtherCrashReports}}
Other crashes triggered:
{{range .OtherCrashReports}}
{{.}}
{{end}}
{{end}}

The explanation of the root cause of the bug is:

{{.BugExplanation}}

The diff of the bug fix is:

{{.PatchDiff}}

Additional description of the patch:

{{.PatchExplanation}}

Here are summaries of recent commits that touched the same files.
Format the summary line consistently with these, look how prefixes
are specified, letter capitalization, style, etc. 

{{.RecentCommits}}
`

// Recommended description length according to
// https://docs.kernel.org/process/submitting-patches.html
const patchDescriptionLineLength = 75

func validatePatchDescription(desc string) (string, error) {
	var errs []string
	if err := validateASCII("PatchDescription", desc); err != nil {
		errs = append(errs, err.Error())
	}
	// Kernel commit descriptions are plain text, backticks are a sign of Markdown formatting.
	if strings.ContainsRune(desc, '`') {
		errs = append(errs, "PatchDescription must not contain backticks (`); "+
			"use plain text without Markdown formatting.")
	}
	// Tags are added at a later step (see email.FormatPatchDescription), here they would be duplicated or made up.
	if found := findTags(desc); len(found) > 0 {
		errs = append(errs, fmt.Sprintf("PatchDescription must not contain commit tags, found: %s. "+
			"Leave them out of the description, tags are added to the patch at a later step.",
			strings.Join(found, ", ")))
	}
	if len(errs) > 0 {
		return "", aflow.BadCallError("%s", strings.Join(errs, "\n"))
	}
	return email.WordWrap(desc, patchDescriptionLineLength), nil
}

func validateASCII(field, text string) error {
	var seen []rune
	var offending []string
	for _, r := range text {
		if r <= unicode.MaxASCII && (unicode.IsPrint(r) || r == '\n' || r == '\t') {
			continue
		}
		if !slices.Contains(seen, r) {
			seen = append(seen, r)
			offending = append(offending, fmt.Sprintf("%q (%U)", r, r))
		}
	}
	if len(offending) == 0 {
		return nil
	}
	return aflow.BadCallError(
		"%s must contain only printable ASCII characters (plus tabs and newlines); found: %s. "+
			"Replace all non-ASCII or control characters with plain ASCII equivalents.",
		field, strings.Join(offending, ", "))
}

var reviewerInstruction = `
Review a proposed Linux kernel patch that compiles and passes reproducer tests.
Evaluate the patch diff against the crash report, root cause, and the architectural design guidelines below.

Scope Constraint (Single-Patch Submissions):
We only generate single, standalone patches (not patch series). If a comprehensive architectural redesign would
require a multi-patch series touching many files, accept a localized single-patch fix as long as it correctly
fixes the bug, does not introduce new issues, and avoids sentinel band-aids within its local scope.

Evaluation:
- Set ReviewApproved=true (and leave ReviewComments empty) if the patch is acceptable for upstream submission
  as a single-patch fix.
- Set ReviewApproved=false and list concise, actionable feedback in ReviewComments if the patch contains
  fixable "Kernel Architectural Design & Maintainer Taste" violations.

` + common.Prompt(prompts, "prompts/design_instruction.md")

const reviewerPrompt = `
Bug title:
{{.ReproducedBugTitle}}

The crash report:
{{.ReproducedCrashReport}}

The root cause explanation:
{{.BugExplanation}}

The proposed patch diff:
{{.PatchDiff}}

Review this patch diff against the crash report, root cause explanation, and kernel architectural design guidelines.
`

// nolint: lll
type patchReviewerOutputs struct {
	ReviewApproved bool     `jsonschema:"True if the patch solves the root cause cleanly without band-aids or architectural violations."`
	ReviewComments []string `jsonschema:"List of actionable feedback items addressing architectural flaws, invariant violations, or memory/concurrency bugs."`
}

func validatePatchReviewerOutputs(ctx *aflow.Context, state struct{}, args patchReviewerOutputs) (
	patchReviewerOutputs, error) {
	if !args.ReviewApproved && !slices.ContainsFunc(args.ReviewComments, func(c string) bool {
		return strings.TrimSpace(c) != ""
	}) {
		return args, aflow.BadCallError("ReviewComments cannot be empty when ReviewApproved is false")
	}
	return args, nil
}

type testFailureOutputs struct {
	NeedsIteration bool
	ReviewFeedback string
	ReviewApproved bool
	ReviewComments []string
}

type reviewEvaluation struct {
	NeedsIteration bool
	ReviewFeedback string
}

var evaluatePatchReview = aflow.NewFuncAction("evaluate-patch-review",
	func(ctx *aflow.Context, args patchReviewerOutputs) (reviewEvaluation, error) {
		if args.ReviewApproved {
			return reviewEvaluation{}, nil
		}
		var comments []string
		for _, c := range args.ReviewComments {
			c = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(c), "-*"))
			if c == "" {
				continue
			}
			comments = append(comments, "- "+c)
		}
		if len(comments) == 0 {
			return reviewEvaluation{}, nil
		}
		return reviewEvaluation{
			NeedsIteration: true,
			ReviewFeedback: strings.Join(comments, "\n"),
		}, nil
	})

var setTestFailure = aflow.NewFuncAction("set-test-failure",
	func(ctx *aflow.Context, args struct{}) (testFailureOutputs, error) {
		return testFailureOutputs{
			NeedsIteration: true,
		}, nil
	})

type patchGenerationConfig struct {
	BeforeEach     aflow.Action
	GeneratorModel aflow.ModelCategory
	Instruction    string
	Prompt         string
	ReviewerPrompt string
	ExtraTools     []aflow.Tool
}

// patchGenerationLoop creates an iterative patch generation loop.
// If ReviewerPrompt is non-empty, the loop invokes patch-reviewer to evaluate architectural guidelines.
// When ReviewerPrompt is empty (e.g., in patch-iteration where human reviewer feedback is the sole
// source of truth), the loop iterates strictly on test/build failures.
func patchGenerationLoop(cfg patchGenerationConfig) aflow.Action {
	var actions []aflow.Action
	if cfg.BeforeEach != nil {
		actions = append(actions, cfg.BeforeEach)
	}
	actions = append(actions,
		&aflow.LLMAgent{
			Name:        "patch-generator",
			Model:       cfg.GeneratorModel,
			Reply:       "PatchExplanation",
			Instruction: cfg.Instruction,
			Prompt:      cfg.Prompt,
			Tools:       aflow.Tools(codeAccessTools, codeeditor.Tool, patchdiff.Tool, cfg.ExtraTools),
		},
		crash.TestPatch,
	)

	while := "TestError"
	if cfg.ReviewerPrompt != "" {
		while = "NeedsIteration"
		actions = append(actions, &aflow.If{
			Condition: "TestError",
			Do:        setTestFailure,
			Else: aflow.Pipeline(
				&aflow.LLMAgent{
					Name:        "patch-reviewer",
					Model:       aflow.DeepReasoningModel,
					Outputs:     aflow.ValidatedLLMOutputs[patchReviewerOutputs](validatePatchReviewerOutputs),
					Instruction: reviewerInstruction,
					Prompt:      cfg.ReviewerPrompt,
					Tools:       codeAccessTools,
				},
				evaluatePatchReview,
			),
		})
	}

	return &aflow.DoWhile{
		While:         while,
		MaxIterations: 10,
		Do:            aflow.Pipeline(actions...),
	}
}

const fixesInstruction = `
You are an experienced Linux kernel developer tasked with identifying the commit
that introduced the bug being fixed. Identifying the correct buggy commit is crucial
for proper kernel maintenance (backporting to stable trees, etc.).

Your investigation strategy:
1. Examine the patch that fixes the bug. Use git tools (like git-log or git-blame)
   to trace the history of the lines or functions modified by the patch.
2. Analyze the stack trace in the crash report. Identify the key files and functions
   involved in the crash and investigate their history to see when the problematic
   logic was introduced.
3. Compare the bug explanation with the commit history to find the point where
   the described logic error first appeared.

A bug is typically introduced when a piece of code is first written, or when
a refactoring changed its logic in a way that introduced the bug.
Trace the history of relevant symbols or find when specific code patterns were introduced/removed.

You must provide exactly one bug-introducing commit hash.
If you are unable to confidently determine the bug-introducing commit after investigation,
return an empty string rather than guessing.
`

const patchingFixesInstruction = fixesInstruction + `
{{if .BisectCauseCommits}}
A previous AI cause bisection has already identified candidate bug-introducing commit(s).
Start by inspecting those commit(s) with {{.toolGitShow}} and verifying whether one of them
actually introduced the buggy logic fixed by the patch (and is present in the current branch
history). If confirmed, return that commit hash directly without redoing a full git history
search. Only fall back to the full investigation strategy above if none of the bisected
commits match the root cause/patch or are valid ancestors of the current commit.
{{end}}`

const fixesPrompt = `
The crash is:

{{.ReproducedCrashReport}}

{{if .BugExplanation}}
The explanation of the root cause is:

{{.BugExplanation}}
{{end}}

The patch that fixes the bug is:

{{.PatchDiff}}
` + priorBisectCausePrompt + `
Search for the commit(s) that introduced this bug.
`

type fixesFinderState struct {
	KernelSrc    string
	KernelCommit string
}

type fixesFinderArgs struct {
	FixesHash string `jsonschema:"The commit hash that introduced the bug."`
}

func validateFixesHashes(ctx *aflow.Context, state fixesFinderState, args fixesFinderArgs) (fixesFinderArgs, error) {
	if args.FixesHash == "" {
		return args, nil
	}
	hash, err := kernel.ValidateCommit(state.KernelSrc, state.KernelCommit, args.FixesHash)
	if err != nil {
		return args, err
	}
	args.FixesHash = hash
	return args, nil
}

type formatFixesArgs struct {
	KernelSrc string
	FixesHash string
}

type formatFixesResult struct {
	Fixes ai.FixesTag
}

var formatFixes = aflow.NewFuncAction("format-fixes",
	func(ctx *aflow.Context, args formatFixesArgs) (formatFixesResult, error) {
		if args.FixesHash == "" {
			return formatFixesResult{}, nil
		}
		fix, err := queryFixesTag(args.KernelSrc, args.FixesHash)
		return formatFixesResult{Fixes: fix}, err
	})

func queryFixesTag(kernelSrc, hash string) (ai.FixesTag, error) {
	commit, err := kernelCommit(kernelSrc, hash)
	if err != nil {
		return ai.FixesTag{}, fmt.Errorf("failed to get commit %q: %w", hash, err)
	}
	return ai.FixesTag{
		Hash:        commit.Hash,
		Title:       commit.Title,
		AuthorName:  commit.AuthorName,
		AuthorEmail: commit.Author,
	}, nil
}

func kernelCommit(kernelSrc, hash string) (*vcs.Commit, error) {
	return vcs.SandboxedGit(kernelSrc).Commit(hash)
}
