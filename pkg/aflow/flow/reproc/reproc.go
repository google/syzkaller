// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package reproc provides workflows to generate standalone C reproducers.
package reproc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/aflow/action/crash"
	"github.com/google/syzkaller/pkg/aflow/action/kernel"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/flow/common"
	"github.com/google/syzkaller/pkg/aflow/tool/codesearcher"
	"github.com/google/syzkaller/pkg/aflow/tool/toolkit"
	"github.com/google/syzkaller/pkg/codesearch"
	"github.com/google/syzkaller/pkg/csource"
	"github.com/google/syzkaller/prog"
)

type commonInputs struct {
	AgentName    string
	TargetOS     string
	TargetArch   string
	TargetVMArch string `json:",omitempty"`

	KernelRepo   string
	KernelCommit string
	KernelConfig string

	Image     string
	Type      string
	VM        json.RawMessage
	Syzkaller string
	StraceBin string
}

type ReproCInputs struct {
	commonInputs
	BugDescription string

	// Optional prior root cause analysis from another workflow on the same bug.
	// If present, initial-researcher verifies and builds on it instead of analyzing from scratch.
	RootCauseAnalysis string `json:",omitempty"`
}

// TriggerBugInputs holds the inputs for the trigger-bug workflow.
type TriggerBugInputs struct {
	commonInputs
	// TargetDescription describes the target to investigate (for example, a kernel
	// function, subsystem, commit diff, KCSAN report, or variant-analysis lead).
	TargetDescription string
	// CheckSymbols optionally lists kernel symbol names that must exist in the
	// compiled kernel index; the workflow fails with a FlowError before invoking
	// any LLM if any listed symbol is absent. For now only C function definitions
	// are supported; this will eventually be generalized to other symbol kinds.
	CheckSymbols []string `json:",omitempty"`
}

type prepareTriggerBugDescriptionArgs struct {
	TargetDescription string
	CheckSymbols      []string `json:",omitempty"`
	KernelConfig      string
}

type prepareTriggerBugDescriptionResult struct {
	BugDescription string
}

var consoleSanitizers = []struct {
	config string
	name   string
}{
	// Ordered deterministically for stable prompts and tests.
	// CONFIG_DEBUG_KMEMLEAK is excluded: leaks are only recognized as "BUG: memory leak"
	// printed by a user-space checker on stderr, which ConsoleOnlyCrash ignores, so
	// trigger-bug cannot detect memory leaks.
	{"CONFIG_KASAN=y", "KASAN"},
	{"CONFIG_KMSAN=y", "KMSAN"},
	{"CONFIG_KCSAN=y", "KCSAN"},
	{"CONFIG_UBSAN=y", "UBSAN"},
}

func extractConsoleSanitizers(kernelConfig string) string {
	seen := make([]bool, len(consoleSanitizers))
	for line := range strings.SplitSeq(kernelConfig, "\n") {
		line = strings.TrimSpace(line)
		for i, s := range consoleSanitizers {
			if line == s.config {
				seen[i] = true
			}
		}
	}
	var enabled []string
	for i, s := range consoleSanitizers {
		if seen[i] {
			enabled = append(enabled, s.name)
		}
	}
	return strings.Join(enabled, ", ")
}

func prepareTriggerBugDescriptionFunc(ctx *aflow.Context,
	args prepareTriggerBugDescriptionArgs) (prepareTriggerBugDescriptionResult, error) {
	desc := strings.TrimSpace(args.TargetDescription)
	if desc == "" {
		return prepareTriggerBugDescriptionResult{}, aflow.FlowError(errors.New("empty target description"))
	}
	for _, sym := range args.CheckSymbols {
		if !codesearch.ValidKernelSymbolName(sym) {
			return prepareTriggerBugDescriptionResult{},
				aflow.FlowError(fmt.Errorf("invalid kernel symbol name %q", sym))
		}
	}
	if sanitizers := extractConsoleSanitizers(args.KernelConfig); sanitizers != "" {
		desc += fmt.Sprintf("\n\nThe target kernel is built with %s. Aim for a failure this kernel can detect.",
			sanitizers)
	}
	return prepareTriggerBugDescriptionResult{BugDescription: desc}, nil
}

var prepareTriggerBugDescription = aflow.NewFuncAction("prepare-trigger-bug-description",
	prepareTriggerBugDescriptionFunc)

type notReproducedResult struct {
	Reproduced        bool
	OtherCrashReports []string
}

// onMaxAttemptsNotReproduced converts outer DoWhile exhaustion into a clean
// Reproduced: false completion instead of an error, clearing any off-target
// crash reports from the final iteration.
var onMaxAttemptsNotReproduced = aflow.NewFuncAction("not-reproduced-max-attempts",
	func(ctx *aflow.Context, args struct{}) (notReproducedResult, error) {
		return notReproducedResult{Reproduced: false}, nil
	})

type FormatCArgs struct {
	CandidateReproC string
}

type FormatCResult struct {
	FormattedReproC string
}

func FormatCFunc(ctx *aflow.Context, args FormatCArgs) (FormatCResult, error) {
	formatted, err := csource.Format([]byte(args.CandidateReproC))
	if err != nil {
		return FormatCResult{FormattedReproC: args.CandidateReproC}, nil
	}
	return FormatCResult{FormattedReproC: string(formatted)}, nil
}

var FormatC = aflow.NewFuncAction("format-c", FormatCFunc)

type CompileCProgArgs struct {
	TargetOS               string
	TargetArch             string
	CurrentCandidateReproC string
}

type CompileCProgResult struct {
	CompilerError   string
	FormattedReproC string
}

func extractCCode(text string) string {
	re := regexp.MustCompile("(?s)```c\n(.*?)```")
	match := re.FindStringSubmatch(text)
	if len(match) > 1 {
		return match[1]
	}
	re = regexp.MustCompile("(?s)```\n(.*?)```")
	match = re.FindStringSubmatch(text)
	if len(match) > 1 {
		return match[1]
	}
	return text
}

func CompileCProgFunc(ctx *aflow.Context, args CompileCProgArgs) (CompileCProgResult, error) {
	target, err := prog.GetTarget(args.TargetOS, args.TargetArch)
	if err != nil {
		return CompileCProgResult{}, err
	}
	currentC := extractCCode(args.CurrentCandidateReproC)
	expanded := strings.ReplaceAll(currentC, raceToolkitInclude, toolkit.GetRaceToolkit())
	formatted := []byte(expanded)

	bin, err := csource.BuildNoWarn(target, formatted)
	if err == nil {
		os.Remove(bin)
		return CompileCProgResult{
			CompilerError:   "",
			FormattedReproC: string(formatted),
		}, nil
	}
	return CompileCProgResult{
		CompilerError:   err.Error(),
		FormattedReproC: "",
	}, nil
}

var CompileCProg = aflow.NewFuncAction("compile-c-prog", CompileCProgFunc)

const raceToolkitInclude = `#include "race_toolkit.h"`

const repairerInstruction = `You are an experienced C developer.
Your goal is to repair a C program that failed to compile.
Analyze the compiler error and provide a corrected version of the C program.
Make the minimal necessary changes to fix the compilation error.
Preserve the structure, logic, and intent of the original code.
Do NOT replace the program with a dummy placeholder (e.g., an empty main function).
Print only the C program that could be executed directly, without backticks.`

const repairerPrompt = `C Program:
{{.CurrentCandidateReproC}}

Compiler Error:
{{.CompilerError}}`

type MergeReproCArgs struct {
	RawCandidateReproC      string
	RepairedCandidateReproC string
}

type MergeReproCResult struct {
	CurrentCandidateReproC string
}

func MergeReproCFunc(ctx *aflow.Context, args MergeReproCArgs) (MergeReproCResult, error) {
	if args.RepairedCandidateReproC != "" {
		return MergeReproCResult{CurrentCandidateReproC: args.RepairedCandidateReproC}, nil
	}
	return MergeReproCResult{CurrentCandidateReproC: args.RawCandidateReproC}, nil
}

var MergeReproC = aflow.NewFuncAction("merge-repro-c", MergeReproCFunc)

type TruncateLogArgs struct {
	ConsoleOutput        string
	StraceOutput         string
	CandidateCrashReport string
}

type TruncateLogResult struct {
	TruncatedConsoleOutput string
	TruncatedStraceOutput  string
	TruncatedCrashReport   string
}

func TruncateLogFunc(ctx *aflow.Context, args TruncateLogArgs) (TruncateLogResult, error) {
	truncate := func(log string, limit int) string {
		lines := strings.Split(log, "\n")
		if len(lines) > limit {
			half := limit / 2
			lines = slices.Concat(
				lines[:half],
				[]string{fmt.Sprintf("... [truncated %d lines] ...", len(lines)-limit)},
				lines[len(lines)-(limit-half):],
			)
		}
		return strings.Join(lines, "\n")
	}

	const (
		defaultLogLimit = 200
		straceLogLimit  = 200
	)

	return TruncateLogResult{
		TruncatedConsoleOutput: truncate(args.ConsoleOutput, defaultLogLimit),
		TruncatedStraceOutput:  truncate(args.StraceOutput, straceLogLimit),
		TruncatedCrashReport:   args.CandidateCrashReport,
	}, nil
}

var TruncateLog = aflow.NewFuncAction("truncate-log", TruncateLogFunc)

// OracleResult represents the result of the Oracle evaluation.
//
// nolint: lll
type OracleResult struct {
	Feedback     string `jsonschema:"Detailed feedback on the reproduction attempt"`
	TitleMatches bool   `jsonschema:"Whether the candidate crash title matches the expected bug"`
	// ProbePassed is the transient result evaluated by the Oracle for the current iteration.
	// True if the executed minimal capability probe successfully passed all VM checks.
	// If false, it indicates the probe failed. This is either a retryable logic error in the
	// probe program (which must be explained in Feedback), or an unrecoverable environmental
	// blocker (which must be reported via a non-empty TerminalError). This logical consistency
	// is strictly enforced by validateOracleOutputs.
	ProbePassed   bool   `jsonschema:"True if the executed program was a minimal capability probe and all checks succeeded, false otherwise."`
	TerminalError string `jsonschema:"If a terminal environmental or hardware blocker is encountered (e.g., missing /dev/kvm or other required hardware, missing critical kernel modules/files, or sandbox restrictions that cannot be bypassed by C code edits), specify a descriptive error message explaining the missing dependency. Do NOT set this based on git commits mentioning bug titles or fixes. Otherwise, leave this empty."`
}

type InitialResearchResult struct {
	BugExplanation       string `jsonschema:"Concise technical root cause analysis of the bug"`
	InitialReproStrategy string `jsonschema:"Concrete step-by-step minimal C reproduction strategy"`
}

type GeneratorResult struct {
	RawCandidateReproC string `jsonschema:"The C reproducer code"`
	IsProbe            bool   `jsonschema:"-"`
}

type LoopControllerArgs struct {
	Feedback             string
	TitleMatches         bool
	CandidateReproduced  bool
	FormattedReproC      string
	CandidateBugTitle    string
	CandidateCrashReport string
	IsProbe              bool
	TestError            string
	// ProbePassed is the transient result evaluated by the Oracle for the current iteration.
	ProbePassed bool
	// CapabilitiesVerified is the persisted capability check status across loop iterations.
	CapabilitiesVerified bool
	TerminalError        string
	OracleFeedback       string
}

type LoopControllerResult struct {
	ContinueSignal string
	ReproC         string
	OracleFeedback string
	// LatestOracleFeedback is the oracle feedback for the last attempt only,
	// while OracleFeedback accumulates feedback for all attempts.
	LatestOracleFeedback  string
	Reproduced            bool
	ReproducedBugTitle    string
	ReproducedCrashReport string
	CapabilitiesVerified  bool
	EquivalenceAnalysis   string
}

func LoopControllerFunc(ctx *aflow.Context, args LoopControllerArgs) (LoopControllerResult, error) {
	res := LoopControllerResult{
		OracleFeedback:       args.Feedback,
		CapabilitiesVerified: args.CapabilitiesVerified,
	}

	if args.TerminalError != "" {
		// Setting ContinueSignal to empty terminates the outer DoWhile loop.
		// We return a FlowError wrapper to prevent this environmental failure
		// from triggering monitoring alerts as a syzkaller infrastructure bug.
		res.ContinueSignal = ""
		return res, aflow.FlowError(fmt.Errorf("terminal environment failure: %s", args.TerminalError))
	}

	if args.IsProbe {
		// Only update when IsProbe is true to avoid overwriting the persisted state on full candidate runs.
		res.CapabilitiesVerified = args.ProbePassed
	}

	if args.CandidateReproduced && args.TitleMatches {
		res.ReproC = args.FormattedReproC
		res.Reproduced = true
		res.ReproducedBugTitle = args.CandidateBugTitle
		res.ReproducedCrashReport = args.CandidateCrashReport
		res.ContinueSignal = ""
		res.EquivalenceAnalysis = args.Feedback
	} else {
		if args.CandidateReproduced && !args.TitleMatches {
			res.OracleFeedback = fmt.Sprintf(
				"Collision detected: candidate reproducer triggered a crash with title %q, "+
					"which does not match the expected bug.\n%s",
				args.CandidateBugTitle, args.Feedback,
			)
		}
		res.LatestOracleFeedback = res.OracleFeedback
		attempt := strings.Count("\n"+args.OracleFeedback, "\n=== Attempt ") + 1
		res.OracleFeedback = fmt.Sprintf("=== Attempt %d ===\n%s", attempt, res.OracleFeedback)
		if args.OracleFeedback != "" {
			res.OracleFeedback = args.OracleFeedback + "\n\n" + res.OracleFeedback
		}
		res.ContinueSignal = "continue"
	}

	return res, nil
}

var LoopController = aflow.NewFuncAction("loop-controller", LoopControllerFunc)

type GeneratorValidationState struct {
	CapabilitiesVerified bool `json:",omitempty"`
}

func validateGeneratorOutputs(ctx *aflow.Context, state GeneratorValidationState,
	res GeneratorResult) (GeneratorResult, error) {
	res.IsProbe = !state.CapabilitiesVerified
	return res, nil
}

type OracleValidationState struct {
	IsProbe             bool
	CandidateReproduced bool
}

func validateOracleOutputs(ctx *aflow.Context, state OracleValidationState, res OracleResult) (OracleResult, error) {
	if state.IsProbe {
		if !res.ProbePassed && res.TerminalError == "" && res.Feedback == "" {
			return res, aflow.BadCallError("when ProbePassed is false, you must provide Feedback " +
				"explaining what failed, or set TerminalError if it is unrecoverable")
		}
		if res.TerminalError != "" && res.ProbePassed {
			return res, aflow.BadCallError("TerminalError is set, so ProbePassed must be false")
		}
	} else {
		if state.CandidateReproduced {
			if !res.TitleMatches && res.Feedback == "" {
				return res, aflow.BadCallError("collision detected (TitleMatches is false but " +
					"CandidateReproduced is true), you must provide Feedback explaining the collision")
			}
		} else {
			if res.Feedback == "" && res.TerminalError == "" {
				return res, aflow.BadCallError("reproduction failed to trigger the crash, you must " +
					"provide Feedback explaining why and how to improve the reproducer, or set " +
					"TerminalError if it is unrecoverable")
			}
		}
	}
	return res, nil
}

type ExpandToolkitArgs struct {
	RawCandidateReproC string
}

type ExpandToolkitResult struct {
	CandidateReproC string
}

func ExpandToolkitFunc(ctx *aflow.Context, args ExpandToolkitArgs) (ExpandToolkitResult, error) {
	repro := strings.ReplaceAll(args.RawCandidateReproC, raceToolkitInclude, toolkit.GetRaceToolkit())
	return ExpandToolkitResult{CandidateReproC: repro}, nil
}

var ExpandToolkit = aflow.NewFuncAction("expand-toolkit", ExpandToolkitFunc)

type MergeStrategyArgs struct {
	InitialReproStrategy string
	RefinedReproStrategy string
}

type MergeStrategyResult struct {
	CurrentReproStrategy string
}

func MergeStrategyFunc(ctx *aflow.Context, args MergeStrategyArgs) (MergeStrategyResult, error) {
	if args.RefinedReproStrategy != "" {
		return MergeStrategyResult{CurrentReproStrategy: args.RefinedReproStrategy}, nil
	}
	return MergeStrategyResult{CurrentReproStrategy: args.InitialReproStrategy}, nil
}

var MergeStrategy = aflow.NewFuncAction("merge-strategy", MergeStrategyFunc)

type SaveReproCArgs struct {
	Reproduced bool
	ReproC     string
}

type SaveReproCResult struct {
}

func SaveReproCFunc(ctx *aflow.Context, args SaveReproCArgs) (SaveReproCResult, error) {
	if !args.Reproduced || args.ReproC == "" {
		return SaveReproCResult{}, nil
	}

	path := filepath.Join(ctx.Workdir, "repro.c")
	err := os.WriteFile(path, []byte(args.ReproC), 0644)
	if err != nil {
		return SaveReproCResult{}, fmt.Errorf("failed to save repro.c: %w", err)
	}
	fmt.Printf("Saved reproducer to %s\n", path)
	return SaveReproCResult{}, nil
}

var SaveReproC = aflow.NewFuncAction("save-repro-c", SaveReproCFunc)

const (
	maxReproCAttempts = 10
	// Iteration 1 is the capability probe, leaving up to 4 reproduction attempts for trigger-bug.
	maxTriggerBugAttempts = 5
)

type reproCPipelineOpts struct {
	afterIndex      []aflow.Action
	maxIterations   int
	onMaxIterations aflow.Action
}

func reproCPipeline(opts reproCPipelineOpts) aflow.Action {
	codeTools := common.CodeAccessToolsWithGit(false)
	tools := aflow.Tools(codeTools, toolkit.ToolGetToolkit)
	steps := []aflow.Action{
		kernel.Checkout,
		kernel.Build,
		codesearcher.PrepareIndex,
	}
	steps = append(steps, opts.afterIndex...)
	steps = append(steps,
		&aflow.LLMAgent{
			Name:                "initial-researcher",
			Model:               aflow.CoreModel,
			Outputs:             aflow.LLMOutputs[InitialResearchResult](),
			MaxIterations:       100,
			AllowPartialResults: true,
			Instruction:         initialResearcherInstruction,
			Prompt:              initialResearcherPrompt,
			Tools:               tools,
		},
		&aflow.DoWhile{
			MaxIterations:   opts.maxIterations,
			While:           "ContinueSignal",
			OnMaxIterations: opts.onMaxIterations,
			Do: aflow.Pipeline(
				&aflow.If{
					Condition: "OracleFeedback",
					Do: &aflow.LLMAgent{
						Name:                "strategy-refiner",
						Model:               aflow.CoreModel,
						Reply:               "RefinedReproStrategy",
						MaxIterations:       100,
						AllowPartialResults: true,
						Instruction:         refinerInstruction,
						Prompt:              refinerPrompt,
						Tools:               tools,
					},
				},
				MergeStrategy,
				&aflow.LLMAgent{
					Name:  "repro-generator",
					Model: aflow.CoreModel,
					Outputs: aflow.ValidatedLLMOutputs[GeneratorResult, GeneratorValidationState](
						validateGeneratorOutputs),
					MaxIterations:       100,
					AllowPartialResults: true,
					Instruction:         generatorInstruction,
					Prompt:              generatorPrompt,
					Tools:               tools,
				},
				&aflow.DoWhile{
					MaxIterations: 3,
					While:         "CompilerError",
					Do: aflow.Pipeline(
						MergeReproC,
						CompileCProg,
						&aflow.If{
							Condition: "CompilerError",
							Do: &aflow.LLMAgent{
								Name:          "repro-repairer",
								Model:         aflow.CoreModel,
								Reply:         "RepairedCandidateReproC",
								MaxIterations: 50,
								Instruction:   repairerInstruction,
								Prompt:        repairerPrompt,
								Tools:         tools,
							},
						},
					),
				},
				crash.RunCRepro,
				TruncateLog,
				&aflow.LLMAgent{
					Name:        "repro-oracle",
					Model:       aflow.CoreModel,
					Outputs:     aflow.ValidatedLLMOutputs[OracleResult, OracleValidationState](validateOracleOutputs),
					Instruction: oracleInstruction,
					Prompt:      oraclePrompt,
					// The oracle only diagnoses an execution: it needs code access tools, but not the toolkit.
					// Its verdict only steers the next attempt, so it reports a best-effort verdict
					// instead of failing the whole workflow if it runs out of iterations.
					Tools:               aflow.Tools(codeTools),
					MaxIterations:       30,
					AllowPartialResults: true,
				},
				LoopController,
			),
		},
		SaveReproC,
	)
	return aflow.Pipeline(steps...)
}

func init() {
	aflow.Register[ReproCInputs, ai.ReproCOutputs](
		ai.WorkflowReproC,
		"reproduce a kernel crash and generate a C reproducer",
		&aflow.Flow{
			Consts: map[string]any{
				"NeedStrace":       true,
				"ConsoleOnlyCrash": false,
				"TriggerBug":       false,
			},
			Root: reproCPipeline(reproCPipelineOpts{
				maxIterations: maxReproCAttempts,
			}),
		},
	)
	aflow.Register[TriggerBugInputs, ai.ReproCOutputs](
		ai.WorkflowTriggerBug,
		"trigger a kernel bug and generate a C reproducer",
		&aflow.Flow{
			Consts: map[string]any{
				"NeedStrace":        true,
				"ConsoleOnlyCrash":  true,
				"TriggerBug":        true,
				"RootCauseAnalysis": "",
			},
			Root: aflow.Pipeline(
				prepareTriggerBugDescription,
				reproCPipeline(reproCPipelineOpts{
					afterIndex: []aflow.Action{
						&aflow.If{
							Condition: "CheckSymbols",
							Do:        codesearcher.CheckSymbolsExist,
						},
					},
					maxIterations:   maxTriggerBugAttempts,
					onMaxIterations: onMaxAttemptsNotReproduced,
				}),
			),
		},
	)
}

const initialResearcherInstruction = `You are a security researcher with deep Linux kernel background.
Your goal is to analyze a Linux kernel bug description and propose a strategy to reproduce it
with a minimal, standalone C program for the strictly defensive purpose of verifying a bugfix.

Report your findings using set-results with two fields:
- BugExplanation: a concise technical root cause analysis of the bug against the checked-out source tree
  (exact violated invariant, involved functions, structs, locks, lifecycles, and trigger conditions).
  This is passed to downstream agents to avoid re-researching the root cause on later attempts.
- InitialReproStrategy: concrete, actionable steps to trigger the bug from a minimal standalone C program
  (required setup, syscalls, on-disk/netlink structures, concurrency or timing requirements).
{{if .RootCauseAnalysis}}
A previous root cause analysis of this bug is provided.
Do NOT re-analyze the bug from scratch if this analysis is already accurate. Instead, use it as
your starting point: verify its key claims against the checked-out source tree and the bug description,
update any drifted line numbers or code details, correct anything inaccurate, record the verified
analysis in BugExplanation, and focus on designing InitialReproStrategy.
{{end}}
=== TOOL SELECTION GUIDELINES ===
- When looking up C function or struct definitions, prefer {{.toolCodesearchDefinitionSource}}
  and {{.toolCodesearchStructLayout}} first.
- Fall back to {{.toolReadFile}} or {{.toolGrepper}} only if symbol lookup fails or when inspecting macros,
  headers, or non-C files.

=== CRITICAL PROHIBITIONS ===
- Do NOT propose an exploit. Focus solely on minimal technical reproduction of the bug state.
- Do NOT write long explanations. Keep your analysis and strategy proposal concise.
- Do NOT assume that the target bug has already been fixed just because a git commit title
  or description mentions a similar bug or fix. Commit messages often reference related issues
  or partial fixes. Proceed with proposing a reproduction strategy regardless of historical fix commits.
- External user-space utilities (such as 'mkfs.*', 'ip', 'tc', 'modprobe') are NOT available in the VM.
  If a filesystem image is required, use codesearch/read-file tools to inspect the kernel's superblock
  validation logic (e.g., fill_super and UAPI on-disk headers) and specify how to construct a minimal
  raw image directly in C.`

const initialResearcherPrompt = `Bug Description: {{.BugDescription}}
{{if .RootCauseAnalysis}}
A previous root cause analysis of this bug concluded:

{{.RootCauseAnalysis}}
{{end}}`

const refinerInstruction = `You are an expert in Linux kernel debugging.
Refine the reproduction strategy based on feedback from previous attempts.
Analyze the technical diagnosis provided in the oracle feedback and translate it into concrete,
step-by-step instructions for the repro-generator on how to modify the code structure, alignments,
offsets, or parameters of the candidate program.{{if .BugExplanation}}
Use the provided Root Cause Analysis as your technical reference instead of re-researching the bug
from scratch, unless execution evidence contradicts it.{{end}}

=== TOOL SELECTION GUIDELINES ===
- Prefer {{.toolCodesearchDefinitionSource}} and {{.toolCodesearchStructLayout}} first for symbol lookups.
- Fall back to {{.toolReadFile}} or {{.toolGrepper}} for macros, headers, or if symbol lookup fails.

=== CRITICAL PROHIBITIONS ===
- Do NOT repeat searches for the same symbols or files. Use information you have already gathered.
- Do NOT write long explanations. Keep your reasoning short and focused on actionable changes.
- Do NOT assume a bug is fixed based on git commit history.
- External user-space binaries (e.g., 'mkfs.gfs2', 'mkfs.btrfs', 'mkfs.*', 'ip', 'modprobe') do NOT
  exist in the VM. Never propose calling external binaries; if a filesystem image is needed, inspect the
  kernel's superblock validation code and specify the exact on-disk structs/magic bytes to write in C.
- If you are stuck, try a different approach or proceed to generate a candidate reproducer.`

const refinerPrompt = `Bug Description: {{.BugDescription}}
{{if .BugExplanation}}
Root Cause Analysis:
{{.BugExplanation}}
{{end}}
Current Strategy: {{.CurrentReproStrategy}}
Feedback: {{.OracleFeedback}}`

const generatorInstruction = `You are a security researcher with deep Linux kernel background.
Your goal is to generate a minimal, standalone C program for the strictly defensive
purpose of verifying a bugfix in an isolated environment.

To ensure that we can diagnose why a program might fail to run on the test environment,
you MUST include detailed logging and error checking in the generated C program:
1. Call 'setvbuf(stdout, NULL, _IONBF, 0);' at the very beginning of 'main()' and use 'printf(...)'
   for all progress messages and error logs so output is never lost if the program hangs or crashes.
2. Every system call and file operation (e.g., socket, bind, listen, connect, ioctl, send, open, fopen)
   must check for a failure return value. Never silently ignore a failed open/fopen or fall back to a
   default device node without logging an error.
3. If a call fails, it must print a specific error message including the function name
   and the error string (use strerror(errno)), and then exit with a non-zero status.
4. The program must print a message after every successful major step.
5. Generate code that follows this pattern for all operations:
    int res = do_something();
    if (res < 0) {
        printf("[-] Failed to do_something: %s\n", strerror(errno));
        exit(1);
    }
    printf("[+] do_something successful.\n");
6. The compilation and development environment (including compilers, build
   systems, makefiles, and kernel build/header directories) is NOT available
   on the target test VM guest. Do NOT check for, build, or reference any
   compilation tools, build files, or kernel development directories.
7. Do NOT execute shell commands or run external binaries (e.g. by using
   functions like 'system()', 'popen()', or the 'exec' family such as
   'execve()' or 'execlp()'). Utilities like 'mkfs.*', 'mount', 'ip', and 'modprobe'
   do NOT exist in the VM guest. All environment checks, capability probings,
   filesystem image creation (writing raw superblock/on-disk structures to a file
   or loop device), and reproduction steps must be performed directly in C using
   standard Linux system calls.
8. Respect standard VM kernel command-line limits: 'max_loop=32', 'nbds_max=32',
   and 'dummy_hcd.num=32'. Always use low device indices in the range 0..31
   (e.g., '/dev/loop0', 'nbd0') rather than high indices like 100 or 200.
9. Include standard Linux UAPI headers (e.g., '<linux/nl80211.h>', '<linux/nbd.h>')
   or verify exact enum/macro values using codesearch tools rather than guessing
   integer constants in '#define' directives. If using 'race_toolkit.h', write
   '#include "race_toolkit.h"' rather than copying its definitions inline.
10. When reproducing asynchronous kernel timeouts or warnings, always
    include a sufficient delay (using sleep or similar) after deleting
    or unregistering the device to allow the kernel's asynchronous
    timeout to trigger before program exit.
11. Never write to kernel log or console devices (e.g. '/dev/kmsg', '/dev/console',
    '/dev/tty*'), never trigger sysrq (e.g. '/proc/sysrq-trigger'), and never print
    text that imitates a kernel crash, oops, BUG, WARNING, or sanitizer report.
    Only trigger the genuine kernel bug through standard kernel interfaces.

{{if not .CapabilitiesVerified}}
=== PHASE 1: CAPABILITY PROBING (GENERATION) ===
You MUST start by generating a simple 'probe' program first. This is a strict, non-negotiable requirement
to verify that the test environment has the necessary kernel capabilities and privileges.
This program's sole purpose is to verify subsystem availability and privileges by probing specific
device files, subsystems, or syscalls (for example: opening /dev/vhci to check if the virtual
Bluetooth controller is accessible, loading a minimal dummy BPF program, or making a specific
socket/ioctl call).

Print clear messages indicating success or failure of these probes, and exit with 0 only if
all checks pass.
Do NOT attempt complex logic, and do NOT try to trigger the actual bug/crash in this first version,
regardless of how simple the reproducer seems. You must wait until a successful probe run has been
confirmed in the environment (i.e., when CapabilitiesVerified becomes true).
{{else}}
=== PHASE 2: BUG REPRODUCTION (GENERATION) ===
You must now generate a full reproducer candidate attempting to trigger the target bug/crash.
Do NOT generate a probe program. Focus directly on triggering the bug/crash described in the description.
You can assume that all necessary kernel capabilities and privileges (e.g., access to /dev/vhci,
ability to load BPF programs, etc.) have already been verified and are available in the environment.

Do not spend too much time analyzing or trying to generate a perfect one-shot reproducer.
Instead, follow an iterative approach: generate a simple candidate, execute it, analyze the results,
and improve it. Keep your reasoning steps short and focused on the next logical experiment.
{{end}}`

const generatorPrompt = `Bug Description: {{.BugDescription}}
Strategy: {{.CurrentReproStrategy}}

{{if .CurrentCandidateReproC}}
Previous Reproducer Attempt:
{{.CurrentCandidateReproC}}
{{end}}

{{if .LatestOracleFeedback}}
Execution Results & Debugging Feedback for the Previous Attempt:
{{.LatestOracleFeedback}}
{{end}}`

const oracleInstruction = `You are a security researcher with deep Linux kernel background.
Analyze the results of running the generated program.

=== CRITICAL ENVIRONMENT & TARGET CLASSIFICATION ===
Set 'TerminalError' to a descriptive error message ONLY if:
1. The execution failed due to missing hardware device nodes, subsystems, kernel modules, or privilege limits
   that cannot be loaded, created, or bypassed by user-space C code edits in the VM guest.
2. The target source files or functions described in the bug description do not exist in the checked-out codebase,
   meaning the codebase version is mismatched and the target code is absent.
3. The bug description is NOT a runtime kernel bug (for example, it is a compile-time kernel build error or
   a user-space Go runtime panic in syzkaller itself).

=== CRITICAL PROHIBITIONS ===
- Do NOT classify a run as a terminal failure or assume a bug is fixed based on git log entries, commit titles,
  or commit messages. Reproducibility can ONLY be determined by executing reproducer candidates in the VM.
- Do NOT set 'TerminalError' because an external user-space binary or command-line utility (e.g., 'mkfs.gfs2',
  'mkfs.btrfs', 'mkfs.*', 'ip', 'tc', 'modprobe') is missing from the VM guest (ENOENT). Executing external
  binaries is forbidden; instruct the strategy-refiner and repro-generator to perform the setup or construct
  minimal on-disk filesystem structures directly in C.
- Do NOT suggest C code strategies, repairs, or namespace bypasses when setting 'TerminalError'.
- Note on Strace Output: strace is invoked with '-e !wait4,clock_nanosleep,nanosleep', so 'sleep()', 'usleep()',
  'nanosleep()', 'clock_nanosleep()', and 'wait4()' calls executed by the C program are intentionally omitted
  from Strace Output. In addition, middle lines of long logs are truncated ('... [truncated N lines] ...').
  Always inspect the Executed C Program before concluding that the program exited without sleeping or waiting.
- Review Previous Attempts Feedback before giving instructions so you do not contradict earlier findings or
  re-recommend an approach that already failed or hung in a previous attempt.
- Use the code access tools to verify kernel behavior, ioctl numbers, struct layouts and constants before
  recommending them. Never quote such values from memory. Keep tool use focused: you only need to diagnose
  this execution, not to re-research the whole bug.{{if .BugExplanation}}{{if .TriggerBug}}
- Use the provided Root Cause Analysis as an initial hypothesis to diagnose failed reproduction attempts
  instead of re-researching from scratch, while trusting actual execution evidence if it contradicts the
  hypothesis; do NOT use it to reject 'TitleMatches' if the triggered crash is a different genuine bug
  matching the target described in the bug description.{{else}}
- Use the provided Root Cause Analysis to evaluate crash equivalence ('TitleMatches') and diagnose failed
  reproduction attempts instead of re-researching the bug from scratch, while trusting actual execution
  evidence if it contradicts the initial analysis.{{end}}{{end}}
{{- if .TriggerBug}}
- Never set 'TitleMatches' or 'ProbePassed' to true if 'Executed C Program' writes to '/dev/kmsg',
  '/dev/console', or '/dev/tty*', or triggers sysrq (e.g., '/proc/sysrq-trigger'); instead set them to
  false and instruct the generator to remove those writes. (Kernel fault injection is allowed and must
  not be rejected.)
- If you are asked to wrap up before finishing your analysis, set 'TitleMatches' only if you have confirmed
  the crash is a genuine bug matching the target described in the bug description (for example, rooted in
  or reached through the target function), never set 'TerminalError', and describe the unverified parts
  in 'Feedback'.
{{- else}}
- If you are asked to wrap up before finishing your analysis, set 'TitleMatches' only if the crash titles
  match exactly, never set 'TerminalError', and describe the unverified parts in 'Feedback'.
{{- end}}

{{if .IsProbe}}
=== PHASE 1: CAPABILITY PROBING (EVALUATION) ===
The executed program was a simple environment probe.
Use this to guide your classification and feedback:
1. If the execution was successful (all environment/subsystem probes passed and program exited with 0),
   set the field 'ProbePassed' to true and provide feedback explicitly indicating that the environment
   is ready and the agent should now proceed to generate the full reproducer in the next iteration.
2. If the probe failed (e.g., missing permissions, missing devices, or sandbox restrictions),
   set the field 'ProbePassed' to false, and explain what failed in the 'Feedback'
   field so the generator can adjust its setups.
{{else}}
=== PHASE 2: BUG REPRODUCTION (EVALUATION) ===
The executed program was a full reproducer candidate attempting to trigger the target bug/crash.
Use this to guide your classification and feedback:
1. If a crash was triggered (Reproduced is true):
{{- if .TriggerBug}}
   - Determine if the triggered crash is a genuine kernel bug matching the target described in
     the bug description (for example, rooted in the target function or reached through it,
     manifesting in a caller or callee).
   - If so, set TitleMatches to true and provide a clear technical explanation connecting the
     crash to the target in the 'Feedback' field.
   - If the crash is completely unrelated to the target (an unrelated collision),
     set TitleMatches to false and explain why it is unrelated in 'Feedback'.
{{- else}}
   - Determine if the triggered crash matches the expected bug.
   - If you conclude they represent the same underlying bug (the same root cause)
     despite different titles, crash signatures, or call traces, set TitleMatches
     to true and provide a detailed, technical, and verbose explanation of the
     equivalence in the 'Feedback' field.
   - If they do not represent the same bug (a completely unrelated crash/collision),
     set TitleMatches to false and explain the collision in 'Feedback'.
   - If they match exactly, set TitleMatches to true and provide a brief confirmation in 'Feedback'.
{{- end}}
2. If the execution was successful (exit 0) WITHOUT a crash (Reproduced is false):
   - The reproduction attempt failed to trigger the bug. Analyze the executed C program and the
     console/strace output to understand why the bug did not trigger (e.g., timing, input arguments,
     silent error handling, environment setup) and provide feedback on how to improve the reproducer
     logic to trigger the crash.

Critical Diagnostic Rule for Reproduction Failures:
If the reproduction attempt fails (e.g., a system call returns an error, or a
warning/error message appears in the console log), you MUST:
1. Identify the failing system call from the execution trace or strace output.
2. Identify any corresponding warning or error messages in the console log.
3. Provide a clear technical diagnosis in the feedback identifying the failing call,
   return code (errno), and error messages so the strategy-refiner can analyze the root cause.
{{end}}`

const oraclePrompt = `Bug Description: {{.BugDescription}}
{{if .BugExplanation}}
Root Cause Analysis:
{{.BugExplanation}}
{{end}}
IsProbe: {{.IsProbe}}
Reproduced: {{.CandidateReproduced}}
{{if .CurrentCandidateReproC}}
Executed C Program:
{{.CurrentCandidateReproC}}
{{end}}
{{if .OracleFeedback}}
Previous Attempts Feedback:
{{.OracleFeedback}}
{{end}}
Console Output: {{.TruncatedConsoleOutput}}
Strace Output: {{.TruncatedStraceOutput}}
Crash Report: {{.TruncatedCrashReport}}
{{if .OtherCrashReports}}
Other crashes triggered:
{{range .OtherCrashReports}}
{{.}}
{{end}}
{{end}}
{{if .TestError}}Boot/Compilation Error: {{.TestError}}{{end}}`
