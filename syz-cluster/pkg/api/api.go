// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package api defines the core data types, client interfaces, and request/response structures
// used for communication between components and workflow steps.
package api

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/vcs"
)

// TriageResult is the output passed to other workflow steps.
type TriageResult struct {
	// If set, ignore the patch series completely.
	SkipReason string `json:"skip_reason"`
	// Fuzzing configuration to try (NULL if nothing).
	Targets []*TestTarget `json:"targets"`
}

type TrackType string

const (
	TrackKASAN TrackType = "KASAN"
	TrackKMSAN TrackType = "KMSAN"
)

const (
	VMTypeQEMU = "qemu"
	VMTypeGCE  = "gce"
)

// DefaultVMType returns vmType if non-empty, or VMTypeQEMU otherwise.
func DefaultVMType(vmType string) string {
	if vmType == "" {
		return VMTypeQEMU
	}
	return vmType
}

// TestTarget groups the testing tasks that share the same base/patched builds.
type TestTarget struct {
	Base    BuildRequest `json:"base"`
	Patched BuildRequest `json:"patched"`
	Track   string       `json:"track"` // E.g. KASAN.
	Fuzz    *FuzzConfig  `json:"fuzz"`
	Retest  *RetestTask  `json:"retest"`
}

// RetestTask re(runs) the reproducers of the specified findings.
type RetestTask struct {
	Findings []string `json:"findings"`
}

const (
	FocusNet       = "net"
	FocusBluetooth = "bluetooth"
	FocusKVM       = "kvm"
	FocusIoUring   = "io_uring"
	FocusBPF       = "bpf"
	FocusFS        = "fs"
	FocusUSB       = "usb"
	FocusMM        = "mm"
)

const MaxRCFocusedPatches = 35

// FuzzConfig represents a set of parameters passed to the fuzz step.
// The triage step aggregates multiple KernelFuzzConfig to construct FuzzConfig.
type FuzzConfig struct {
	Focus []string `json:"focus" yaml:"focus"`
	// TODO: this is temporarily here. We should do it at the beginning of the fuzzing step,
	// where we do have the built binary and can extract exact symbol names / PC symbols.
	FocusSymbols []string `json:"focus_symbols" yaml:"focus_symbols"`
	CorpusURLs   []string `json:"corpus_urls" yaml:"corpus_urls"`
	// Don't expect kernel coverage for the patched area.
	SkipCoverCheck bool `json:"skip_cover_check" yaml:"skip_cover_check"`
	// Only report the bugs that match the regexp.
	BugTitleRe string `json:"bug_title_re" yaml:"bug_title_re"`
	BaseCommit string `json:"base_commit,omitempty" yaml:"base_commit,omitempty"`
	BaseTree   string `json:"base_tree,omitempty" yaml:"base_tree,omitempty"`
	VMType     string `json:"vm_type,omitempty" yaml:"vm_type,omitempty"`
}

type TreeType string

const (
	TreeTypeUpstream TreeType = "upstream"
	TreeTypeStable   TreeType = "stable"
)

// Tree represents a git tree. The triage step of the workflow will request these from controller.
type Tree struct {
	Name       string   `json:"name" yaml:"name"` // Primary key.
	URL        string   `json:"URL" yaml:"URL"`
	Branch     string   `json:"branch" yaml:"branch"`
	EmailLists []string `json:"email_lists" yaml:"email_lists"`
	Type       TreeType `json:"type" yaml:"type"`
}

// KernelFuzzConfig is a specific fuzzing assignment.
// Based on it, the triage step will construct FuzzTasks.
type KernelFuzzConfig struct {
	Track          string `json:"track" yaml:"track"` // E.g. KASAN.
	KernelConfig   string `json:"kernel_config" yaml:"kernel_config"`
	Focus          string `json:"focus" yaml:"focus"`
	CorpusURL      string `json:"corpus_url" yaml:"corpus_url"`
	SkipCoverCheck bool   `json:"skip_cover_check" yaml:"skip_cover_check"`
	BugTitleRe     string `json:"bug_title_re" yaml:"bug_title_re"`
}

// FuzzTriageTarget is a single record in the list of supported fuzz configs.
type FuzzTriageTarget struct {
	PathRegexps        []string            `json:"path_regexps" yaml:"path_regexps"`
	ExcludePathRegexps []string            `json:"exclude_path_regexps,omitempty" yaml:"exclude_path_regexps,omitempty"`
	Focus              string              `json:"focus" yaml:"focus"`
	CorpusURL          string              `json:"corpus_url" yaml:"corpus_url"`
	Campaigns          []*KernelFuzzConfig `json:"campaigns" yaml:"campaigns"`
}

type BuildRequest struct {
	Arch          string   `json:"arch"`
	TreeName      string   `json:"tree_name"`
	TreeURL       string   `json:"tree_url"`
	CommitHash    string   `json:"commit_hash"`
	ConfigName    string   `json:"config_name"` // These are known to both the triage and build steps.
	EnableConfigs []string `json:"enable_configs,omitempty"`
	SeriesID      string   `json:"series_id"`
	JobID         string   `json:"job_id,omitempty"`
	// Record build errors, but don't report them (see RawFinding.SkipReport).
	SkipReport bool `json:"skip_report,omitempty"`
}

// BuildResult is returned from the build workflow step.
type BuildResult struct {
	BuildID string `json:"build_id"`
	Success bool   `json:"success"`
}

type Build struct {
	Arch         string    `json:"arch"`
	VMType       string    `json:"vm_type,omitempty"`
	TreeName     string    `json:"tree_name"`
	TreeURL      string    `json:"tree_url"`
	CommitHash   string    `json:"commit_hash"`
	CommitDate   time.Time `json:"commit_date"`
	ConfigName   string    `json:"config_name"`
	SeriesID     string    `json:"series_id"`
	JobID        string    `json:"job_id,omitempty"`
	Compiler     string    `json:"compiler"`
	BuildSuccess bool      `json:"build_success"`
}

const (
	TestRunning string = "running"
	TestPassed  string = "passed"
	TestSkipped string = "skipped"
	TestFailed  string = "failed" // TODO: drop it? only mark completion?
	TestError   string = "error"
)

type SessionTest struct {
	SessionID      string `json:"session_id"`
	BaseBuildID    string `json:"base_build_id"`
	PatchedBuildID string `json:"patched_build_id"`
	TestName       string `json:"test_name"`
	Result         string `json:"result"`
	Log            []byte `json:"log"`
}

type SessionTestStep struct {
	TestName  string `json:"test_name"`
	Title     string `json:"title"`
	Log       []byte `json:"log"`
	FindingID string `json:"finding_id"`
	Target    string `json:"target"`
	Result    string `json:"result"`
}

const (
	StepTargetPatched = "patched"
	StepTargetBase    = "base"
)

const (
	StepResultPassed = "passed"
	StepResultFailed = "failed"
	StepResultError  = "error"
)

type BootResult struct {
	Success bool `json:"success"`
}

// RawFinding is a kernel crash, boot error, etc. found during a test.
// It's reported as RawFinding, but for the report purposes it's converted to Finding.
type RawFinding struct {
	SessionID        string `json:"session_id"`
	TestName         string `json:"test_name"`
	Title            string `json:"title"`
	Report           []byte `json:"report"`
	Log              []byte `json:"log"`
	SyzRepro         []byte `json:"syz_repro"`
	SyzReproOpts     []byte `json:"syz_repro_opts"`
	CRepro           []byte `json:"c_repro"`
	ConfirmedByAI    bool   `json:"confirmed_by_ai,omitempty"`
	TriageTrajectory []byte `json:"triage_trajectory,omitempty"`
	// Only show the finding on the web dashboard, don't include it in the reports.
	SkipReport bool `json:"skip_report,omitempty"`
}

type Series struct {
	ID                string        `json:"id"` // Only included in the reply.
	ExtID             string        `json:"ext_id"`
	Title             string        `json:"title"`
	AuthorEmail       string        `json:"author_email"`
	Cc                []string      `json:"cc"`
	Version           int           `json:"version"`
	Link              string        `json:"link"`
	SubjectTags       []string      `json:"subject_tags"`
	PublishedAt       time.Time     `json:"published_at"`
	Patches           []SeriesPatch `json:"patches"`
	BaseCommitHint    string        `json:"base_commit_hint"`
	XStable           string        `json:"x_stable,omitempty"`
	XKernelTestBranch string        `json:"x_kernel_test_branch,omitempty"`
}

func (s *Series) PatchBodies() [][]byte {
	var ret [][]byte
	for _, patch := range s.Patches {
		ret = append(ret, patch.Body)
	}
	return ret
}

func (s *Series) ModifiedFiles() []string {
	if s == nil {
		return nil
	}
	var files []string
	for _, patch := range s.PatchBodies() {
		for _, diff := range vcs.ParseGitDiff(patch) {
			files = append(files, diff.Name)
		}
	}
	slices.Sort(files)
	return slices.Compact(files)
}

var stableTitleRe = regexp.MustCompile(`^(?:\[\s*|(?:\b))(?:linux-|stable-)?v?\d+\.\d+(?:\.y|\.\d+)?(?:\s*\]|:|\s)`)

// IsStableBackport returns whether the series appears to be an explicit developer backport targeting
// a specific stable kernel version (e.g. "[PATCH 5.15.y]" or "v5.15: ...").
// Patches that merely Cc stable@vger.kernel.org without a version in the title or subject tags are
// not treated as backports, as they are typically upstream bug fixes meant for upstream trees.
func (s *Series) IsStableBackport() bool {
	if s == nil || s.IsStableRC() {
		return false
	}
	if slices.ContainsFunc(s.SubjectTags, func(tag string) bool {
		return strings.EqualFold(tag, "autosel") ||
			strings.EqualFold(tag, "stable") ||
			StableVersion(tag) != ""
	}) {
		return true
	}
	return stableTitleRe.MatchString(s.Title)
}

func (s *Series) GetStableRCVersion() string {
	if s == nil || s.XStable != "review" {
		return ""
	}
	return StableVersion(s.XKernelTestBranch)
}

func (s *Series) IsStableRC() bool {
	return s.GetStableRCVersion() != ""
}

var stableVersionRe = regexp.MustCompile(
	`^(?:linux-|stable-)?v?(\d+\.\d+)(?:\.y|\.\d+)?(?:-v?\d+\.\d+(?:\.y|\.\d+)?)*$`,
)

func StableVersion(str string) string {
	m := stableVersionRe.FindStringSubmatch(str)
	if m == nil {
		return ""
	}
	return m[1]
}

type SeriesPatch struct {
	Seq   int    `json:"seq"`
	Title string `json:"title"`
	Link  string `json:"link"`
	Body  []byte `json:"body"`
}

type NewSession struct {
	ExtID         string      `json:"ext_id"`
	Tags          []string    `json:"tags"`
	DirectRequest bool        `json:"direct_request"`
	ReportLevel   ReportLevel `json:"report_level,omitempty"`
}

type ReportLevel string

const (
	ReportLevelAll  ReportLevel = "all"
	ReportLevelBugs ReportLevel = "bugs"
	ReportLevelNone ReportLevel = "none"
)

type ReportType string

const (
	ReportTypeBug       ReportType = "bug"
	ReportTypePatchTest ReportType = "patch-test"
)

type ReportTestStep struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type ReportTest struct {
	Name   string           `json:"name"`
	Status string           `json:"status"`
	Steps  []ReportTestStep `json:"steps"`
}

type SessionReport struct {
	ID         string       `json:"id"`
	Type       ReportType   `json:"type"`
	Moderation bool         `json:"moderation"`
	Series     *Series      `json:"series"`
	Findings   []*Finding   `json:"findings"`
	Link       string       `json:"link"` // URL to the web dashboard.
	Cc         []string     `json:"cc,omitempty"`
	Tests      []ReportTest `json:"tests,omitempty"`
	PatchLink  string       `json:"patch_link,omitempty"`
	InReplyTo  string       `json:"in_reply_to,omitempty"`
	Error      string       `json:"error,omitempty"`
	SkipReason string       `json:"skip_reason,omitempty"`
}

type Finding struct {
	Title                string    `json:"title"`
	Report               string    `json:"report"`
	LogURL               string    `json:"log_url"`
	Build                BuildInfo `json:"build"`
	LinkCRepro           string    `json:"c_repro"`
	LinkSyzRepro         string    `json:"syz_repro"`
	LinkTriageTrajectory string    `json:"triage_trajectory,omitempty"`
	Invalidated          bool      `json:"invalidated"`
	ConfirmedByAI        bool      `json:"confirmed_by_ai,omitempty"`
}

type BuildInfo struct {
	TreeName   string `json:"tree_name"`
	TreeURL    string `json:"tree_url"`
	BaseCommit string `json:"base_commit"`
	Arch       string `json:"arch"`
	Compiler   string `json:"compiler"`
	ConfigLink string `json:"config_link"`
}

type JobType string

const (
	JobPatchTest JobType = "patch_test"
)

type SubmitJobRequest struct {
	Type      JobType  `json:"type"`
	ReportID  string   `json:"report_id"`
	Reporter  string   `json:"reporter"`
	User      string   `json:"user"`
	ExtID     string   `json:"ext_id"`
	Cc        []string `json:"cc"`
	PatchData []byte   `json:"patch_data"`
}

type SubmitJobResponse struct {
	JobID     string `json:"job_id"`
	SessionID string `json:"session_id"`
}

type FindingGroup struct {
	Build      Build    `json:"build"`
	FindingIDs []string `json:"finding_ids"`
}

type Job struct {
	ID            string         `json:"id"`
	Patch         []byte         `json:"patch"`
	ReportID      string         `json:"report_id"`
	FindingGroups []FindingGroup `json:"finding_groups,omitempty"`
}

type SessionInfo struct {
	Series              *Series `json:"series"`
	Job                 *Job    `json:"job,omitempty"`
	Direct              bool    `json:"direct"`
	TriageLogURI        string  `json:"triage_log_uri,omitempty"`
	TriageTrajectoryURI string  `json:"triage_trajectory_uri,omitempty"`
}
