// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	_ "net/http/pprof" // app.yaml restricts this to admins
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/logging/logadmin"
	"github.com/google/syzkaller/dashboard/app/aidb"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/hash"
	"github.com/google/syzkaller/pkg/html"
	"github.com/google/syzkaller/pkg/html/urlutil"
	"github.com/google/syzkaller/pkg/report"
	"github.com/google/syzkaller/pkg/subsystem"
	"github.com/google/syzkaller/pkg/vcs"
	"golang.org/x/sync/errgroup"
	"google.golang.org/api/iterator"
	"google.golang.org/appengine/v2"
	db "google.golang.org/appengine/v2/datastore"
	"google.golang.org/appengine/v2/log"
	"google.golang.org/appengine/v2/memcache"
	proto "google.golang.org/genproto/googleapis/appengine/logging/v1"
	ltype "google.golang.org/genproto/googleapis/logging/type"
)

// This file contains web UI http handlers.

func initHTTPHandlers() {
	http.Handle("/{$}", handlerWrapper(handleMain))
	http.Handle("/bug", handlerWrapper(handleBug))
	http.Handle("/text", handlerWrapper(handleText))
	http.Handle("/ai_job", handlerWrapper(handleAIJobPage))
	http.Handle("/admin", handlerWrapper(handleAdmin))
	http.Handle("/x/.config", handlerWrapper(handleTextX(textKernelConfig)))
	http.Handle("/x/log.txt", handlerWrapper(handleTextX(textCrashLog)))
	http.Handle("/x/report.txt", handlerWrapper(handleTextX(textCrashReport)))
	http.Handle("/x/repro.syz", handlerWrapper(handleTextX(textReproSyz)))
	http.Handle("/x/repro.c", handlerWrapper(handleTextX(textReproC)))
	http.Handle("/x/repro.log", handlerWrapper(handleTextX(textReproLog)))
	http.Handle("/x/fsck.log", handlerWrapper(handleTextX(textFsckLog)))
	http.Handle("/x/patch.diff", handlerWrapper(handleTextX(textPatch)))
	http.Handle("/x/bisect.txt", handlerWrapper(handleTextX(textLog)))
	http.Handle("/x/error.txt", handlerWrapper(handleTextX(textError)))
	http.Handle("/x/minfo.txt", handlerWrapper(handleTextX(textMachineInfo)))
	http.Handle("/x/ai_root_cause", handlerWrapper(handleAIRootCause))
	http.Handle("/{ns}", handlerWrapper(handleMain))
	http.Handle("/{ns}/fixed", handlerWrapper(handleFixed))
	http.Handle("/{ns}/invalid", handlerWrapper(handleInvalid))
	http.Handle("/{ns}/graph/bugs", handlerWrapper(handleKernelHealthGraph))
	http.Handle("/{ns}/graph/lifetimes", handlerWrapper(handleGraphLifetimes))
	http.Handle("/{ns}/graph/resolution", handlerWrapper(handleResolutionGraph))
	http.Handle("/{ns}/graph/fuzzing", handlerWrapper(handleGraphFuzzing))
	http.Handle("/{ns}/graph/crashes", handlerWrapper(handleGraphCrashes))
	http.Handle("/{ns}/graph/found-bugs", handlerWrapper(handleFoundBugsGraph))
	http.Handle("/{ns}/graph/coverage", handlerWrapper(handleCoverageGraph))
	http.Handle("/{ns}/graph/ai", handlerWrapper(handleAIGraphs))
	http.Handle("/{ns}/coverage/file", handlerWrapper(handleFileCoverage))
	http.Handle("/{ns}/coverage", handlerWrapper(handleCoverageHeatmap))
	http.Handle("/{ns}/coverage/subsystems", handlerWrapper(handleSubsystemsCoverageHeatmap))
	http.Handle("/{ns}/repos", handlerWrapper(handleRepos))
	http.Handle("/{ns}/bug-summaries", handlerWrapper(handleBugSummaries))
	http.Handle("/{ns}/syz-dungeon", handlerWrapper(handleDungeon))
	http.Handle("/{ns}/syz-dungeon/hero/{id}", handlerWrapper(handleHeroProfile))
	http.Handle("/{ns}/syz-dungeon/kingdom/{id}", handlerWrapper(handleKingdomProfile))
	http.Handle("/{ns}/subsystems", handlerWrapper(handleSubsystemsList))
	http.Handle("/{ns}/backports", handlerWrapper(handleBackports))
	http.Handle("/{ns}/s/{subsystem...}", handlerWrapper(handleSubsystemPage))
	http.Handle("/{ns}/manager/{manager...}", handlerWrapper(handleManagerPage))
	http.Handle("/{ns}/c_repro", handlerWrapper(handleCReproPage))
	http.Handle("/{ns}/ai", handlerWrapper(handleAIJobsPage))
	http.HandleFunc("/cron/cache_update", cacheUpdate)
	http.HandleFunc("/cron/dungeon_preheat", handleDungeonPreheat)
	http.HandleFunc("/cron/minute_cache_update", handleMinuteCacheUpdate)
	http.HandleFunc("/cron/deprecate_assets", handleDeprecateAssets)
	http.HandleFunc("/cron/refresh_subsystems", handleRefreshSubsystems)
	http.HandleFunc("/cron/subsystem_reports", handleSubsystemReports)
	http.HandleFunc("/cron/update_coverdb_subsystems", handleUpdateCoverDBSubsystems)
	http.HandleFunc("/cron/ai_patch_sync", handleAIPatchSync)
}

type uiMainPage struct {
	Header         *uiHeader
	Now            time.Time
	Decommissioned bool
	Managers       *uiManagerList
	BugFilter      *uiBugFilter
	Groups         []*uiBugGroup
}

type uiBugFilter struct {
	Filter  *userBugFilter
	DropURL func(string, string) string
	SetURL  func(string, string) string
}

func makeUIBugFilter(ctx context.Context, filter *userBugFilter) *uiBugFilter {
	url := getCurrentURL(ctx)
	return &uiBugFilter{
		Filter: filter,
		DropURL: func(name, value string) string {
			return urlutil.DropParam(url, name, value)
		},
		SetURL: func(name, value string) string {
			return urlutil.SetParam(url, name, value)
		},
	}
}

type uiManagerList struct {
	RepoLink string
	List     []*uiManager
}

func makeManagerList(managers []*uiManager, ns string) *uiManagerList {
	return &uiManagerList{
		RepoLink: fmt.Sprintf("/%s/repos", ns),
		List:     managers,
	}
}

type uiTerminalPage struct {
	Header    *uiHeader
	Now       time.Time
	Bugs      *uiBugGroup
	Stats     *uiBugStats
	BugFilter *uiBugFilter
}

type uiBugStats struct {
	Total          int
	AutoObsoleted  int
	ReproObsoleted int
	UserObsoleted  int
}

func (stats *uiBugStats) Record(bug *Bug, bugReporting *BugReporting) {
	stats.Total++
	switch bug.Status {
	case BugStatusInvalid:
		if bugReporting.Auto {
			stats.AutoObsoleted++
		} else {
			stats.UserObsoleted++
		}
		if bug.StatusReason == dashapi.InvalidatedByRevokedRepro {
			stats.ReproObsoleted++
		}
	}
}

type uiReposPage struct {
	Header *uiHeader
	Repos  []*uiRepo
}

type uiRepo struct {
	URL    string
	Branch string
	Alias  string
}

func (r uiRepo) String() string {
	return r.URL + " " + r.Branch
}

func (r uiRepo) Equals(other *uiRepo) bool {
	return r.String() == other.String()
}

type uiSubsystemPage struct {
	Header   *uiHeader
	Info     *uiSubsystem
	Children []*uiSubsystem
	Parents  []*uiSubsystem
	Groups   []*uiBugGroup
}

type uiSubsystemsPage struct {
	Header       *uiHeader
	List         []*uiSubsystem
	Unclassified *uiSubsystem
	SomeHidden   bool
	ShowAllURL   string
}

type uiSubsystem struct {
	Name        string
	Lists       string
	Maintainers string
	Open        uiSubsystemStats
	Fixed       uiSubsystemStats
}

type uiSubsystemStats struct {
	Count int
	Link  string
}

type uiAdminPage struct {
	Header              *uiHeader
	Log                 []byte
	Managers            *uiManagerList
	RecentJobs          *uiJobList
	PendingJobs         *uiJobList
	RunningJobs         *uiJobList
	TypeJobs            *uiJobList
	FixBisectionsLink   string
	CauseBisectionsLink string
	JobOverviewLink     string
	MemcacheStats       *memcache.Statistics
	Stopped             bool
	ConfirmStop         bool
	StopLink            string
	MoreStopClicks      int
}

type uiManagerPage struct {
	Header        *uiHeader
	Manager       *uiManager
	Message       string
	ShowReproForm bool
	Builds        []*uiBuild
	ReproTasks    []*uiReproTask
}

type uiReproTask struct {
	Time    time.Time
	Status  string
	Text    string
	LogLink string
}

type uiManager struct {
	Now                   time.Time
	Namespace             string
	Name                  string
	Link                  string // link to the syz-manager
	PageLink              string // link to the manager page
	CoverLink             string
	CurrentBuild          *uiBuild
	FailedBuildBugLink    string
	FailedSyzBuildBugLink string
	LastActive            time.Time
	CurrentUpTime         time.Duration
	MaxCorpus             int64
	MaxCover              int64
	TotalFuzzingTime      time.Duration
	TotalCrashes          int64
	TotalExecs            int64
	TotalExecsBad         bool // highlight TotalExecs in red
}

type uiBuild struct {
	Time                time.Time
	SyzkallerCommit     string
	SyzkallerCommitLink string
	SyzkallerCommitDate time.Time
	KernelRepo          string
	KernelBranch        string
	KernelAlias         string
	KernelCommit        string
	KernelCommitLink    string
	KernelCommitTitle   string
	KernelCommitDate    time.Time
	KernelConfigLink    string
	Assets              []*uiAsset
}

type uiBugDiscussion struct {
	Subject  string
	Link     string
	Total    int
	External int
	Last     time.Time
}

type uiReproAttempt struct {
	Time    time.Time
	Manager string
	LogLink string
}

type uiBugPage struct {
	Header          *uiHeader
	Now             time.Time
	Sections        []*uiCollapsible
	Crashes         *uiCrashTable
	LabelGroups     []*uiBugLabelGroup
	DebugSubsystems string
	Bug             *uiBugDetails
	PatchVersions   []*uiPatchVersion
	AIWorkflows     []*uiWorkflow
	AIJobs          []*uiAIJob
	Managers        []string
	DefaultManager  string
	AIRootCause     *uiAIRootCause
	// Set if the AI root cause analysis was requested, but the bug doesn't have it (anymore).
	AIRootCauseMissing bool
}

type uiAIRootCause struct {
	Summary          template.HTML
	Analysis         template.HTML
	KernelCommit     string
	KernelCommitLink string
	Expanded         bool
}

func (p *uiBugPage) GetJobs() []*uiAIJob {
	return p.AIJobs
}

func (p *uiBugPage) IsAdmin() bool {
	return p.Header.Admin
}

func (p *uiBugPage) ShowTestOnManager() bool {
	return p.Header.AIActions
}

type uiBugDetails struct {
	*uiBug
	// If DupOf is not nil, uiBug is a duplicate of DupOf.
	DupOf *uiBug
	// Dups are the bugs that have been deduplicated into uiBug.
	Dups *uiBugGroup
	// Similar are the bugs from other namespaces that have the same title.
	Similar         *uiBugGroup
	BisectCauseJob  *uiJob
	BisectCauseJobs []*uiJob
	BisectFixJob    *uiJob
	BisectFixJobs   []*uiJob
	FixCandidateJob *uiJob
	SampleReport    template.HTML
	Crashes         []*uiCrash
	TestPatchJobs   *uiJobList
}

type uiBugLabelGroup struct {
	Name   string
	Labels []*uiBugLabel
}

const (
	sectionBugList        = "bug_list"
	sectionJobList        = "job_list"
	sectionDiscussionList = "discussion_list"
	sectionTestResults    = "test_results"
	sectionReproAttempts  = "repro_attempts"
)

type uiCollapsible struct {
	Title string
	Show  bool   // By default it's collapsed.
	Type  string // Template system understands it.
	Value any
}

func makeCollapsibleBugJobs(title string, jobs []*uiJob) *uiCollapsible {
	return &uiCollapsible{
		Title: fmt.Sprintf("%s (%d)", title, len(jobs)),
		Type:  sectionJobList,
		Value: &uiJobList{
			PerBug: true,
			Jobs:   jobs,
		},
	}
}

type uiBugGroup struct {
	Now           time.Time
	Caption       string
	Fragment      string
	Namespace     string
	ShowNamespace bool
	ShowPatch     bool
	ShowPatched   bool
	ShowStatus    bool
	ShowIndex     int
	Bugs          []*uiBug
	DispLastAct   bool
	DispDiscuss   bool
}

type uiJobList struct {
	Title  string
	PerBug bool
	Jobs   []*uiJob
}

type uiCommit struct {
	Hash       string
	Repo       string
	Branch     string
	Title      string
	Link       string
	Author     string
	AuthorName string
	Date       time.Time
}

type uiBug struct {
	Namespace      string
	Title          string
	ImpactScore    int
	NumCrashes     int64
	NumCrashesBad  bool
	NumDups        int
	DupNumCrashes  int64
	BisectCause    BisectStatus
	BisectFix      BisectStatus
	FirstTime      time.Time
	LastTime       time.Time
	ReportedTime   time.Time
	FixTime        time.Time
	ClosedTime     time.Time
	HasCRepro      bool
	HasSyzRepro    bool
	ReportingIndex int
	Status         string
	Link           string
	ExternalLink   string
	CreditEmail    string
	Commits        []*uiCommit
	PatchedOn      []string
	MissingOn      []string
	NumManagers    int
	LastActivity   time.Time
	Labels         []*uiBugLabel
	Discussions    DiscussionSummary
	ID             string
}

type uiBugLabel struct {
	Name string
	Link string
}

type uiCrash struct {
	Title           string
	Manager         string
	Time            time.Time
	Maintainers     string
	LogLink         string
	LogHasStrace    bool
	ReportLink      string
	ReproSyzLink    string
	ReproCLink      string
	ReproOpts       string
	ReproIsRevoked  bool
	ReproLogLink    string
	MachineInfoLink string
	Assets          []*uiAsset
	*uiBuild
}

type uiAsset struct {
	Title       string
	DownloadURL string
	FsckLogURL  string
	FsIsClean   bool
}

type uiCrashTable struct {
	Crashes []*uiCrash
	Caption string
}

type uiJob struct {
	*dashapi.JobInfo
	Crash *uiCrash
	// InvalidateJobKey, CancelJobKey, and CSRFToken are set only for jobs
	// that the current user can invalidate or cancel.
	InvalidateJobKey string `json:"-"`
	CancelJobKey     string `json:"-"`
	CSRFToken        string `json:"-"`
	FixCandidate     bool
	// AIBisection is set if this is not a syz-ci job, but a result of an AI bisection job.
	AIBisection bool
	// StillPresent is set if AI fix bisection determined that the bug is not fixed yet.
	StillPresent bool
}

type uiBackportGroup struct {
	From       *uiRepo
	To         *uiRepo
	Namespaces []string
	List       []*uiBackport
}

type uiBackportBug struct {
	Bug   *uiBug
	Crash *uiCrash
}

type uiBackport struct {
	Commit *uiCommit
	Bugs   map[string][]uiBackportBug // namespace -> list of related bugs in it
}

type uiBackportsPage struct {
	Header           *uiHeader
	Groups           []*uiBackportGroup
	DisplayNamespace func(string) string
}

type userBugFilter struct {
	Manager     string // show bugs that happened on the manager
	OnlyManager string // show bugs that happened ONLY on the manager
	Labels      []string
	NoSubsystem bool
	WithRepro   bool
	WithAIPatch bool

	HasAI                    bool
	BugsWithPendingAIPatches map[string]bool
}

func cachedBugIDsWithPendingPatch(ctx context.Context, ns string) ([]string, error) {
	return cachedObject(ctx,
		fmt.Sprintf("%s-ai-pending-patches", ns),
		5*time.Minute,
		func(ctx context.Context) ([]string, error) {
			return aidb.LoadBugIDsWithPendingPatch(ctx, ns, []ai.WorkflowType{
				ai.WorkflowPatching,
				ai.WorkflowPatchIteration,
			})
		},
	)
}

func (filter *userBugFilter) InitializeAI(ctx context.Context, ns string) error {
	if filter == nil {
		return nil
	}
	filter.HasAI = getNsConfig(ctx, ns).AI != nil
	if !filter.WithAIPatch {
		return nil
	}
	bugIDs, err := cachedBugIDsWithPendingPatch(ctx, ns)
	if err != nil {
		return err
	}
	filter.BugsWithPendingAIPatches = make(map[string]bool)
	for _, id := range bugIDs {
		filter.BugsWithPendingAIPatches[id] = true
	}
	return nil
}

func MakeBugFilter(r *http.Request) (*userBugFilter, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return &userBugFilter{
		NoSubsystem: r.FormValue("no_subsystem") != "",
		Manager:     r.FormValue("manager"),
		OnlyManager: r.FormValue("only_manager"),
		Labels:      r.Form["label"],
		WithRepro:   r.FormValue("with_repro") != "",
		WithAIPatch: r.FormValue("with_ai_patch") != "",
	}, nil
}

// checkAccess verifies that the filter does not refer to labels hidden from the current user.
// Otherwise, filtering could be used to find out which bugs have the hidden labels.
func (filter *userBugFilter) checkAccess(ctx context.Context, r *http.Request) error {
	for _, rawLabel := range filter.Labels {
		label, _ := splitLabel(rawLabel)
		if err := checkAccessLevel(ctx, r, labelAccessLevel(label)); err != nil {
			return err
		}
	}
	return nil
}

func (filter *userBugFilter) MatchManagerName(name string) bool {
	target := filter.ManagerName()
	return target == "" || target == name
}

func (filter *userBugFilter) ManagerName() string {
	if filter != nil && filter.OnlyManager != "" {
		return filter.OnlyManager
	}
	if filter != nil && filter.Manager != "" {
		return filter.Manager
	}
	return ""
}

func (filter *userBugFilter) MatchBug(ctx context.Context, bug *Bug) bool {
	if filter == nil {
		return true
	}
	if filter.WithRepro && !bug.HasRepro() {
		return false
	}
	if filter.WithAIPatch && !filter.BugsWithPendingAIPatches[bug.keyHash(ctx)] {
		return false
	}
	if filter.OnlyManager != "" && (len(bug.HappenedOn) != 1 || bug.HappenedOn[0] != filter.OnlyManager) {
		return false
	}
	if filter.Manager != "" && !stringInList(bug.HappenedOn, filter.Manager) {
		return false
	}
	if filter.NoSubsystem && len(bug.LabelValues(SubsystemLabel)) > 0 {
		return false
	}
	for _, rawLabel := range filter.Labels {
		label, value := splitLabel(rawLabel)
		if !bug.HasLabel(label, value) {
			return false
		}
	}
	return true
}

func (filter *userBugFilter) Hash() string {
	return hash.String([]byte(fmt.Sprintf("%#v", filter)))
}

func splitLabel(rawLabel string) (BugLabelType, string) {
	label, value, _ := strings.Cut(rawLabel, ":")
	return BugLabelType(label), value
}

func (filter *userBugFilter) Any() bool {
	if filter == nil {
		return false
	}
	return len(filter.Labels) > 0 || filter.OnlyManager != "" ||
		filter.Manager != "" || filter.NoSubsystem ||
		filter.WithRepro || filter.WithAIPatch
}

// handleMain serves main page.
func handleMain(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	accessLevel := accessLevel(ctx, r)
	filter, err := MakeBugFilter(r)
	if err != nil {
		return fmt.Errorf("%w: failed to parse URL parameters", ErrClientBadRequest)
	}
	if err := filter.checkAccess(ctx, r); err != nil {
		return err
	}
	if err := filter.InitializeAI(ctx, hdr.Namespace); err != nil {
		return err
	}
	managers, err := CachedUIManagers(ctx, accessLevel, hdr.Namespace, filter)
	if err != nil {
		return err
	}
	groups, err := fetchNamespaceBugs(ctx, accessLevel, hdr.Namespace, filter)
	if err != nil {
		return err
	}
	for _, group := range groups {
		if getNsConfig(ctx, hdr.Namespace).DisplayDiscussions {
			group.DispDiscuss = true
		} else {
			group.DispLastAct = true
		}
	}
	data := &uiMainPage{
		Header:         hdr,
		Decommissioned: getNsConfig(ctx, hdr.Namespace).Decommissioned,
		Now:            timeNow(ctx),
		Groups:         groups,
		Managers:       makeManagerList(managers, hdr.Namespace),
		BugFilter:      makeUIBugFilter(ctx, filter),
	}

	if r.FormValue("json") == "1" {
		w.Header().Set("Content-Type", "application/json")
		return writeJSONVersionOf(w, data)
	}

	return serveTemplate(w, "main.html", data)
}

func handleFixed(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	return handleTerminalBugList(ctx, w, r, &TerminalBug{
		Status:      BugStatusFixed,
		Subpage:     "/fixed",
		ShowPatch:   true,
		ShowPatched: true,
		Filter:      nil,
	})
}

func handleInvalid(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	return handleTerminalBugList(ctx, w, r, &TerminalBug{
		Status:    BugStatusInvalid,
		Subpage:   "/invalid",
		ShowPatch: false,
		ShowStats: true,
		Filter:    nil,
	})
}

func handleManagerPage(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost && r.FormValue("send-repro") != "" {
		return ErrClientMethodNotAllowed
	}
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	managers, err := CachedUIManagers(ctx, accessLevel(ctx, r), hdr.Namespace, nil)
	if err != nil {
		return err
	}
	var manager *uiManager
	if _, managerName, ok := strings.Cut(r.URL.Path, "/manager/"); ok {
		manager = findManager(managers, managerName)
	}
	if manager == nil {
		return fmt.Errorf("%w: manager is unknown", ErrClientBadRequest)
	}
	builds, err := loadBuilds(ctx, hdr.Namespace, manager.Name, BuildNormal)
	if err != nil {
		return fmt.Errorf("failed to query builds: %w", err)
	}
	managerPage := &uiManagerPage{Manager: manager, Header: hdr}
	accessLevel := accessLevel(ctx, r)
	if accessLevel >= AccessUser {
		managerPage.ShowReproForm = true
		if r.Method == http.MethodPost {
			if repro := r.PostFormValue("send-repro"); repro != "" {
				err := saveReproTask(ctx, hdr.Namespace, manager.Name, []byte(repro))
				if err != nil {
					return fmt.Errorf("failed to request reproduction: %w", err)
				}
				managerPage.Message = "Repro request was saved!"
			}
		}
		tasks, err := loadReproTasks(ctx, hdr.Namespace, manager.Name, 5)
		if err != nil {
			return fmt.Errorf("failed to load repro tasks: %w", err)
		}
		for _, task := range tasks {
			uiTask, err := makeUIReproTask(ctx, task)
			if err != nil {
				return fmt.Errorf("failed to make UI repro task: %w", err)
			}
			managerPage.ReproTasks = append(managerPage.ReproTasks, uiTask)
		}
	}

	for _, build := range builds {
		managerPage.Builds = append(managerPage.Builds, makeUIBuild(ctx, build, false))
	}
	return serveTemplate(w, "manager.html", managerPage)
}

func makeUIReproTask(ctx context.Context, task *ReproTask) (*uiReproTask, error) {
	text, _, err := getText(ctx, textCrashLog, task.Log)
	if err != nil {
		return nil, fmt.Errorf("failed to read text: %w", err)
	}
	status := "Pending"
	if task.AttemptsLeft > 0 && !task.LastAttempt.IsZero() {
		status = fmt.Sprintf("In Progress (%d attempts left)", task.AttemptsLeft)
	} else if task.AttemptsLeft == 0 {
		status = "Completed"
	}
	var logLink string
	if task.ResultLog != 0 {
		logLink = fmt.Sprintf("/text?tag=%s&id=%d", textReproLog, task.ResultLog)
	}
	return &uiReproTask{
		Time:    task.Created,
		Status:  status,
		Text:    string(text),
		LogLink: logLink,
	}, nil
}

func findManager(managers []*uiManager, name string) *uiManager {
	for _, mgr := range managers {
		if mgr.Name == name {
			return mgr
		}
	}
	return nil
}

func handleSubsystemPage(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	service := getNsConfig(ctx, hdr.Namespace).Subsystems.Service
	if service == nil {
		return fmt.Errorf("%w: the namespace does not have subsystems", ErrClientBadRequest)
	}
	var subsystem *subsystem.Subsystem
	if prefix, name, ok := strings.Cut(r.URL.Path, "/s/"); ok {
		if newName := getNsConfig(ctx, hdr.Namespace).Subsystems.Redirect[name]; newName != "" {
			http.Redirect(w, r, prefix+"/s/"+newName, http.StatusMovedPermanently)
			return nil
		}
		subsystem = service.ByName(name)
	}
	if subsystem == nil {
		return fmt.Errorf("%w: the subsystem is not found in the path %v", ErrClientBadRequest, r.URL.Path)
	}
	groups, err := fetchNamespaceBugs(ctx, accessLevel(ctx, r),
		hdr.Namespace, &userBugFilter{
			Labels: []string{
				BugLabel{
					Label: SubsystemLabel,
					Value: subsystem.Name,
				}.String(),
			},
		})
	if err != nil {
		return err
	}
	for _, group := range groups {
		group.DispDiscuss = getNsConfig(ctx, hdr.Namespace).DisplayDiscussions
	}
	cached, err := CacheGet(ctx, r, hdr.Namespace)
	if err != nil {
		return err
	}
	children := []*uiSubsystem{}
	for _, item := range service.Children(subsystem) {
		uiChild := createUISubsystem(hdr.Namespace, item, cached)
		if uiChild.Open.Count+uiChild.Fixed.Count == 0 {
			continue
		}
		children = append(children, uiChild)
	}
	parents := []*uiSubsystem{}
	for _, item := range subsystem.Parents {
		parents = append(parents, createUISubsystem(hdr.Namespace, item, cached))
	}
	slices.SortFunc(children, func(a, b *uiSubsystem) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return serveTemplate(w, "subsystem_page.html", &uiSubsystemPage{
		Header:   hdr,
		Info:     createUISubsystem(hdr.Namespace, subsystem, cached),
		Children: children,
		Parents:  parents,
		Groups:   groups,
	})
}

func handleBackports(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	json := r.FormValue("json") == "1"
	backports, err := loadAllBackports(ctx, json)
	if err != nil {
		return err
	}
	var groups []*uiBackportGroup
	accessLevel := accessLevel(ctx, r)
	for _, backport := range backports {
		outgoing := stringInList(backport.FromNs, hdr.Namespace)
		ui := &uiBackport{
			Commit: backport.Commit,
			Bugs:   map[string][]uiBackportBug{},
		}
		incoming := false
		for _, bugInfo := range backport.Bugs {
			bug := bugInfo.bug
			if accessLevel < bug.sanitizeAccess(ctx, accessLevel) {
				continue
			}
			if !outgoing && bug.Namespace != hdr.Namespace {
				// If it's an incoming backport, don't include other namespaces.
				continue
			}
			if bug.Namespace == hdr.Namespace {
				incoming = true
			}
			ui.Bugs[bug.Namespace] = append(ui.Bugs[bug.Namespace], uiBackportBug{
				Bug:   bugInfo.Bug,
				Crash: bugInfo.Crash,
			})
		}
		if len(ui.Bugs) == 0 {
			continue
		}

		// Display either backports to/from repos of the namespace
		// or the backports that affect bugs from the current namespace.
		if !outgoing && !incoming {
			continue
		}
		var group *uiBackportGroup
		for _, existing := range groups {
			if backport.From.Equals(existing.From) &&
				backport.To.Equals(existing.To) {
				group = existing
				break
			}
		}
		if group == nil {
			group = &uiBackportGroup{
				From: backport.From,
				To:   backport.To,
			}
			groups = append(groups, group)
		}
		group.List = append(group.List, ui)
	}
	for _, group := range groups {
		var nsList []string
		for _, backport := range group.List {
			for ns := range backport.Bugs {
				nsList = append(nsList, ns)
			}
		}
		nsList = unique(nsList)
		slices.Sort(nsList)
		group.Namespaces = nsList
	}
	slices.SortFunc(groups, func(a, b *uiBackportGroup) int {
		return cmp.Compare(a.From.String()+a.To.String(), b.From.String()+b.To.String())
	})
	page := &uiBackportsPage{
		Header: hdr,
		Groups: groups,
		DisplayNamespace: func(ns string) string {
			return getNsConfig(ctx, ns).DisplayTitle
		},
	}
	if json {
		w.Header().Set("Content-Type", "application/json")
		return writeJSONVersionOf(w, page)
	}
	return serveTemplate(w, "backports.html", page)
}

type rawBackportBug struct {
	Bug   *uiBug
	Crash *uiCrash
	bug   *Bug
}

type rawBackport struct {
	Commit *uiCommit
	From   *uiRepo
	FromNs []string // namespaces that correspond to From
	To     *uiRepo
	Bugs   []rawBackportBug
}

func loadAllBackports(ctx context.Context, loadCrashes bool) ([]*rawBackport, error) {
	list, err := relevantBackportJobs(ctx)
	if err != nil {
		return nil, err
	}
	if loadCrashes {
		if err := fullBackportInfo(ctx, list); err != nil {
			return nil, err
		}
	}
	var ret []*rawBackport
	perCommit := map[string]*rawBackport{}
	for _, info := range list {
		job := info.job
		jobCommit := job.Commits[0]
		// The same repository may be known under several addresses, see vcs.CanonicalRepoURL.
		to := &uiRepo{URL: vcs.CanonicalRepoURL(job.MergeBaseRepo), Branch: job.MergeBaseBranch}
		from := &uiRepo{URL: vcs.CanonicalRepoURL(job.KernelRepo), Branch: job.KernelBranch}
		commit := &uiCommit{
			Hash:       jobCommit.Hash,
			Title:      jobCommit.Title,
			Link:       vcs.CommitLink(from.URL, jobCommit.Hash),
			Repo:       from.URL,
			Branch:     from.Branch,
			Author:     jobCommit.Author,
			AuthorName: jobCommit.AuthorName,
			Date:       jobCommit.Date,
		}

		hash := from.String() + to.String() + commit.Hash
		backport := perCommit[hash]
		if backport == nil {
			backport = &rawBackport{
				From:   from,
				FromNs: namespacesForRepo(ctx, from.URL, from.Branch),
				To:     to,
				Commit: commit}
			ret = append(ret, backport)
			perCommit[hash] = backport
		}
		bug := rawBackportBug{
			Bug: createUIBug(ctx, info.bug, nil, nil),
			bug: info.bug,
		}
		if info.crashBuild != nil {
			bug.Crash = makeUICrash(ctx, info.crash, info.crashBuild)
		}
		backport.Bugs = append(backport.Bugs, bug)
	}
	return ret, nil
}

func namespacesForRepo(ctx context.Context, url, branch string) []string {
	var ret []string
	for ns, cfg := range getConfig(ctx).Namespaces {
		has := false
		for _, repo := range cfg.Repos {
			if repo.NoPoll {
				continue
			}
			if vcs.SameRepo(repo.URL, url) && repo.Branch == branch {
				has = true
				break
			}
		}
		if has {
			ret = append(ret, ns)
		}
	}
	return ret
}

func handleRepos(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	repos, err := loadRepos(ctx, hdr.Namespace)
	if err != nil {
		return err
	}
	return serveTemplate(w, "repos.html", &uiReposPage{
		Header: hdr,
		Repos:  repos,
	})
}

type TerminalBug struct {
	Status      int
	Subpage     string
	ShowPatch   bool
	ShowPatched bool
	ShowStats   bool
	Filter      *userBugFilter
}

func handleTerminalBugList(ctx context.Context, w http.ResponseWriter, r *http.Request, typ *TerminalBug) error {
	accessLevel := accessLevel(ctx, r)
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	hdr.Subpage = typ.Subpage
	typ.Filter, err = MakeBugFilter(r)
	if err != nil {
		return fmt.Errorf("%w: failed to parse URL parameters", ErrClientBadRequest)
	}
	if err := typ.Filter.checkAccess(ctx, r); err != nil {
		return err
	}
	extraBugs := []*Bug{}
	if typ.Status == BugStatusFixed {
		// Mix in bugs that have pending fixes.
		extraBugs, err = fetchFixPendingBugs(ctx, hdr.Namespace, typ.Filter.ManagerName())
		if err != nil {
			return err
		}
	}
	bugs, stats, err := fetchTerminalBugs(ctx, accessLevel, hdr.Namespace, typ, extraBugs)
	if err != nil {
		return err
	}
	if !typ.ShowStats {
		stats = nil
	}
	data := &uiTerminalPage{
		Header:    hdr,
		Now:       timeNow(ctx),
		Bugs:      bugs,
		Stats:     stats,
		BugFilter: makeUIBugFilter(ctx, typ.Filter),
	}

	if r.FormValue("json") == "1" {
		w.Header().Set("Content-Type", "application/json")
		return writeJSONVersionOf(w, data)
	}

	return serveTemplate(w, "terminal.html", data)
}

func handleAdmin(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	accessLevel := accessLevel(ctx, r)
	if accessLevel != AccessAdmin {
		return ErrAccess
	}
	if r.Method != http.MethodPost && r.FormValue("action") != "" {
		return ErrClientMethodNotAllowed
	}
	if r.Method == http.MethodPost {
		switch action := r.PostFormValue("action"); action {
		case "memcache_flush":
			if err := memcache.Flush(ctx); err != nil {
				return fmt.Errorf("failed to flush memcache: %w", err)
			}
		case "invalidate_bisection":
			return handleInvalidateBisection(ctx, w, r)
		case "emergency_stop":
			if err := recordEmergencyStop(ctx); err != nil {
				return fmt.Errorf("failed to record an emergency stop: %w", err)
			}
		default:
			return fmt.Errorf("%w: unknown action %q", ErrClientBadRequest, action)
		}
	}
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	var (
		memcacheStats *memcache.Statistics
		managers      []*uiManager
		errorLog      []byte
		recentJobs    []*uiJob
		pendingJobs   []*uiJob
		runningJobs   []*uiJob
		typeJobs      []*uiJob
	)
	g, _ := errgroup.WithContext(context.Background())
	g.Go(func() error {
		var err error
		memcacheStats, err = memcache.Stats(ctx)
		return err
	})
	g.Go(func() error {
		var err error
		managers, err = loadManagers(ctx, accessLevel, "", nil)
		return err
	})
	g.Go(func() error {
		var err error
		errorLog, err = fetchErrorLogs(ctx)
		return err
	})
	if r.FormValue("job_type") != "" {
		value, err := strconv.Atoi(r.FormValue("job_type"))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrClientBadRequest, err)
		}
		g.Go(func() error {
			var err error
			typeJobs, err = loadJobsOfType(ctx, JobType(value))
			return err
		})
	} else {
		g.Go(func() error {
			var err error
			recentJobs, err = loadRecentJobs(ctx)
			return err
		})
		g.Go(func() error {
			var err error
			pendingJobs, err = loadPendingJobs(ctx)
			return err
		})
		g.Go(func() error {
			var err error
			runningJobs, err = loadRunningJobs(ctx)
			return err
		})
	}
	alreadyStopped := false
	g.Go(func() error {
		var err error
		alreadyStopped, err = emergentlyStopped(ctx)
		return err
	})
	err = g.Wait()
	if err != nil {
		return err
	}
	data := &uiAdminPage{
		Header:         hdr,
		Log:            errorLog,
		Managers:       makeManagerList(managers, hdr.Namespace),
		MemcacheStats:  memcacheStats,
		Stopped:        alreadyStopped,
		MoreStopClicks: 2,
		StopLink:       urlutil.SetParam("/admin", "stop_clicked", "1"),
	}
	if r.FormValue("stop_clicked") != "" {
		data.MoreStopClicks = 1
		data.ConfirmStop = true
		data.StopLink = ""
	}
	if r.FormValue("job_type") != "" {
		data.TypeJobs = &uiJobList{Title: "Last jobs:", Jobs: typeJobs}
		data.JobOverviewLink = "/admin"
	} else {
		data.RecentJobs = &uiJobList{Title: "Recent jobs:", Jobs: recentJobs}
		data.RunningJobs = &uiJobList{Title: "Running jobs:", Jobs: runningJobs}
		data.PendingJobs = &uiJobList{Title: "Pending jobs:", Jobs: pendingJobs}
		data.FixBisectionsLink = urlutil.SetParam("/admin", "job_type", fmt.Sprintf("%d", JobBisectFix))
		data.CauseBisectionsLink = urlutil.SetParam("/admin", "job_type", fmt.Sprintf("%d", JobBisectCause))
	}
	return serveTemplate(w, "admin.html", data)
}

// handleBug serves page about a single bug (which is passed in id argument).
func handleBug(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	bug, err := findBugByID(ctx, r)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrClientNotFound, err)
	}
	accessLevel := accessLevel(ctx, r)
	if err := checkAccessLevel(ctx, r, bug.sanitizeAccess(ctx, accessLevel)); err != nil {
		return err
	}
	if r.FormValue("debug_subsystems") != "" && accessLevel == AccessAdmin {
		return debugBugSubsystems(ctx, w, bug)
	}
	hdr, err := commonHeader(ctx, r, w, bug.Namespace)
	if err != nil {
		return err
	}
	cfg := getNsConfig(ctx, hdr.Namespace)
	bugDetails, err := loadBugDetails(ctx, bug, accessLevel, hdr.CSRFToken)
	if err != nil {
		return err
	}
	crashesTable := &uiCrashTable{
		Crashes: bugDetails.Crashes,
		Caption: fmt.Sprintf("Crashes (%d)", bugDetails.NumCrashes),
	}
	sections, err := createBugSections(ctx, cfg, accessLevel, bug, bugDetails)
	if err != nil {
		return err
	}
	aiWorkflows, aiJobs, patchVersions, err := loadBugAI(ctx, bug, hdr)
	if err != nil {
		return err
	}
	managers, err := CachedManagerList(ctx, bug.Namespace)
	if err != nil {
		return err
	}
	slices.Sort(managers)

	data := &uiBugPage{
		Header:         hdr,
		Now:            timeNow(ctx),
		Sections:       sections,
		LabelGroups:    getLabelGroups(ctx, bug, accessLevel),
		Crashes:        crashesTable,
		Bug:            bugDetails,
		PatchVersions:  patchVersions,
		AIWorkflows:    aiWorkflows,
		AIJobs:         aiJobs,
		Managers:       managers,
		DefaultManager: bugDefaultManager(ctx, bug, bugDetails),
	}
	data.AIRootCause, data.AIRootCauseMissing = makeUIAIRootCause(ctx, bug, r.FormValue(aiRootCauseParam) != "")
	if accessLevel == AccessAdmin && !bug.hasUserSubsystems() {
		data.DebugSubsystems = urlutil.SetParam(data.Bug.Link, "debug_subsystems", "1")
	}
	if r.Method == http.MethodPost {
		if err := handleBugPost(ctx, r, hdr, bug, aiWorkflows); err != nil {
			return err
		}
	}
	if r.FormValue("json") == "1" {
		w.Header().Set("Content-Type", "application/json")
		return writeJSONVersionOf(w, data)
	}

	return serveTemplate(w, "bug.html", data)
}

func loadBugAI(ctx context.Context, bug *Bug, hdr *uiHeader) (
	[]*uiWorkflow, []*uiAIJob, []*uiPatchVersion, error) {
	if !hdr.AI {
		return nil, nil, nil, nil
	}
	var aiWorkflows []*uiWorkflow
	var err error
	if hdr.AIActions {
		aiWorkflows, err = aiBugWorkflows(ctx, bug)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	jobs, err := aidb.LoadBugJobs(ctx, bug.keyHash(ctx))
	if err != nil {
		return nil, nil, nil, err
	}
	jobs = compactAIJobs(jobs)
	var aiJobs []*uiAIJob
	for _, job := range jobs {
		aiJobs = append(aiJobs, makeUIAIJob(job))
	}
	if !hdr.Admin {
		sanitizeUIJobs(aiJobs...)
	}
	patchVersions, err := getPatchVersions(ctx, bug, jobs, hdr.AIActions)
	if err != nil {
		return nil, nil, nil, err
	}
	return aiWorkflows, aiJobs, patchVersions, nil
}

func handleBugPost(ctx context.Context, r *http.Request, hdr *uiHeader,
	bug *Bug, aiWorkflows []*uiWorkflow) error {
	if workflow := r.PostFormValue("ai-job-create"); workflow != "" {
		if err := handleBugJobCreate(ctx, r, hdr, bug, aiWorkflows, workflow); err != nil {
			return err
		}
	}
	if reportingID := r.PostFormValue("ai-job-iteration"); reportingID != "" {
		if err := handleManualIterationJob(ctx, hdr, reportingID); err != nil {
			return err
		}
	}
	return nil
}

func bugDefaultManager(ctx context.Context, bug *Bug, bugDetails *uiBugDetails) string {
	defaultManager := ""
	if len(bugDetails.Crashes) > 0 {
		defaultManager = bugDetails.Crashes[0].Manager
	} else if len(bug.HappenedOn) > 0 {
		defaultManager = bug.HappenedOn[0]
	}
	manager, _ := activeManager(ctx, defaultManager, bug.Namespace)
	return manager
}

func handleBugJobCreate(ctx context.Context, r *http.Request, hdr *uiHeader,
	bug *Bug, aiWorkflows []*uiWorkflow, workflow string) error {
	if !hdr.AIActions {
		return ErrAccess
	}
	args, err := parseAIJobArgs(r, workflow, aiWorkflows)
	if err != nil {
		hdr.Message = err.Error()
		return nil
	}
	jobID, err := aiBugJobCreate(ctx, workflow, bug, args)
	if errors.Is(err, aidb.ErrDuplicateJob) {
		hdr.Message = fmt.Sprintf("AI workflow %v is already queued for this bug", workflow)
		hdr.MessageLink = fmt.Sprintf("/ai_job?id=%v", jobID)
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to create AI job %q: %w", workflow, err)
	}
	hdr.Message = fmt.Sprintf("AI workflow %v is created", workflow)
	return nil
}

func handleManualIterationJob(ctx context.Context, hdr *uiHeader, reportingID string) error {
	if !hdr.AIActions {
		return ErrAccess
	}
	job, err := aidb.CreatePatchIterationJob(ctx, reportingID, true)
	if err != nil {
		return fmt.Errorf("failed to create patch iteration job for %v: %w", reportingID, err)
	} else if job == nil {
		hdr.Message = "Iteration job is already running or in backoff."
		return nil
	}
	hdr.Message = "Patch iteration job triggered successfully."
	return nil
}

func parseAIJobArgs(r *http.Request, workflow string, aiWorkflows []*uiWorkflow) (map[string]any, error) {
	args := map[string]any{}
	var selected *uiWorkflow
	for _, w := range aiWorkflows {
		if w.Name == workflow {
			selected = w
			break
		}
	}
	if selected != nil && selected.CustomBaseCommit && r.PostFormValue("base_commit_type") == "custom" {
		if r.PostFormValue("base_commit") == "" {
			return nil, fmt.Errorf("custom base commit is empty")
		}
		args["BaseCommit"] = r.PostFormValue("base_commit")
	}
	if selected != nil && selected.SelectManager && r.PostFormValue("KernelConfigManager") != "" {
		args["KernelConfigManager"] = r.PostFormValue("KernelConfigManager")
	}
	return args, nil
}

func createBugSections(ctx context.Context, cfg *Config, accessLevel AccessLevel,
	bug *Bug, bugDetails *uiBugDetails) ([]*uiCollapsible, error) {
	var sections []*uiCollapsible
	if bugDetails.DupOf != nil {
		sections = append(sections, &uiCollapsible{
			Title: "Duplicate of",
			Show:  true,
			Type:  sectionBugList,
			Value: &uiBugGroup{
				Now:  timeNow(ctx),
				Bugs: []*uiBug{bugDetails.DupOf},
			},
		})
	}
	if dups := bugDetails.Dups; len(dups.Bugs) > 0 {
		sections = append(sections, &uiCollapsible{
			Title: fmt.Sprintf("Duplicate bugs (%d)", len(dups.Bugs)),
			Type:  sectionBugList,
			Value: dups,
		})
	}
	discussions, err := getBugDiscussionsUI(ctx, bug)
	if err != nil {
		return nil, err
	}
	if len(discussions) > 0 {
		sections = append(sections, &uiCollapsible{
			Title: fmt.Sprintf("Discussions (%d)", len(discussions)),
			Show:  true,
			Type:  sectionDiscussionList,
			Value: discussions,
		})
	}
	treeTestJobs, err := treeTestJobs(ctx, bug)
	if err != nil {
		return nil, err
	}
	if len(treeTestJobs) > 0 {
		sections = append(sections, &uiCollapsible{
			Title: fmt.Sprintf("Bug presence (%d)", len(treeTestJobs)),
			Show:  true,
			Type:  sectionTestResults,
			Value: treeTestJobs,
		})
	}
	if similar := bugDetails.Similar; len(similar.Bugs) > 0 {
		sections = append(sections, &uiCollapsible{
			Title: fmt.Sprintf("Similar bugs (%d)", len(similar.Bugs)),
			Show:  cfg.AccessLevel != AccessPublic,
			Type:  sectionBugList,
			Value: similar,
		})
	}
	testPatchJobs, err := loadTestPatchJobs(ctx, bug)
	if err != nil {
		return nil, err
	}
	if len(testPatchJobs) > 0 {
		sections = append(sections, &uiCollapsible{
			Title: fmt.Sprintf("Last patch testing requests (%d)", len(testPatchJobs)),
			Type:  sectionJobList,
			Value: &uiJobList{
				PerBug: true,
				Jobs:   testPatchJobs,
			},
		})
	}
	if accessLevel == AccessAdmin && len(bug.ReproAttempts) > 0 {
		reproAttempts := getReproAttempts(bug)
		sections = append(sections, &uiCollapsible{
			Title: fmt.Sprintf("Failed repro attempts (%d)", len(reproAttempts)),
			Type:  sectionReproAttempts,
			Value: reproAttempts,
		})
	}
	// bug.BisectFix is set to BisectNot in three cases :
	// - no fix bisections have been performed on the bug
	// - fix bisection was performed but resulted in a crash on HEAD
	// - there have been infrastructure problems during the job execution
	if showBisectAttempts(bugDetails.BisectFixJob, bugDetails.BisectFixJobs) {
		sections = append(sections, makeCollapsibleBugJobs(
			"Fix bisection attempts", bugDetails.BisectFixJobs))
	}
	// Similarly, a cause bisection can be repeated if there were infrastructure problems.
	if showBisectAttempts(bugDetails.BisectCauseJob, bugDetails.BisectCauseJobs) {
		sections = append(sections, makeCollapsibleBugJobs(
			"Cause bisection attempts", bugDetails.BisectCauseJobs))
	}
	return sections, nil
}

func loadBugDetails(ctx context.Context, bug *Bug, accessLevel AccessLevel, csrfToken string) (*uiBugDetails, error) {
	managers, err := CachedManagerList(ctx, bug.Namespace)
	if err != nil {
		return nil, err
	}
	state, err := loadReportingState(ctx)
	if err != nil {
		return nil, err
	}
	ret := &uiBugDetails{
		uiBug: createUIBug(ctx, bug, state, managers),
	}
	if bug.DupOf != "" {
		dup := new(Bug)
		if err := db.Get(ctx, db.NewKey(ctx, "Bug", bug.DupOf, 0, nil), dup); err != nil {
			return nil, err
		}
		if accessLevel >= dup.sanitizeAccess(ctx, accessLevel) {
			ret.DupOf = createUIBug(ctx, dup, state, managers)
		}
	}
	ret.Crashes, ret.SampleReport, err = loadCrashesForBug(ctx, bug)
	if err != nil {
		return nil, err
	}
	ret.Dups, err = loadDupsForBug(ctx, bug, state, managers, accessLevel)
	if err != nil {
		return nil, err
	}
	ret.Similar, err = loadSimilarBugsUI(ctx, bug, state, accessLevel)
	if err != nil {
		return nil, err
	}
	causeBisections, err := queryBugJobs(ctx, bug, JobBisectCause)
	if err != nil {
		return nil, fmt.Errorf("failed to load cause bisections: %w", err)
	}
	// Admins can invalidate bisections on the bug page.
	canInvalidate := accessLevel == AccessAdmin
	ret.BisectCauseJobs, err = causeBisections.uiAll(ctx, canInvalidate, csrfToken)
	if err != nil {
		return nil, fmt.Errorf("failed to load all fix bisections: %w", err)
	}
	// AI bisection results take priority over syz-ci ones, see Bug.AIBisectCause.
	if bug.AIBisectCause.present() {
		ret.BisectCauseJob = makeUIAIBisectJob(dashapi.JobBisectCause, &bug.AIBisectCause)
	} else if bug.BisectCause > BisectPending {
		ret.BisectCauseJob, err = causeBisections.uiBestBisection(ctx, canInvalidate, csrfToken)
		if err != nil {
			return nil, err
		}
	}
	fixBisections, err := queryBugJobs(ctx, bug, JobBisectFix)
	if err != nil {
		return nil, fmt.Errorf("failed to load fix bisections: %w", err)
	}
	ret.BisectFixJobs, err = fixBisections.uiAll(ctx, canInvalidate, csrfToken)
	if err != nil {
		return nil, fmt.Errorf("failed to load all fix bisections: %w", err)
	}
	if bug.AIBisectFix.present() {
		ret.BisectFixJob = makeUIAIBisectJob(dashapi.JobBisectFix, &bug.AIBisectFix)
	} else if bug.BisectFix > BisectPending {
		ret.BisectFixJob, err = fixBisections.uiBestBisection(ctx, canInvalidate, csrfToken)
		if err != nil {
			return nil, err
		}
	}
	if bug.FixCandidateJob != "" {
		ret.FixCandidateJob, err = fixBisections.uiBestFixCandidate(ctx, canInvalidate, csrfToken)
		if err != nil {
			return nil, err
		}
	}
	return ret, nil
}

func getReproAttempts(bug *Bug) []*uiReproAttempt {
	var ret []*uiReproAttempt
	for _, item := range bug.ReproAttempts {
		ret = append(ret, &uiReproAttempt{
			Time:    item.Time,
			Manager: item.Manager,
			LogLink: textLink(textReproLog, item.Log),
		})
	}
	return ret
}

type labelGroupInfo struct {
	Label BugLabelType
	Name  string
}

var labelGroupOrder = []labelGroupInfo{
	{
		Label: OriginLabel,
		Name:  "Bug presence",
	},
	{
		Label: SubsystemLabel,
		Name:  "Subsystems",
	},
	{
		Label: EmptyLabel, // all the rest
		Name:  "Labels",
	},
}

func getLabelGroups(ctx context.Context, bug *Bug, accessLevel AccessLevel) []*uiBugLabelGroup {
	var ret []*uiBugLabelGroup
	seenLabel := map[string]bool{}
	for _, info := range labelGroupOrder {
		obj := &uiBugLabelGroup{
			Name: info.Name,
		}
		for _, entry := range bug.visibleLabels(accessLevel) {
			if seenLabel[entry.String()] {
				continue
			}
			if entry.Label == info.Label || info.Label == EmptyLabel {
				seenLabel[entry.String()] = true
				obj.Labels = append(obj.Labels, makeBugLabelUI(ctx, bug, entry))
			}
		}
		if len(obj.Labels) == 0 {
			continue
		}
		ret = append(ret, obj)
	}
	return ret
}

func debugBugSubsystems(ctx context.Context, w http.ResponseWriter, bug *Bug) error {
	service := getNsConfig(ctx, bug.Namespace).Subsystems.Service
	if service == nil {
		w.Write([]byte("Subsystem service was not found."))
		return nil
	}
	_, err := inferSubsystems(ctx, bug.Namespace, bug.key(ctx), bug.AIRootCause.Files, &debugtracer.GenericTracer{
		TraceWriter: w,
	})
	if err != nil {
		fmt.Fprintf(w, "%s", err)
	}
	return nil
}

func makeBugLabelUI(ctx context.Context, bug *Bug, entry BugLabel) *uiBugLabel {
	url := getCurrentURL(ctx)
	filterValue := entry.String()

	// If we're on a main/terminal/subsystem page, let's stay there.
	link := url
	if !strings.HasPrefix(url, "/"+bug.Namespace) {
		link = fmt.Sprintf("/%s", bug.Namespace)
	}
	link = urlutil.TransformParam(link, "label", func(oldLabels []string) []string {
		return mergeLabelSet(oldLabels, entry.String())
	})
	ret := &uiBugLabel{
		Name: filterValue,
		Link: link,
	}
	// Patch depending on the specific label type.
	switch entry.Label {
	case SubsystemLabel:
		// Use just the subsystem name.
		ret.Name = entry.Value
		// Prefer link to the per-subsystem page.
		if !strings.HasPrefix(url, "/"+bug.Namespace) || strings.Contains(url, "/s/") {
			ret.Link = fmt.Sprintf("/%s/s/%s", bug.Namespace, entry.Value)
		}
	}
	return ret
}

func mergeLabelSet(oldLabels []string, newLabel string) []string {
	// Leave only one label for each type.
	labelsMap := map[BugLabelType]string{}
	for _, rawLabel := range append(oldLabels, newLabel) {
		label, value := splitLabel(rawLabel)
		labelsMap[label] = value
	}
	var ret []string
	for label, value := range labelsMap {
		ret = append(ret, BugLabel{
			Label: label,
			Value: value,
		}.String())
	}
	return ret
}

func getBugDiscussionsUI(ctx context.Context, bug *Bug) ([]*uiBugDiscussion, error) {
	// TODO: also include dup bug discussions.
	// TODO: limit the number of DiscussionReminder type entries, e.g. all with
	// external replies + one latest.
	var list []*uiBugDiscussion
	discussions, err := discussionsForBug(ctx, bug.key(ctx))
	if err != nil {
		return nil, err
	}
	for _, d := range discussions {
		list = append(list, &uiBugDiscussion{
			Subject:  d.Subject,
			Link:     d.link(),
			Total:    d.Summary.AllMessages,
			External: d.Summary.ExternalMessages,
			Last:     d.Summary.LastMessage,
		})
	}
	slices.SortFunc(list, func(a, b *uiBugDiscussion) int {
		if !a.Last.Equal(b.Last) {
			return b.Last.Compare(a.Last)
		}
		return cmp.Compare(a.Link, b.Link)
	})
	return list, nil
}

func handleBugSummaries(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	if accessLevel(ctx, r) != AccessAdmin {
		return fmt.Errorf("admin only")
	}
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	stage := r.FormValue("stage")
	if stage == "" {
		return fmt.Errorf("stage must be specified")
	}
	list, err := getBugSummaries(ctx, hdr.Namespace, stage)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(list)
}

func writeJSONVersionOf(writer http.ResponseWriter, page any) error {
	data, err := GetJSONDescrFor(page)
	if err != nil {
		return err
	}
	_, err = writer.Write(data)
	return err
}

func findBugByID(ctx context.Context, r *http.Request) (*Bug, error) {
	if id := r.FormValue("id"); id != "" {
		bug := new(Bug)
		bugKey := db.NewKey(ctx, "Bug", id, 0, nil)
		err := db.Get(ctx, bugKey, bug)
		return bug, err
	}
	if extID := r.FormValue("extid"); extID != "" {
		bug, _, err := findBugByReportingID(ctx, extID)
		return bug, err
	}
	return nil, fmt.Errorf("mandatory parameter id/extid is missing")
}

func handleSubsystemsList(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	cached, err := CacheGet(ctx, r, hdr.Namespace)
	if err != nil {
		return err
	}
	service := getNsConfig(ctx, hdr.Namespace).Subsystems.Service
	if service == nil {
		return fmt.Errorf("%w: the namespace does not have subsystems", ErrClientBadRequest)
	}
	nonEmpty := r.FormValue("all") != "true"
	list := []*uiSubsystem{}
	someHidden := false
	for _, item := range service.List() {
		record := createUISubsystem(hdr.Namespace, item, cached)
		if nonEmpty && (record.Open.Count+record.Fixed.Count) == 0 {
			someHidden = true
			continue
		}
		list = append(list, record)
	}
	unclassified := &uiSubsystem{
		Name: "",
		Open: uiSubsystemStats{
			Count: cached.NoSubsystem.Open,
			Link:  urlutil.SetParam("/"+hdr.Namespace, "no_subsystem", "true"),
		},
		Fixed: uiSubsystemStats{
			Count: cached.NoSubsystem.Fixed,
			Link:  urlutil.SetParam("/"+hdr.Namespace+"/fixed", "no_subsystem", "true"),
		},
	}
	slices.SortFunc(list, func(a, b *uiSubsystem) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return serveTemplate(w, "subsystems.html", &uiSubsystemsPage{
		Header:       hdr,
		List:         list,
		Unclassified: unclassified,
		SomeHidden:   someHidden,
		ShowAllURL:   urlutil.SetParam(getCurrentURL(ctx), "all", "true"),
	})
}

func createUISubsystem(ns string, item *subsystem.Subsystem, cached *Cached) *uiSubsystem {
	stats := cached.Subsystems[item.Name]
	return &uiSubsystem{
		Name:        item.Name,
		Lists:       strings.Join(item.Lists, ", "),
		Maintainers: strings.Join(item.Maintainers, ", "),
		Open: uiSubsystemStats{
			Count: stats.Open,
			Link:  "/" + ns + "/s/" + item.Name,
		},
		Fixed: uiSubsystemStats{
			Count: stats.Fixed,
			Link: urlutil.SetParam("/"+ns+"/fixed", "label", BugLabel{
				Label: SubsystemLabel,
				Value: item.Name,
			}.String()),
		},
	}
}

// handleText serves plain text blobs (crash logs, reports, reproducers, etc).
func handleTextImpl(ctx context.Context, w http.ResponseWriter, r *http.Request, tag string) error {
	var id int64
	if x := r.FormValue("x"); x != "" {
		xid, err := strconv.ParseUint(x, 16, 64)
		if err != nil || xid == 0 {
			return fmt.Errorf("%w: failed to parse text id: %w", ErrClientBadRequest, err)
		}
		id = int64(xid)
	} else {
		// Old link support, don't remove.
		xid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || xid == 0 {
			return fmt.Errorf("%w: failed to parse text id: %w", ErrClientBadRequest, err)
		}
		id = xid
	}
	bug, crash, err := checkTextAccess(ctx, r, tag, id)
	if err != nil {
		return err
	}
	data, ns, err := getText(ctx, tag, id)
	if err != nil {
		if strings.Contains(err.Error(), "datastore: no such entity") {
			err = fmt.Errorf("%w: %w", ErrClientNotFound, err)
		}
		return err
	}
	if err := checkAccessLevel(ctx, r, getNsConfig(ctx, ns).AccessLevel); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Unfortunately filename does not work in chrome on linux due to:
	// https://bugs.chromium.org/p/chromium/issues/detail?id=608342
	w.Header().Set("Content-Disposition", "inline; filename="+textFilename(tag))
	augmentRepro(ctx, w, tag, bug, crash)
	w.Write(data)
	return nil
}

func augmentRepro(ctx context.Context, w http.ResponseWriter, tag string, bug *Bug, crash *Crash) {
	if tag == textReproSyz || tag == textReproC {
		// Users asked for the bug link in reproducers (in case you only saved the repro link).
		if bug != nil {
			prefix := "#"
			if tag == textReproC {
				prefix = "//"
			}
			fmt.Fprintf(w, "%v %v/bug?id=%v\n", prefix, appURL(ctx), bug.keyHash(ctx))
		}
	}
	if tag == textReproSyz {
		// Add link to documentation and repro opts for syzkaller reproducers.
		w.Write([]byte(syzReproPrefix))
		if crash != nil {
			fmt.Fprintf(w, "#%s\n", crash.ReproOpts)
		}
	}
}

func handleText(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	return handleTextImpl(ctx, w, r, r.FormValue("tag"))
}

func handleTextX(tag string) contextHandler {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
		return handleTextImpl(ctx, w, r, tag)
	}
}

func textFilename(tag string) string {
	switch tag {
	case textKernelConfig:
		return ".config"
	case textCrashLog:
		return "log.txt"
	case textCrashReport:
		return "report.txt"
	case textReproSyz:
		return "repro.syz"
	case textReproC:
		return "repro.c"
	case textPatch:
		return "patch.diff"
	case textLog:
		return "bisect.txt"
	case textError:
		return "error.txt"
	case textMachineInfo:
		return "minfo.txt"
	case textReproLog:
		return "repro.log"
	case textFsckLog:
		return "fsck.log"
	default:
		panic(fmt.Sprintf("unknown tag %v", tag))
	}
}

func fetchFixPendingBugs(ctx context.Context, ns, manager string) ([]*Bug, error) {
	filter := func(query *db.Query) *db.Query {
		query = query.Filter("Namespace=", ns).
			Filter("Status=", BugStatusOpen).
			Filter("Commits>", "")
		if manager != "" {
			query = query.Filter("HappenedOn=", manager)
		}
		return query
	}
	rawBugs, _, err := loadAllBugs(ctx, filter)
	if err != nil {
		return nil, err
	}
	return rawBugs, nil
}

func fetchNamespaceBugs(ctx context.Context, accessLevel AccessLevel, ns string,
	filter *userBugFilter) ([]*uiBugGroup, error) {
	if !filter.Any() && getNsConfig(ctx, ns).CacheUIPages {
		// If there's no filter, try to fetch data from cache.
		cached, err := CachedBugGroups(ctx, ns, accessLevel)
		if err != nil {
			log.Errorf(ctx, "failed to fetch from bug groups cache: %v", err)
		} else if cached != nil {
			return cached, nil
		}
	}
	bugs, err := loadVisibleBugs(ctx, ns, filter)
	if err != nil {
		return nil, err
	}
	managers, err := CachedManagerList(ctx, ns)
	if err != nil {
		return nil, err
	}
	return prepareBugGroups(ctx, bugs, managers, accessLevel, ns)
}

func prepareBugGroups(ctx context.Context, bugs []*Bug, managers []string,
	accessLevel AccessLevel, ns string) ([]*uiBugGroup, error) {
	state, err := loadReportingState(ctx)
	if err != nil {
		return nil, err
	}
	groups := make(map[int][]*uiBug)
	bugMap := make(map[string]*uiBug)
	var dups []*Bug
	for _, bug := range bugs {
		if accessLevel < bug.sanitizeAccess(ctx, accessLevel) {
			continue
		}
		if bug.Status == BugStatusDup {
			dups = append(dups, bug)
			continue
		}
		uiBug := createUIBug(ctx, bug, state, managers)
		if len(uiBug.Commits) != 0 {
			// Don't show "fix pending" bugs on the main page.
			continue
		}
		bugMap[bug.keyHash(ctx)] = uiBug
		id := uiBug.ReportingIndex
		groups[id] = append(groups[id], uiBug)
	}
	for _, dup := range dups {
		bug := bugMap[dup.DupOf]
		if bug == nil {
			continue // this can be an invalid bug which we filtered above
		}
		// Note: we intentionally don't merge any data of the dup into the
		// canonical bug. The dup's crashes, reproducers and bisections are not
		// displayed on the canonical bug page, and the rest of the code (bug
		// filtering, repro scheduling, bisection, obsoleting) also only ever
		// considers the bug's own data. We only show that the dups exist.
		bug.NumDups++
		bug.DupNumCrashes += dup.NumCrashes
	}
	cfg := getNsConfig(ctx, ns)
	var uiGroups []*uiBugGroup
	for index, bugs := range groups {
		slices.SortFunc(bugs, func(a, b *uiBug) int {
			if a.Namespace != b.Namespace {
				return cmp.Compare(a.Namespace, b.Namespace)
			}
			if !a.ClosedTime.Equal(b.ClosedTime) {
				return b.ClosedTime.Compare(a.ClosedTime)
			}
			return b.ReportedTime.Compare(a.ReportedTime)
		})
		caption, fragment := "", ""
		switch index {
		case len(cfg.Reporting) - 1:
			caption = "open"
			fragment = "open"
		default:
			reporting := &cfg.Reporting[index]
			caption = reporting.DisplayTitle
			fragment = reporting.Name
		}
		uiGroups = append(uiGroups, &uiBugGroup{
			Now:       timeNow(ctx),
			Caption:   caption,
			Fragment:  fragment,
			Namespace: ns,
			ShowIndex: index,
			Bugs:      bugs,
		})
	}
	slices.SortFunc(uiGroups, func(a, b *uiBugGroup) int {
		return cmp.Compare(b.ShowIndex, a.ShowIndex)
	})
	return uiGroups, nil
}

func loadVisibleBugs(ctx context.Context, ns string, bugFilter *userBugFilter) ([]*Bug, error) {
	// Load open and dup bugs in in 2 separate queries.
	// Ideally we load them in one query with a suitable filter,
	// but unfortunately status values don't allow one query (<BugStatusFixed || >BugStatusInvalid).
	// Ideally we also have separate status for "dup of a closed bug" as we don't need to fetch them.
	// Potentially changing "dup" to "dup of a closed bug" can be done in background.
	// But 2 queries is still much faster than fetching all bugs and we can do this in parallel.
	errc := make(chan error)
	var dups []*Bug
	go func() {
		// Don't apply bugFilter to dups -- they need to be joined unconditionally.
		filter := func(query *db.Query) *db.Query {
			return query.Filter("Namespace=", ns).
				Filter("Status=", BugStatusDup)
		}
		var err error
		dups, _, err = loadAllBugs(ctx, filter)
		errc <- err
	}()
	filter := func(query *db.Query) *db.Query {
		return applyBugFilter(
			query.Filter("Namespace=", ns).
				Filter("Status<", BugStatusFixed),
			bugFilter,
		)
	}
	bugs, _, err := loadAllBugs(ctx, filter)
	if err != nil {
		return nil, err
	}
	if err := <-errc; err != nil {
		return nil, err
	}
	var filteredBugs []*Bug
	for _, bug := range bugs {
		if bugFilter.MatchBug(ctx, bug) {
			filteredBugs = append(filteredBugs, bug)
		}
	}
	return append(filteredBugs, dups...), nil
}

func fetchTerminalBugs(ctx context.Context, accessLevel AccessLevel,
	ns string, typ *TerminalBug, extraBugs []*Bug) (*uiBugGroup, *uiBugStats, error) {
	bugs, _, err := loadAllBugs(ctx, func(query *db.Query) *db.Query {
		return applyBugFilter(
			query.Filter("Namespace=", ns).Filter("Status=", typ.Status),
			typ.Filter,
		)
	})
	if err != nil {
		return nil, nil, err
	}
	bugs = append(bugs, extraBugs...)
	state, err := loadReportingState(ctx)
	if err != nil {
		return nil, nil, err
	}
	managers, err := CachedManagerList(ctx, ns)
	if err != nil {
		return nil, nil, err
	}
	slices.SortFunc(bugs, func(a, b *Bug) int {
		aFixed := a.Status == BugStatusFixed
		bFixed := b.Status == BugStatusFixed
		if aFixed != bFixed {
			if bFixed {
				return -1
			}
			return 1
		}
		return b.Closed.Compare(a.Closed)
	})
	stats := &uiBugStats{}
	res := &uiBugGroup{
		Now:         timeNow(ctx),
		ShowPatch:   typ.ShowPatch,
		ShowPatched: typ.ShowPatched,
		Namespace:   ns,
	}
	for _, bug := range bugs {
		if accessLevel < bug.sanitizeAccess(ctx, accessLevel) {
			continue
		}
		if !typ.Filter.MatchBug(ctx, bug) {
			continue
		}
		uiBug := createUIBug(ctx, bug, state, managers)
		res.Bugs = append(res.Bugs, uiBug)
		stats.Record(bug, &bug.Reporting[uiBug.ReportingIndex])
	}
	return res, stats, nil
}

func applyBugFilter(query *db.Query, filter *userBugFilter) *db.Query {
	if filter == nil {
		return query
	}
	manager := filter.ManagerName()
	if len(filter.Labels) > 0 {
		// Take just the first one.
		label, value := splitLabel(filter.Labels[0])
		query = query.Filter("Labels.Label=", string(label))
		query = query.Filter("Labels.Value=", value)
	} else if manager != "" {
		query = query.Filter("HappenedOn=", manager)
	}
	return query
}

func loadDupsForBug(ctx context.Context, bug *Bug, state *ReportingState,
	managers []string, accessLevel AccessLevel) (
	*uiBugGroup, error) {
	bugHash := bug.keyHash(ctx)
	var dups []*Bug
	_, err := db.NewQuery("Bug").
		Filter("Status=", BugStatusDup).
		Filter("DupOf=", bugHash).
		GetAll(ctx, &dups)
	if err != nil {
		return nil, err
	}
	var results []*uiBug
	for _, dup := range dups {
		if accessLevel < dup.sanitizeAccess(ctx, accessLevel) {
			continue
		}
		results = append(results, createUIBug(ctx, dup, state, managers))
	}
	group := &uiBugGroup{
		Now:         timeNow(ctx),
		ShowPatched: true,
		ShowStatus:  true,
		Bugs:        results,
	}
	return group, nil
}

func loadSimilarBugsUI(ctx context.Context, bug *Bug, state *ReportingState,
	accessLevel AccessLevel) (*uiBugGroup, error) {
	managers := make(map[string][]string)
	similarBugs, err := loadSimilarBugs(ctx, bug)
	if err != nil {
		return nil, err
	}
	var results []*uiBug
	for _, similar := range similarBugs {
		if accessLevel < similar.sanitizeAccess(ctx, accessLevel) {
			continue
		}
		if managers[similar.Namespace] == nil {
			mgrs, err := CachedManagerList(ctx, similar.Namespace)
			if err != nil {
				return nil, err
			}
			managers[similar.Namespace] = mgrs
		}
		results = append(results, createUIBug(ctx, similar, state, managers[similar.Namespace]))
	}
	group := &uiBugGroup{
		Now:           timeNow(ctx),
		ShowNamespace: true,
		ShowPatched:   true,
		ShowStatus:    true,
		Bugs:          results,
	}
	return group, nil
}

func closedBugStatus(bug *Bug, bugReporting *BugReporting) string {
	status := ""
	switch bug.Status {
	case BugStatusInvalid:
		switch bug.StatusReason {
		case dashapi.InvalidatedByNoActivity:
			fallthrough
		case dashapi.InvalidatedByRevokedRepro:
			status = "obsoleted due to no activity"
		default:
			status = "closed as invalid"
		}
		if bugReporting.Auto {
			status = "auto-" + status
		}
	case BugStatusFixed:
		status = "fixed"
	case BugStatusDup:
		status = "closed as dup"
	default:
		status = fmt.Sprintf("unknown (%v)", bug.Status)
	}
	return fmt.Sprintf("%v on %v", status, html.FormatTime(bug.Closed))
}

func createUIBug(ctx context.Context, bug *Bug, state *ReportingState, managers []string) *uiBug {
	reportingIdx, status, link := 0, "", ""
	var reported time.Time
	var err error
	if bug.Status == BugStatusOpen && state != nil {
		_, _, reportingIdx, status, link, err = needReport(ctx, "", state, bug)
		reported = bug.Reporting[reportingIdx].Reported
		if err != nil {
			status = err.Error()
		}
		if status == "" {
			status = "???"
		}
	} else {
		for i := range bug.Reporting {
			bugReporting := &bug.Reporting[i]
			if i == len(bug.Reporting)-1 ||
				bug.Status == BugStatusInvalid && !bugReporting.Closed.IsZero() &&
					bug.Reporting[i+1].Closed.IsZero() ||
				(bug.Status == BugStatusFixed || bug.Status == BugStatusDup) &&
					bugReporting.Closed.IsZero() {
				reportingIdx = i
				reported = bugReporting.Reported
				link = bugReporting.Link
				status = closedBugStatus(bug, bugReporting)
				break
			}
		}
	}
	creditEmail := ""
	if bug.Reporting[reportingIdx].ID != "" {
		// If the bug was never reported to the public, sanitizeReporting() would clear IDs
		// for non-authorized users. In such case, don't show CreditEmail at all.
		creditEmail, err = email.AddAddrContext(ownEmail(ctx), bug.Reporting[reportingIdx].ID)
		if err != nil {
			log.Errorf(ctx, "failed to generate credit email: %v", err)
		}
	}
	uiBug := &uiBug{
		Namespace:      bug.Namespace,
		Title:          bug.displayTitle(),
		ImpactScore:    report.TitlesToImpact(bug.Title, bug.AltTitles...),
		BisectCause:    bug.AIBisectCause.status(bug.BisectCause),
		BisectFix:      bug.AIBisectFix.status(bug.BisectFix),
		NumCrashes:     bug.NumCrashes,
		FirstTime:      bug.FirstTime,
		LastTime:       bug.LastTime,
		ReportedTime:   reported,
		ClosedTime:     bug.Closed,
		FixTime:        bug.FixTime,
		HasCRepro:      bug.HasCRepro,
		HasSyzRepro:    bug.HasSyzRepro,
		ReportingIndex: reportingIdx,
		Status:         status,
		Link:           bugExtLink(ctx, bug),
		ExternalLink:   link,
		CreditEmail:    creditEmail,
		NumManagers:    len(managers),
		LastActivity:   bug.LastActivity,
		Discussions:    bug.discussionSummary(),
		ID:             bug.keyHash(ctx),
	}
	// Non-public labels are only displayed on the bug page.
	for _, entry := range bug.visibleLabels(AccessPublic) {
		uiBug.Labels = append(uiBug.Labels, makeBugLabelUI(ctx, bug, entry))
	}
	updateBugBadness(ctx, uiBug)
	if len(bug.Commits) != 0 {
		for i, com := range bug.Commits {
			mainNsRepo, mainNsBranch := getNsConfig(ctx, bug.Namespace).mainRepoBranch()
			info := bug.getCommitInfo(i)
			uiBug.Commits = append(uiBug.Commits, &uiCommit{
				Hash:       info.Hash,
				Title:      com,
				Link:       vcs.CommitLink(mainNsRepo, info.Hash),
				Repo:       mainNsRepo,
				Branch:     mainNsBranch,
				Author:     info.Author,
				AuthorName: info.AuthorName,
				Date:       info.Date,
			})
		}
		for _, mgr := range managers {
			found := slices.Contains(bug.PatchedOn, mgr)
			if found {
				uiBug.PatchedOn = append(uiBug.PatchedOn, mgr)
			} else {
				uiBug.MissingOn = append(uiBug.MissingOn, mgr)
			}
		}
		slices.Sort(uiBug.PatchedOn)
		slices.Sort(uiBug.MissingOn)
	}
	return uiBug
}

func updateBugBadness(ctx context.Context, bug *uiBug) {
	bug.NumCrashesBad = bug.NumCrashes >= 10000 && timeNow(ctx).Sub(bug.LastTime) < 24*time.Hour
}

func loadCrashesForBug(ctx context.Context, bug *Bug) ([]*uiCrash, template.HTML, error) {
	bugKey := bug.key(ctx)
	// We can have more than maxCrashes crashes, if we have lots of reproducers.
	crashes, _, err := queryCrashesForBug(ctx, bugKey, 2*maxCrashes()+200)
	if err != nil || len(crashes) == 0 {
		return nil, "", err
	}
	builds := make(map[string]*Build)
	var results []*uiCrash
	for _, crash := range crashes {
		build := builds[crash.BuildID]
		if build == nil {
			build, err = loadBuild(ctx, bug.Namespace, crash.BuildID)
			if err != nil {
				return nil, "", err
			}
			builds[crash.BuildID] = build
		}
		results = append(results, makeUICrash(ctx, crash, build))
	}
	sampleReport, _, err := getText(ctx, textCrashReport, crashes[0].Report)
	if err != nil {
		return nil, "", err
	}
	sampleBuild := builds[crashes[0].BuildID]
	linkifiedReport := linkifyText(ctx, string(sampleReport), sampleBuild.KernelRepo, sampleBuild.KernelCommit)
	return results, linkifiedReport, nil
}

// linkifyText turns source file references in plain text into links.
// The links are only cosmetic, so errors are logged and the text is shown as is.
func linkifyText(ctx context.Context, text, repo, commit string) template.HTML {
	res, err := html.LinkifyHTML(text, repo, commit)
	if err != nil {
		log.Errorf(ctx, "failed to linkify source references: %v", err)
		return template.HTML(template.HTMLEscapeString(text))
	}
	return res
}

func makeUIAssets(ctx context.Context, build *Build, crash *Crash, forReport bool) []*uiAsset {
	var uiAssets []*uiAsset
	for _, asset := range createAssetList(ctx, build, crash, forReport) {
		uiAssets = append(uiAssets, &uiAsset{
			Title:       asset.Title,
			DownloadURL: asset.DownloadURL,
			FsckLogURL:  asset.FsckLogURL,
			FsIsClean:   asset.FsIsClean,
		})
	}
	return uiAssets
}

func makeUICrash(ctx context.Context, crash *Crash, build *Build) *uiCrash {
	ui := &uiCrash{
		Title:           crash.Title,
		Manager:         crash.Manager,
		Time:            crash.Time,
		Maintainers:     strings.Join(crash.Maintainers, ", "),
		LogLink:         textLink(textCrashLog, crash.Log),
		LogHasStrace:    dashapi.CrashFlags(crash.Flags)&dashapi.CrashUnderStrace > 0,
		ReportLink:      textLink(textCrashReport, crash.Report),
		ReproSyzLink:    textLink(textReproSyz, crash.ReproSyz),
		ReproCLink:      textLink(textReproC, crash.ReproC),
		ReproOpts:       string(crash.ReproOpts),
		ReproLogLink:    textLink(textReproLog, crash.ReproLog),
		ReproIsRevoked:  crash.ReproIsRevoked,
		MachineInfoLink: textLink(textMachineInfo, crash.MachineInfo),
		Assets:          makeUIAssets(ctx, build, crash, true),
	}
	if build != nil {
		ui.uiBuild = makeUIBuild(ctx, build, true)
	}
	return ui
}

func makeUIBuild(ctx context.Context, build *Build, forReport bool) *uiBuild {
	return &uiBuild{
		Time:                build.Time,
		SyzkallerCommit:     build.SyzkallerCommit,
		SyzkallerCommitLink: vcs.LogLink(vcs.SyzkallerRepo, build.SyzkallerCommit),
		SyzkallerCommitDate: build.SyzkallerCommitDate,
		KernelRepo:          build.KernelRepo,
		KernelBranch:        build.KernelBranch,
		KernelAlias:         kernelRepoInfo(ctx, build).Alias,
		KernelCommit:        build.KernelCommit,
		KernelCommitLink:    vcs.LogLink(build.KernelRepo, build.KernelCommit),
		KernelCommitTitle:   build.KernelCommitTitle,
		KernelCommitDate:    build.KernelCommitDate,
		KernelConfigLink:    textLink(textKernelConfig, build.KernelConfig),
		Assets:              makeUIAssets(ctx, build, nil, forReport),
	}
}

func loadRepos(ctx context.Context, ns string) ([]*uiRepo, error) {
	managers, _, err := loadNsManagerList(ctx, ns, nil)
	if err != nil {
		return nil, err
	}
	var buildKeys []*db.Key
	for _, mgr := range managers {
		if mgr.CurrentBuild != "" {
			buildKeys = append(buildKeys, buildKey(ctx, mgr.Namespace, mgr.CurrentBuild))
		}
	}
	builds := make([]*Build, len(buildKeys))
	err = db.GetMulti(ctx, buildKeys, builds)
	if err != nil {
		return nil, err
	}
	ret := []*uiRepo{}
	dedupRepos := map[string]bool{}
	for _, build := range builds {
		if build == nil {
			continue
		}
		// Managers may refer to the same repository by different addresses, see vcs.CanonicalRepoURL.
		repo := &uiRepo{
			URL:    vcs.CanonicalRepoURL(build.KernelRepo),
			Branch: build.KernelBranch,
		}
		hash := repo.String()
		if dedupRepos[hash] {
			continue
		}
		dedupRepos[hash] = true
		ret = append(ret, repo)
	}
	slices.SortFunc(ret, func(a, b *uiRepo) int {
		return cmp.Or(cmp.Compare(a.URL, b.URL), cmp.Compare(a.Branch, b.Branch))
	})
	return ret, nil
}

func loadManagers(ctx context.Context, accessLevel AccessLevel, ns string,
	filter *userBugFilter) ([]*uiManager, error) {
	now := timeNow(ctx)
	date := timeDate(now)
	managers, managerKeys, err := loadNsManagerList(ctx, ns, filter)
	if err != nil {
		return nil, err
	}
	var buildKeys []*db.Key
	var statsKeys []*db.Key
	for i, mgr := range managers {
		if mgr.CurrentBuild != "" {
			buildKeys = append(buildKeys, buildKey(ctx, mgr.Namespace, mgr.CurrentBuild))
		}
		if timeDate(mgr.LastAlive) == date {
			statsKeys = append(statsKeys,
				db.NewKey(ctx, "ManagerStats", "", int64(date), managerKeys[i]))
		}
	}
	builds := make([]*Build, len(buildKeys))
	stats := make([]*ManagerStats, len(statsKeys))
	coverAssets := map[string]Asset{}
	g, _ := errgroup.WithContext(context.Background())
	g.Go(func() error {
		return db.GetMulti(ctx, buildKeys, builds)
	})
	g.Go(func() error {
		return db.GetMulti(ctx, statsKeys, stats)
	})
	g.Go(func() error {
		// Get the last coverage report asset for the last week.
		const maxDuration = time.Hour * 24 * 7
		var err error
		coverAssets, err = queryLatestManagerAssets(ctx, ns, dashapi.HTMLCoverageReport, maxDuration)
		return err
	})
	err = g.Wait()
	if err != nil {
		return nil, fmt.Errorf("failed to query manager-related info: %w", err)
	}
	uiBuilds := make(map[string]*uiBuild)
	for _, build := range builds {
		uiBuilds[build.Namespace+"|"+build.ID] = makeUIBuild(ctx, build, true)
	}
	var fullStats []*ManagerStats
	for _, mgr := range managers {
		if timeDate(mgr.LastAlive) != date {
			fullStats = append(fullStats, &ManagerStats{})
			continue
		}
		fullStats = append(fullStats, stats[0])
		stats = stats[1:]
	}
	var results []*uiManager
	for i, mgr := range managers {
		stats := fullStats[i]
		link := mgr.Link
		if accessLevel < AccessUser {
			link = ""
		}
		uptime := mgr.CurrentUpTime
		if now.Sub(mgr.LastAlive) > 6*time.Hour {
			uptime = 0
		}
		// TODO: also display how fresh the coverage report is (to display it on
		// the main page -- this will reduce confusion).
		coverURL := ""
		if asset, ok := coverAssets[mgr.Name]; ok {
			coverURL = asset.DownloadURL
		} else if getConfig(ctx).CoverPath != "" {
			coverURL = getConfig(ctx).CoverPath + mgr.Name + ".html"
		}
		ui := &uiManager{
			Now:                   timeNow(ctx),
			Namespace:             mgr.Namespace,
			Name:                  mgr.Name,
			Link:                  link,
			PageLink:              mgr.Namespace + "/manager/" + mgr.Name,
			CoverLink:             coverURL,
			CurrentBuild:          uiBuilds[mgr.Namespace+"|"+mgr.CurrentBuild],
			FailedBuildBugLink:    bugLink(mgr.FailedBuildBug),
			FailedSyzBuildBugLink: bugLink(mgr.FailedSyzBuildBug),
			LastActive:            mgr.LastAlive,
			CurrentUpTime:         uptime,
			MaxCorpus:             stats.MaxCorpus,
			MaxCover:              stats.MaxCover,
			TotalFuzzingTime:      stats.TotalFuzzingTime,
			TotalCrashes:          stats.TotalCrashes,
			TotalExecs:            stats.TotalExecs,
			TotalExecsBad:         stats.TotalExecs == 0,
		}
		results = append(results, ui)
	}
	slices.SortFunc(results, func(a, b *uiManager) int {
		if a.Namespace != b.Namespace {
			return cmp.Compare(a.Namespace, b.Namespace)
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return results, nil
}

func loadNsManagerList(ctx context.Context, ns string, filter *userBugFilter) ([]*Manager, []*db.Key, error) {
	managers, keys, err := loadAllManagers(ctx, ns)
	if err != nil {
		return nil, nil, err
	}
	var filtered []*Manager
	var filteredKeys []*db.Key
	for i, mgr := range managers {
		cfg := getNsConfig(ctx, mgr.Namespace)
		if ns == "" && cfg.Decommissioned {
			continue
		}
		if !filter.MatchManagerName(mgr.Name) {
			continue
		}
		filtered = append(filtered, mgr)
		filteredKeys = append(filteredKeys, keys[i])
	}
	return filtered, filteredKeys, nil
}

func loadRecentJobs(ctx context.Context) ([]*uiJob, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Order("-Created").
		Limit(80).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, err
	}
	return getUIJobs(ctx, keys, jobs), nil
}

func loadPendingJobs(ctx context.Context) ([]*uiJob, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("Started=", time.Time{}).
		Limit(50).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, err
	}
	return getUIJobs(ctx, keys, jobs), nil
}

func loadRunningJobs(ctx context.Context) ([]*uiJob, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("IsRunning=", true).
		Limit(50).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, err
	}
	return getUIJobs(ctx, keys, jobs), nil
}

func loadJobsOfType(ctx context.Context, t JobType) ([]*uiJob, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("Type=", t).
		Order("-Finished").
		Limit(50).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, err
	}
	return getUIJobs(ctx, keys, jobs), nil
}

func getUIJobs(ctx context.Context, keys []*db.Key, jobs []*Job) []*uiJob {
	var results []*uiJob
	for i, job := range jobs {
		results = append(results, makeUIJob(ctx, job, keys[i], nil, nil, nil))
	}
	return results
}

func loadTestPatchJobs(ctx context.Context, bug *Bug) ([]*uiJob, error) {
	bugKey := bug.key(ctx)

	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Ancestor(bugKey).
		Filter("Type=", JobTestPatch).
		Filter("Finished>=", time.Time{}).
		Order("-Finished").
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, err
	}
	const maxAutomaticJobs = 10
	autoJobsLeft := maxAutomaticJobs
	var results []*uiJob
	for i, job := range jobs {
		if job.User == "" {
			if autoJobsLeft == 0 {
				continue
			}
			autoJobsLeft--
		}
		if job.TreeOrigin && !job.Finished.IsZero() {
			continue
		}
		var build *Build
		if job.BuildID != "" {
			if build, err = loadBuild(ctx, bug.Namespace, job.BuildID); err != nil {
				return nil, err
			}
		}
		results = append(results, makeUIJob(ctx, job, keys[i], nil, nil, build))
	}
	return results, nil
}

func makeUIJob(ctx context.Context, job *Job, jobKey *db.Key, bug *Bug, crash *Crash, build *Build) *uiJob {
	ui := &uiJob{
		JobInfo:      makeJobInfo(ctx, job, jobKey, bug, build, crash),
		FixCandidate: job.IsCrossTree(),
	}
	if crash != nil {
		ui.Crash = makeUICrash(ctx, crash, build)
	}
	return ui
}

// makeUIAIBisectJob presents an AI bisection result in the form the bug page shows bisections in.
func makeUIAIBisectJob(typ dashapi.JobType, res *BugAIBisect) *uiJob {
	info := &dashapi.JobInfo{
		Type:       typ,
		KernelRepo: res.KernelRepo,
		LogLink:    fmt.Sprintf("/ai_job?id=%v", res.JobID),
		// There is no syz-ci job behind the result, so there is no pending report either.
		Reported: true,
	}
	for _, com := range res.Commits {
		info.Commits = append(info.Commits, &dashapi.Commit{
			Hash:   com.Hash,
			Title:  com.Title,
			Author: fmt.Sprintf("%v <%v>", com.AuthorName, com.Author),
			Date:   com.Date,
			Link:   vcs.CommitLink(res.KernelRepo, com.Hash),
		})
	}
	if len(info.Commits) == 1 {
		info.Commit = info.Commits[0]
		info.Commits = nil
	}
	return &uiJob{
		JobInfo:      info,
		AIBisection:  true,
		StillPresent: res.StillPresent,
	}
}

// showBisectAttempts says if the syz-ci bisection jobs need to be listed in a separate section:
// that is the case if there are several of them, or if the only one is not what is shown at the top.
func showBisectAttempts(shown *uiJob, all []*uiJob) bool {
	return len(all) > 1 || len(all) == 1 && (shown == nil || shown.AIBisection)
}

func canInvalidateBisection(job *Job) bool {
	return job.InvalidatedBy == "" && !job.Finished.IsZero() &&
		(job.Type == JobBisectCause || job.Type == JobBisectFix)
}

func formatLogLine(line string) string {
	const maxLineLen = 1000
	line = strings.ReplaceAll(line, "\n", " ")
	line = strings.ReplaceAll(line, "\r", "")
	if len(line) > maxLineLen {
		line = line[:maxLineLen]
		line += "..."
	}
	return line
}

func fetchErrorLogs(ctx context.Context) ([]byte, error) {
	if !appengine.IsAppEngine() {
		return nil, nil
	}

	const maxLines = 150
	projID := os.Getenv("GOOGLE_CLOUD_PROJECT")

	adminClient, err := logadmin.NewClient(ctx, projID)
	if err != nil {
		return nil, fmt.Errorf("failed to create the logging client: %w", err)
	}
	defer adminClient.Close()

	lastWeek := time.Now().Add(-1 * 7 * 24 * time.Hour).Format(time.RFC3339)
	iter := adminClient.Entries(ctx,
		logadmin.Filter(
			fmt.Sprintf(`
				timestamp > "%s" AND severity>="ERROR"
				-- Ignore GKE logs since it streams all stderr output as severity=ERROR.
				AND (NOT resource.type="k8s_container")
				-- Filter our instances.delete errors as false positives. Delete event happens every second.
				AND (NOT protoPayload.methodName:v1.compute.instances.delete)
				-- Frequent known problem with zone pools being exhausted.
				AND (NOT protoPayload.status.details:"ZONE_RESOURCE_POOL_EXHAUSTED")
				-- Let somebody else monitor GCE bugs.
				AND (NOT (protoPayload.methodName:"v1.compute.instances.insert"
					AND protoPayload.status.message:"INTERNAL_ERROR"))
				AND (NOT (protoPayload.methodName:"google.ssh-serialport.v1.connect"
					AND protoPayload.status.message:"INTERNAL_ERROR"))
				-- Let somebody else monitor datastore bugs (also see #6069).
				AND (NOT textPayload:"datastore_v3: INTERNAL_ERROR")
				AND (NOT jsonPayload.message:"datastore_v3: INTERNAL_ERROR")
				-- GetPackageUpdates is something related to package updates on GCE machines.
				-- They are happening in hundreds every day.
				AND (NOT jsonPayload.message:"packages.GetPackageUpdates()")
				-- CloudBuild don't look like errors, there is nothing that suggests that's an error.
				AND (NOT protoPayload.methodName:"google.devtools.cloudbuild.v1.CloudBuild.CreateBuild")
			`, lastWeek)), logadmin.NewestFirst())

	var lines []string
	for len(lines) < maxLines {
		entry, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}
		requestLog, isRequestLog := entry.Payload.(*proto.RequestLog)
		if isRequestLog {
			for _, logLine := range requestLog.Line {
				if logLine.GetSeverity() < ltype.LogSeverity_ERROR {
					continue
				}
				line := fmt.Sprintf("%v: %v %v %v \"%v\"",
					entry.Timestamp.Format(time.Stamp),
					requestLog.GetStatus(),
					requestLog.GetMethod(),
					requestLog.GetResource(),
					logLine.GetLogMessage())
				lines = append(lines, formatLogLine(line))
			}
		} else {
			line := fmt.Sprintf("%v: %v",
				entry.Timestamp.Format(time.Stamp),
				entry.Payload)
			lines = append(lines, formatLogLine(line))
		}
	}

	buf := new(bytes.Buffer)
	for _, line := range slices.Backward(lines) {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func (j *bugJob) ui(ctx context.Context, canInvalidate bool, csrfToken string) (*uiJob, error) {
	err := j.load(ctx)
	if err != nil {
		return nil, err
	}
	ui := makeUIJob(ctx, j.job, j.key, j.bug, j.crash, j.build)
	if canInvalidate && csrfToken != "" && canInvalidateBisection(j.job) {
		ui.InvalidateJobKey = j.key.Encode()
		ui.CSRFToken = csrfToken
	}
	return ui, nil
}

func (b *bugJobs) uiAll(ctx context.Context, canInvalidate bool, csrfToken string) ([]*uiJob, error) {
	var ret []*uiJob
	for _, j := range b.all() {
		obj, err := j.ui(ctx, canInvalidate, csrfToken)
		if err != nil {
			return nil, err
		}
		ret = append(ret, obj)
	}
	return ret, nil
}

func (b *bugJobs) uiBestBisection(ctx context.Context, canInvalidate bool, csrfToken string) (*uiJob, error) {
	j := b.bestBisection()
	if j == nil {
		return nil, nil
	}
	return j.ui(ctx, canInvalidate, csrfToken)
}

func (b *bugJobs) uiBestFixCandidate(ctx context.Context, canInvalidate bool, csrfToken string) (*uiJob, error) {
	j := b.bestFixCandidate()
	if j == nil {
		return nil, nil
	}
	return j.ui(ctx, canInvalidate, csrfToken)
}

// bugExtLink should be preferred to bugLink since it provides a URL that's more consistent with
// links from email addresses.
func bugExtLink(ctx context.Context, bug *Bug) string {
	_, bugReporting, _, _, _ := currentReporting(ctx, bug)
	if bugReporting == nil || bugReporting.ID == "" {
		return bugLink(bug.keyHash(ctx))
	}
	return "/bug?extid=" + bugReporting.ID
}

// bugLink should only be used when it's too inconvenient to actually load the bug from the DB.
func bugLink(id string) string {
	if id == "" {
		return ""
	}
	return "/bug?id=" + id
}

func getPatchVersions(ctx context.Context, bug *Bug, jobs []*aidb.Job, aiActions bool) ([]*uiPatchVersion, error) {
	reportings, err := aidb.LoadBugJobReportings(ctx, bug.keyHash(ctx))
	if err != nil {
		return nil, err
	}
	jobMap := make(map[string]*aidb.Job)
	for _, job := range jobs {
		jobMap[job.ID] = job
	}
	var patchVersions []*uiPatchVersion
	latestFound := false
	for _, r := range reportings {
		if !r.Version.Valid {
			continue
		}
		if job, ok := jobMap[r.JobID]; ok && job.Type == ai.WorkflowPatchIteration {
			res, err := castJobResults[ai.PatchIterationOutputs](job)
			if err == nil && res.PatchDiff == "" {
				// Only show iterations that produced a new patch.
				continue
			}
		}

		canIterate := false
		if !latestFound {
			latestFound = true
			canIterate = aiActions && hasUnprocessedComments(ctx, r.ID)
		}

		patchVersions = append(patchVersions, &uiPatchVersion{
			Version:     int(r.Version.Int64),
			Stage:       r.Stage,
			Reported:    r.CreatedAt,
			Link:        r.ExternalLink(),
			JobID:       r.JobID,
			JobLink:     fmt.Sprintf("/ai_job?id=%s", r.JobID),
			ReportingID: r.ID,
			CanIterate:  canIterate,
		})
	}
	return patchVersions, nil
}

func hasUnprocessedComments(ctx context.Context, reportingID string) bool {
	comments, err := aidb.LoadJobCommentsByReporting(ctx, reportingID)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(comments, func(c *aidb.JobComment) bool {
		return !c.Processed
	})
}
