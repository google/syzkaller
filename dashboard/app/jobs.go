// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/syzkaller/dashboard/app/aidb"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/vcs"
	db "google.golang.org/appengine/v2/datastore"
	"google.golang.org/appengine/v2/log"
)

type bugItem struct {
	bug *Bug
	key *db.Key
}

type testReqArgs struct {
	bug             *Bug
	bugKey          *db.Key
	bugReporting    *BugReporting
	user            string
	manager         string
	extID           string
	link            string
	patch           []byte
	reproC          []byte
	aiJobID         string
	repo            string
	branch          string
	jobCC           []string
	mergeBaseRepo   string
	mergeBaseBranch string
}

// handleTestRequest added new job to db.
// Returns nil if job added successfully.
// If the arguments are invalid, the error is of type *BadTestRequest.
// If the request was denied, the error is of type *TestRequestDenied.
// If patch testing is silently disabled, the error is of type *TestCommandDisabledError.
// All other errors correspond to internal processing problems.
func handleTestRequest(ctx context.Context, args *testReqArgs) error {
	log.Infof(ctx, "test request: bug=%s user=%q extID=%q patch=%v, repo=%q branch=%q",
		args.bug.Title, args.user, args.extID, len(args.patch), args.repo, args.branch)
	if slices.Contains(getConfig(ctx).EmailBlocklist, args.user) {
		return &TestRequestDeniedError{
			fmt.Sprintf("test request from blocked user: %v", args.user),
		}
	}
	crash, crashKey, err := findCrashForBug(ctx, args.bug)
	if err != nil {
		return fmt.Errorf("failed to find a crash: %w", err)
	}
	_, _, err = addTestJob(ctx, &testJobArgs{
		testReqArgs: *args,
		crash:       crash,
		crashKey:    crashKey,
	})
	if err != nil {
		return err
	}
	// Update bug CC and last activity time.
	tx := func(ctx context.Context) error {
		bug := new(Bug)
		if err := db.Get(ctx, args.bugKey, bug); err != nil {
			return err
		}
		bug.LastActivity = timeNow(ctx)
		bugReporting := args.bugReporting
		bugReporting = bugReportingByName(bug, bugReporting.Name)
		bugCC := strings.Split(bugReporting.CC, "|")
		merged := email.MergeEmailLists(bugCC, args.jobCC)
		bugReporting.CC = strings.Join(merged, "|")
		if _, err := db.Put(ctx, args.bugKey, bug); err != nil {
			return fmt.Errorf("failed to put bug: %w", err)
		}
		return nil
	}
	if err := runInTransaction(ctx, tx, nil); err != nil {
		// We've already stored the job, so just log the error.
		log.Errorf(ctx, "failed to update bug: %v", err)
	}
	return nil
}

type testJobArgs struct {
	crash         *Crash
	crashKey      *db.Key
	configRef     int64
	configAppend  string
	treeOrigin    bool
	inTransaction bool
	testReqArgs
}

func saveTestJobPayloads(ctx context.Context, ns string, args *testJobArgs) (
	patchID, reproCID, configRef int64, err error) {
	if len(args.patch) > 0 {
		if patchID, err = putText(ctx, ns, textPatch, args.patch); err != nil {
			return 0, 0, 0, err
		}
	}
	if len(args.reproC) > 0 {
		if reproCID, err = putText(ctx, ns, textReproC, args.reproC); err != nil {
			return 0, 0, 0, err
		}
	}
	configRef = args.configRef
	if args.configAppend != "" {
		kernelConfig, _, err := getText(ctx, textKernelConfig, configRef)
		if err != nil {
			return 0, 0, 0, err
		}
		configRef, err = putText(ctx, ns, textKernelConfig,
			append(kernelConfig, []byte(args.configAppend)...))
		if err != nil {
			return 0, 0, 0, err
		}
	}
	return patchID, reproCID, configRef, nil
}

func addTestJob(ctx context.Context, args *testJobArgs) (*Job, *db.Key, error) {
	now := timeNow(ctx)
	if err := prepareTestJobArgs(ctx, args); err != nil {
		return nil, nil, err
	}
	targetMgr := args.manager
	if targetMgr == "" {
		targetMgr = args.crash.Manager
	}
	manager, mgrConfig := activeManager(ctx, targetMgr, args.bug.Namespace)
	if mgrConfig != nil && mgrConfig.RestrictedTestingRepo != "" &&
		!vcs.SameRepo(args.repo, mgrConfig.RestrictedTestingRepo) {
		return nil, nil, &BadTestRequestError{mgrConfig.RestrictedTestingReason}
	}
	patchID, reproCID, configRef, err := saveTestJobPayloads(ctx, args.bug.Namespace, args)
	if err != nil {
		return nil, nil, err
	}
	reportingName := ""
	if args.bugReporting != nil {
		reportingName = args.bugReporting.Name
	}
	job := &Job{
		Type:            JobTestPatch,
		Created:         now,
		User:            args.user,
		CC:              args.jobCC,
		Reporting:       reportingName,
		ExtID:           args.extID,
		Link:            args.link,
		Namespace:       args.bug.Namespace,
		Manager:         manager,
		BugTitle:        args.bug.displayTitle(),
		CrashID:         args.crashKey.IntID(),
		AIJobID:         args.aiJobID,
		KernelRepo:      args.repo,
		KernelBranch:    args.branch,
		MergeBaseRepo:   args.mergeBaseRepo,
		MergeBaseBranch: args.mergeBaseBranch,
		Patch:           patchID,
		CandidateReproC: reproCID,
		KernelConfig:    configRef,
		TreeOrigin:      args.treeOrigin,
	}

	var jobKey *db.Key
	deletePayloads := false
	tx := func(ctx context.Context) error {
		deletePayloads = false
		// We can get 2 emails for the same request: one direct and one from a mailing list.
		// Filter out such duplicates (for dup we only need link update).
		var jobs []*Job
		var keys []*db.Key
		var err error
		if args.extID != "" {
			keys, err = db.NewQuery("Job").
				Ancestor(args.bugKey).
				Filter("ExtID=", args.extID).
				GetAll(ctx, &jobs)
			if len(jobs) > 1 || err != nil {
				return fmt.Errorf("failed to query jobs: jobs=%v err=%w", len(jobs), err)
			}
		}
		if len(jobs) != 0 {
			// The job is already present, update link.
			deletePayloads = true
			job, jobKey = jobs[0], keys[0]
			if job.Link != "" || args.link == "" {
				return nil
			}
			job.Link = args.link
			if jobKey, err = db.Put(ctx, jobKey, job); err != nil {
				return fmt.Errorf("failed to put job: %w", err)
			}
			return nil
		}
		jobKey, err = saveJob(ctx, job, args.bugKey)
		return err
	}
	if args.inTransaction {
		err = tx(ctx)
	} else {
		err = runInTransaction(ctx, tx, &db.TransactionOptions{XG: true})
	}
	if deletePayloads || err != nil {
		if patchID != 0 {
			if err := db.Delete(ctx, db.NewKey(ctx, textPatch, "", patchID, nil)); err != nil {
				log.Errorf(ctx, "failed to delete patch for dup job: %v", err)
			}
		}
		if reproCID != 0 {
			if err := db.Delete(ctx, db.NewKey(ctx, textReproC, "", reproCID, nil)); err != nil {
				log.Errorf(ctx, "failed to delete reproC for dup job: %v", err)
			}
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("job tx failed: %w", err)
	}
	return job, jobKey, nil
}

func saveJob(ctx context.Context, job *Job, bugKey *db.Key) (*db.Key, error) {
	jobKey := db.NewIncompleteKey(ctx, "Job", bugKey)
	var err error
	if jobKey, err = db.Put(ctx, jobKey, job); err != nil {
		return nil, fmt.Errorf("failed to put job: %w", err)
	}
	return jobKey, addCrashReference(ctx, job.CrashID, bugKey,
		CrashReference{CrashReferenceJob, extJobID(jobKey), timeNow(ctx)})
}

// prepareTestJobArgs verifies that the test job may be created and fills in the missing arguments.
func prepareTestJobArgs(ctx context.Context, args *testJobArgs) error {
	if args.bugReporting != nil {
		// Only user-initiated requests have a bug reporting.
		// Internally generated jobs (e.g. repro retesting) must not be affected.
		// Note: the email handler also checks it earlier to give the relevant reply
		// to malformed commands, but this place covers all request sources.
		if err := checkTestCommandEnabled(ctx, args.bug, args.bugReporting); err != nil {
			return err
		}
	}
	if err := patchTestJobArgs(ctx, args); err != nil {
		return err
	}
	if reason := checkTestJob(args); reason != "" {
		return &BadTestRequestError{reason}
	}
	return nil
}

func patchTestJobArgs(ctx context.Context, args *testJobArgs) error {
	if args.branch == "" && args.repo == "" {
		// If no arguments were passed, we need to auto-guess them.
		build, err := loadBuild(ctx, args.bug.Namespace, args.crash.BuildID)
		if err != nil {
			return fmt.Errorf("failed to find the bug reporting object: %w", err)
		}
		args.branch = build.KernelBranch
		args.repo = build.KernelRepo
	}
	// Let trees be also identified by their alias names.
	for _, repo := range getNsConfig(ctx, args.bug.Namespace).Repos {
		if repo.Alias != "" && repo.Alias == args.repo {
			args.repo = repo.URL
			break
		}
	}
	return nil
}

func crashNeedsRepro(title string) bool {
	return !strings.Contains(title, "boot error:") &&
		!strings.Contains(title, "test error:") &&
		!strings.Contains(title, "build error")
}

func checkTestJob(args *testJobArgs) string {
	crash, bug := args.crash, args.bug
	needRepro := crashNeedsRepro(crash.Title)
	switch {
	case len(args.patch) > 0 && len(args.reproC) > 0:
		return "cannot test both patch and C reproducer"
	case len(args.reproC) == 0 && needRepro && crash.ReproC == 0 && crash.ReproSyz == 0:
		return "This crash does not have a reproducer. I cannot test it."
	case !vcs.CheckRemoteRepoAddress(args.repo):
		return fmt.Sprintf("%q does not look like a valid git repo address.", args.repo)
	case !vcs.CheckBranch(args.branch) && !vcs.CheckCommitHash(args.branch):
		return fmt.Sprintf("%q does not look like a valid git branch or commit.", args.branch)
	case bug.Status == BugStatusFixed:
		return "This bug is already marked as fixed. No point in testing."
	case bug.Status == BugStatusInvalid:
		return "This bug is already marked as invalid. No point in testing."
	// TODO(dvyukov): for BugStatusDup check status of the canonical bug.
	case args.bugReporting != nil && !args.bugReporting.Closed.IsZero():
		return "This bug is already upstreamed. Please test upstream."
	}
	return ""
}

// Mark bisection job as invalid and, if restart=true, reset bisection state of the related bug.
func invalidateBisection(ctx context.Context, jobKey *db.Key, restart bool) error {
	u := currentUser(ctx)
	tx := func(ctx context.Context) error {
		job := new(Job)
		if err := db.Get(ctx, jobKey, job); err != nil {
			return fmt.Errorf("failed to get job: %w", err)
		}

		if job.Type != JobBisectCause && job.Type != JobBisectFix {
			return fmt.Errorf("can only invalidate bisection jobs")
		}

		// Update the job.
		job.InvalidatedBy = u.Email
		if _, err := db.Put(ctx, jobKey, job); err != nil {
			return fmt.Errorf("failed to put job: %w", err)
		}

		if restart {
			// Update the bug.
			bug := new(Bug)
			bugKey := jobKey.Parent()
			if err := db.Get(ctx, bugKey, bug); err != nil {
				return fmt.Errorf("failed to get bug: %w", err)
			}
			if job.Type == JobBisectCause {
				bug.BisectCause = BisectNot
			} else if job.IsCrossTree() {
				bug.FixCandidateJob = ""
			} else if job.Type == JobBisectFix {
				bug.BisectFix = BisectNot
			}
			if _, err := db.Put(ctx, bugKey, bug); err != nil {
				return fmt.Errorf("failed to put bug: %w", err)
			}
		}
		return nil
	}
	if err := runInTransaction(ctx, tx, &db.TransactionOptions{XG: true}); err != nil {
		return fmt.Errorf("update failed: %w", err)
	}

	return nil
}

type BadTestRequestError struct {
	message string
}

func (e *BadTestRequestError) Error() string {
	return e.message
}

type TestRequestDeniedError struct {
	message string
}

func (e *TestRequestDeniedError) Error() string {
	return e.message
}

// TestCommandDisabledError is returned when user-initiated patch testing is silently disabled.
type TestCommandDisabledError struct{}

func (e *TestCommandDisabledError) Error() string {
	return "patch testing is disabled"
}

// checkTestCommandEnabled returns an error if user-initiated patch testing is disabled for the bug reporting.
// If the config specifies a message, the error is of type *BadTestRequestError (the message is to be
// shown to the user), otherwise it's of type *TestCommandDisabledError (the request is to be silently ignored).
func checkTestCommandEnabled(ctx context.Context, bug *Bug, bugReporting *BugReporting) error {
	disabled := getNsConfig(ctx, bug.Namespace).testCommandDisabled(bugReporting.Name)
	if disabled == nil {
		return nil
	}
	log.Infof(ctx, "%v: patch testing is disabled for %v, the request is rejected",
		bug.displayTitle(), bugReporting.Name)
	if disabled.Message != "" {
		return &BadTestRequestError{disabled.Message}
	}
	return &TestCommandDisabledError{}
}

// pollPendingJobs returns the next job to execute for the provided list of managers.
func pollPendingJobs(ctx context.Context, managers map[string]dashapi.ManagerJobs) (
	*dashapi.JobPollResp, error) {
retry:
	job, jobKey, err := getNextJob(ctx, managers)
	if job == nil || err != nil {
		return nil, err
	}
	resp, stale, err := createJobResp(ctx, job, jobKey)
	if err != nil {
		return nil, err
	}
	if stale {
		goto retry
	}
	return resp, nil
}

func getNextJob(ctx context.Context, managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	job, jobKey, err := loadPendingJob(ctx, managers)
	if job != nil || err != nil {
		return job, jobKey, err
	}
	// Each syz-ci polls dashboard every 10 seconds. At the times when there are no
	// matching jobs, it just doesn't make much sense to execute heavy algorithms that
	// try to generate them too often.
	// Note that it won't affect user-created jobs as they are not auto-generated.
	if err := throttleJobGeneration(ctx, managers); err != nil {
		return nil, nil, err
	}
	handlers := []func(context.Context, map[string]dashapi.ManagerJobs) (*Job, *db.Key, error){
		createCReproTestJobs,
		jobFromBugSample,
		createBisectJob,
	}
	// Shuffle handlers so that neither patch tests, C repros, nor bisections overrun one another.
	rand.Shuffle(len(handlers), func(i, j int) {
		handlers[i], handlers[j] = handlers[j], handlers[i]
	})
	var lastErr error
	for _, f := range handlers {
		job, jobKey, err := f(ctx, managers)
		if err != nil {
			log.Errorf(ctx, "job handler failed: %v", err)
			lastErr = err
			continue
		}
		if job != nil {
			return job, jobKey, nil
		}
	}
	return nil, nil, lastErr
}

const jobGenerationPeriod = time.Minute

func throttleJobGeneration(ctx context.Context, managers map[string]dashapi.ManagerJobs) error {
	drop := map[string]struct{}{}
	for name := range managers {
		// Technically the key is Namespace+Manager, so it's not guaranteed
		// that there'll be only one.
		// But for throttling purposes any single entity will do.
		// Also note that we do the query outside of the transaction as
		// datastore prohibits non-ancestor queries.
		keys, err := db.NewQuery("Manager").
			Filter("Name=", name).
			Limit(1).
			KeysOnly().
			GetAll(ctx, nil)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			drop[name] = struct{}{}
			continue
		}
		tx := func(ctx context.Context) error {
			manager := new(Manager)
			if err := db.Get(ctx, keys[0], manager); err != nil {
				return fmt.Errorf("failed to get %v: %w", keys[0], err)
			}
			if timeNow(ctx).Sub(manager.LastGeneratedJob) < jobGenerationPeriod {
				drop[name] = struct{}{}
				return nil
			}
			manager.LastGeneratedJob = timeNow(ctx)
			if _, err = db.Put(ctx, keys[0], manager); err != nil {
				return fmt.Errorf("failed to put Manager: %w", err)
			}
			return nil
		}
		if err := runInTransaction(ctx, tx, nil); err != nil {
			return fmt.Errorf("failed to throttle: %w", err)
		}
	}
	for name := range drop {
		delete(managers, name)
	}
	return nil
}

// Randomly sample a subset of open bugs with reproducers and try to generate
// a job for them.
// Suitable for cases when we must look deeper than just into Bug fields.
// Sampling allows to evenly spread the load over time.
func jobFromBugSample(ctx context.Context, managers map[string]dashapi.ManagerJobs) (*Job,
	*db.Key, error) {
	var managersList []string
	for name, jobs := range managers {
		if !jobs.Any() {
			continue
		}
		managersList = append(managersList, name)
		managersList = append(managersList, decommissionedInto(ctx, name)...)
	}
	managersList = unique(managersList)
	if len(managersList) == 0 {
		return nil, nil, nil
	}

	allBugsWithRepro, err := loadBugsWithHeadRepro(ctx)
	if err != nil {
		return nil, nil, err
	}

	var allBugs []*Bug
	var allBugKeys []*db.Key
	for _, item := range allBugsWithRepro {
		hasMgr := false
		for _, mgr := range item.bug.HappenedOn {
			if slices.Contains(managersList, mgr) {
				hasMgr = true
				break
			}
		}
		if !hasMgr {
			continue
		}
		allBugs = append(allBugs, item.bug)
		allBugKeys = append(allBugKeys, item.key)
	}

	allBugs, allBugKeys = filterBugs(allBugs, allBugKeys, func(bug *Bug) bool {
		if len(bug.Commits) > 0 {
			// Let's save resources -- there's no point in doing analysis for bugs
			// for which we were already given fixing commits.
			return false
		}
		if getNsConfig(ctx, bug.Namespace).Decommissioned {
			return false
		}
		return true
	})
	r := rand.New(rand.NewSource(timeNow(ctx).UnixNano()))
	r.Shuffle(len(allBugs), func(i, j int) {
		allBugs[i], allBugs[j] = allBugs[j], allBugs[i]
		allBugKeys[i], allBugKeys[j] = allBugKeys[j], allBugKeys[i]
	})
	// Also shuffle the creator functions.
	funcs := []func(context.Context, []*Bug, []*db.Key,
		map[string]dashapi.ManagerJobs) (*Job, *db.Key, error){
		createPatchRetestingJobs,
		createTreeTestJobs,
		createTreeBisectionJobs,
	}
	r.Shuffle(len(funcs), func(i, j int) { funcs[i], funcs[j] = funcs[j], funcs[i] })
	for _, f := range funcs {
		job, jobKey, err := f(ctx, allBugs, allBugKeys, managers)
		if job != nil || err != nil {
			return job, jobKey, err
		}
	}
	return nil, nil, nil
}

func createTreeBisectionJobs(ctx context.Context, bugs []*Bug, bugKeys []*db.Key,
	managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	log.Infof(ctx, "createTreeBisectionJobs is called for %d bugs", len(bugs))
	const maxProcess = 5
	processed := 0
	for _, bug := range bugs {
		if bug.FixCandidateJob != "" {
			continue
		}
		if processed >= maxProcess {
			break
		}
		any := false
		for _, mgr := range bug.HappenedOn {
			newMgr, _ := activeManager(ctx, mgr, bug.Namespace)
			any = any || managers[newMgr].BisectFix
		}
		if !any {
			continue
		}
		job, key, expensive, err := crossTreeBisection(ctx, bug, managers)
		if job != nil || err != nil {
			return job, key, err
		}
		if expensive {
			// Only count expensive lookups.
			// If we didn't have to query anything from the DB, it's not a problem to
			// examine more bugs.
			processed++
		}
	}
	return nil, nil, nil
}

func createTreeTestJobs(ctx context.Context, bugs []*Bug, bugKeys []*db.Key,
	managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	takeBugs := 5
	prio, next := []int{}, []int{}
	for i, bug := range bugs {
		if !getNsConfig(ctx, bug.Namespace).FindBugOriginTrees {
			continue
		}
		if timeNow(ctx).Before(bug.TreeTests.NextPoll) {
			continue
		}
		if bug.TreeTests.NeedPoll {
			prio = append(prio, i)
		} else {
			next = append(next, i)
		}
		if len(prio) >= takeBugs {
			prio = prio[:takeBugs]
			break
		} else if len(prio)+len(next) > takeBugs {
			next = next[:takeBugs-len(prio)]
		}
	}
	for _, i := range append(prio, next...) {
		job, jobKey, err := generateTreeOriginJobs(ctx, bugKeys[i], managers)
		if err != nil {
			return nil, nil, fmt.Errorf("bug %v job creation failed: %w", bugKeys[i], err)
		} else if job != nil {
			return job, jobKey, nil
		}
	}
	return nil, nil, nil
}

func createPatchRetestingJobs(ctx context.Context, bugs []*Bug, bugKeys []*db.Key,
	managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	takeBugs := 5
	for i, bug := range bugs {
		if !getNsConfig(ctx, bug.Namespace).RetestRepros {
			// Repro retesting is disabled for the namespace.
			continue
		}
		if getConfig(ctx).Obsoleting.ReproRetestPeriod == 0 ||
			timeNow(ctx).Sub(bug.LastTime) < getConfig(ctx).Obsoleting.ReproRetestStart {
			// Don't retest reproducers if crashes are still happening.
			continue
		}
		takeBugs--
		if takeBugs == 0 {
			break
		}
		job, jobKey, err := handleRetestForBug(ctx, bug, bugKeys[i], managers)
		if err != nil {
			return nil, nil, fmt.Errorf("bug %v repro retesting failed: %w", bugKeys[i], err)
		} else if job != nil {
			return job, jobKey, nil
		}
	}
	return nil, nil, nil
}

func decommissionedInto(ctx context.Context, jobMgr string) []string {
	var ret []string
	for _, nsConfig := range getConfig(ctx).Namespaces {
		for name, mgr := range nsConfig.Managers {
			if mgr.DelegatedTo == jobMgr {
				ret = append(ret, name)
			}
		}
	}
	return ret
}

// There are bugs with dozens of reproducer.
// Let's spread the load more evenly by limiting the number of jobs created at a time.
const maxRetestJobsAtOnce = 5

func handleRetestForBug(ctx context.Context, bug *Bug, bugKey *db.Key,
	managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	crashes, crashKeys, err := queryCrashesForBug(ctx, bugKey, maxCrashes())
	if err != nil {
		return nil, nil, err
	}
	var job *Job
	var jobKey *db.Key
	now := timeNow(ctx)
	jobsLeft := maxRetestJobsAtOnce
	for crashID, crash := range crashes {
		if crash.ReproSyz == 0 && crash.ReproC == 0 {
			continue
		}
		if now.Sub(crash.LastReproRetest) < getConfig(ctx).Obsoleting.ReproRetestPeriod {
			continue
		}
		if crash.ReproIsRevoked {
			// No sense in retesting the already revoked repro.
			continue
		}
		// We could have decommissioned the original manager since then.
		manager, _ := activeManager(ctx, crash.Manager, bug.Namespace)
		if manager == "" || !managers[manager].TestPatches {
			continue
		}
		if jobsLeft == 0 {
			break
		}
		jobsLeft--
		// Take the last successful build -- the build on which this crash happened
		// might contain already obsolete repro and branch values.
		build, err := lastManagerBuild(ctx, bug.Namespace, manager)
		if err != nil {
			return nil, nil, err
		}
		job, jobKey, err = addTestJob(ctx, &testJobArgs{
			crash:     crash,
			crashKey:  crashKeys[crashID],
			configRef: build.KernelConfig,
			testReqArgs: testReqArgs{
				bug:    bug,
				bugKey: bugKey,
				repo:   build.KernelRepo,
				branch: build.KernelBranch,
			},
		})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to add job: %w", err)
		}
	}
	return job, jobKey, nil
}

func createBisectJob(ctx context.Context, managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	// 1. Both C and Syz
	job, jobKey, err := createBisectJobRepro(ctx, managers, true, true)
	if job != nil || err != nil {
		return job, jobKey, err
	}
	// 2. C-only
	job, jobKey, err = createBisectJobRepro(ctx, managers, true, false)
	if job != nil || err != nil {
		return job, jobKey, err
	}
	// 3. Syz-only
	return createBisectJobRepro(ctx, managers, false, true)
}

func createBisectJobRepro(ctx context.Context, managers map[string]dashapi.ManagerJobs,
	hasC, hasSyz bool) (*Job, *db.Key, error) {
	causeManagers := make(map[string]bool)
	fixManagers := make(map[string]bool)
	for mgr, jobs := range managers {
		if jobs.BisectCause {
			causeManagers[mgr] = true
		}
		if jobs.BisectFix {
			fixManagers[mgr] = true
		}
	}
	job, jobKey, err := findBugsForBisection(ctx, causeManagers, hasC, hasSyz, JobBisectCause)
	if job != nil || err != nil {
		return job, jobKey, err
	}
	return findBugsForBisection(ctx, fixManagers, hasC, hasSyz, JobBisectFix)
}

func findBugsForBisection(ctx context.Context, managers map[string]bool,
	hasC, hasSyz bool, jobType JobType) (*Job, *db.Key, error) {
	if len(managers) == 0 {
		return nil, nil, nil
	}

	bugs, keys, err := loadAllBugs(ctx, func(query *db.Query) *db.Query {
		query = query.Filter("Status=", BugStatusOpen).
			Filter("HasCRepro=", hasC).
			Filter("HasSyzRepro=", hasSyz)
		if jobType == JobBisectCause {
			query = query.Filter("FirstTime>", time.Time{}).
				Filter("BisectCause=", BisectNot).
				Order("-FirstTime")
		} else {
			query = query.Filter("LastTime>", time.Time{}).
				Filter("BisectFix=", BisectNot).
				Order("LastTime")
		}
		return query
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to query bugs: %w", err)
	}

	for i, bug := range bugs {
		if !shouldBisectBug(ctx, bug, managers, jobType) {
			continue
		}
		crash, crashKey, err := bisectCrashForBug(ctx, bug, keys[i], managers, jobType)
		if err != nil {
			return nil, nil, err
		}
		if crash == nil {
			continue
		}
		return createBisectJobForBug(ctx, bug, crash, keys[i], crashKey, jobType)
	}
	return nil, nil, nil
}

func shouldBisectBug(ctx context.Context, bug *Bug, managers map[string]bool, jobType JobType) bool {
	// We already have a fixing commit, no need to bisect.
	if len(bug.Commits) != 0 {
		return false
	}

	if getNsConfig(ctx, bug.Namespace).Decommissioned {
		return false
	}

	// There likely is no fix yet, as the bug recently reproduced.
	const fixJobRepeat = 24 * 30 * time.Hour
	if jobType == JobBisectFix && timeSince(ctx, bug.LastTime) < fixJobRepeat {
		return false
	}
	// Likely to find the same (invalid) result without admin intervention, don't try too often.
	const causeJobRepeat = 24 * 7 * time.Hour
	if jobType == JobBisectCause && timeSince(ctx, bug.LastCauseBisect) < causeJobRepeat {
		return false
	}

	// Ensure one of the managers the bug reproduced on is taking bisection jobs.
	for _, mgr := range bug.HappenedOn {
		if managers[mgr] {
			return true
		}
	}
	return false
}

func bisectCrashForBug(ctx context.Context, bug *Bug, bugKey *db.Key, managers map[string]bool, jobType JobType) (
	*Crash, *db.Key, error) {
	crashes, crashKeys, err := queryCrashesForBug(ctx, bugKey, maxCrashes())
	if err != nil {
		return nil, nil, err
	}
	for ci, crash := range crashes {
		if (crash.ReproSyz == 0 && crash.ReproC == 0) || !managers[crash.Manager] {
			continue
		}
		if jobType == JobBisectFix &&
			getNsConfig(ctx, bug.Namespace).Managers[crash.Manager].FixBisectionDisabled {
			continue
		}
		return crash, crashKeys[ci], nil
	}
	return nil, nil, nil
}

func createBisectJobForBug(ctx context.Context, bug0 *Bug, crash *Crash, bugKey, crashKey *db.Key, jobType JobType) (
	*Job, *db.Key, error) {
	build, err := loadBuild(ctx, bug0.Namespace, crash.BuildID)
	if err != nil {
		return nil, nil, err
	}
	now := timeNow(ctx)
	job := &Job{
		Type:         jobType,
		Created:      now,
		Namespace:    bug0.Namespace,
		Manager:      crash.Manager,
		KernelRepo:   build.KernelRepo,
		KernelBranch: build.KernelBranch,
		BugTitle:     bug0.displayTitle(),
		CrashID:      crashKey.IntID(),
	}
	var jobKey *db.Key
	tx := func(ctx context.Context) error {
		jobKey = nil
		bug := new(Bug)
		if err := db.Get(ctx, bugKey, bug); err != nil {
			return fmt.Errorf("failed to get bug %v: %w", bugKey.StringID(), err)
		}
		if jobType == JobBisectFix && bug.BisectFix != BisectNot ||
			jobType == JobBisectCause && bug.BisectCause != BisectNot {
			// Race, we could do a more complex retry, but we just rely on the next poll.
			job = nil
			return nil
		}
		if jobType == JobBisectCause {
			bug.BisectCause = BisectPending
		} else {
			bug.BisectFix = BisectPending
		}
		if _, err := db.Put(ctx, bugKey, bug); err != nil {
			return fmt.Errorf("failed to put bug: %w", err)
		}
		jobKey, err = saveJob(ctx, job, bugKey)
		return err
	}
	if err := runInTransaction(ctx, tx, &db.TransactionOptions{
		// We're accessing two different kinds in addCrashReference.
		XG: true,
	}); err != nil {
		return nil, nil, fmt.Errorf("create bisect job tx failed: %w", err)
	}
	return job, jobKey, nil
}

func createJobResp(ctx context.Context, job *Job, jobKey *db.Key) (*dashapi.JobPollResp, bool, error) {
	jobID := extJobID(jobKey)
	patch, _, err := getText(ctx, textPatch, job.Patch)
	if err != nil {
		return nil, false, err
	}
	crash, build, err := loadJobCrash(ctx, job, jobKey)
	if err != nil {
		return nil, false, fmt.Errorf("job %v: %w", jobID, err)
	}

	configRef := job.KernelConfig
	if configRef == 0 {
		configRef = build.KernelConfig
	}
	kernelConfig, _, err := getText(ctx, textKernelConfig, configRef)
	if err != nil {
		return nil, false, err
	}

	reproCRef := crash.ReproC
	if job.CandidateReproC != 0 {
		reproCRef = job.CandidateReproC
	}
	reproC, _, err := getText(ctx, textReproC, reproCRef)
	if err != nil {
		return nil, false, err
	}
	reproSyz, err := loadReproSyz(ctx, crash)
	if err != nil {
		return nil, false, err
	}

	now := timeNow(ctx)
	stale := false
	tx := func(ctx context.Context) error {
		stale = false
		job = new(Job)
		if err := db.Get(ctx, jobKey, job); err != nil {
			return fmt.Errorf("job %v: failed to get in tx: %w", jobID, err)
		}
		if !job.Finished.IsZero() {
			// This happens sometimes due to inconsistent db.
			stale = true
			return nil
		}
		job.Attempts++
		job.IsRunning = true
		job.LastStarted = now
		if _, err := db.Put(ctx, jobKey, job); err != nil {
			return fmt.Errorf("job %v: failed to put: %w", jobID, err)
		}
		return nil
	}
	if err := runInTransaction(ctx, tx, nil); err != nil {
		return nil, false, err
	}
	if stale {
		return nil, true, nil
	}
	resp := &dashapi.JobPollResp{
		ID:              jobID,
		Manager:         job.Manager,
		KernelRepo:      job.KernelRepo,
		KernelBranch:    job.KernelBranch,
		MergeBaseRepo:   job.MergeBaseRepo,
		MergeBaseBranch: job.MergeBaseBranch,
		KernelCommit:    job.BisectFrom,
		KernelConfig:    kernelConfig,
		SyzkallerCommit: build.SyzkallerCommit,
		Patch:           patch,
		ReproOpts:       crash.ReproOpts,
		ReproSyz:        reproSyz,
		ReproC:          reproC,
	}
	if resp.KernelCommit == "" {
		resp.KernelCommit = build.KernelCommit
		resp.KernelCommitTitle = build.KernelCommitTitle
	}
	switch job.Type {
	case JobTestPatch:
		resp.Type = dashapi.JobTestPatch
	case JobBisectCause:
		resp.Type = dashapi.JobBisectCause
	case JobBisectFix:
		resp.Type = dashapi.JobBisectFix
	default:
		return nil, false, fmt.Errorf("bad job type %v", job.Type)
	}
	return resp, false, nil
}

// loadJobCrash returns the crash the job was created for and the build it happened on.
// If the job is not associated with any bug, the crash is empty and the build is the last one of the manager.
func loadJobCrash(ctx context.Context, job *Job, jobKey *db.Key) (*Crash, *Build, error) {
	crash := new(Crash)
	bugKey := jobKey.Parent()
	if bugKey == nil {
		build, err := lastManagerBuild(ctx, job.Namespace, job.Manager)
		return crash, build, err
	}
	crashKey := db.NewKey(ctx, "Crash", "", job.CrashID, bugKey)
	if err := db.Get(ctx, crashKey, crash); err != nil {
		return nil, nil, fmt.Errorf("failed to get crash: %w", err)
	}
	build, err := loadBuild(ctx, job.Namespace, crash.BuildID)
	return crash, build, err
}

// It would be easier to just check if the User field is empty, but let's also not
// miss the situation when some actual user sends a patch testing request without
// patch.
func isRetestReproJob(job *Job, build *Build) bool {
	return (job.Type == JobTestPatch || job.Type == JobBisectFix) &&
		job.Patch == 0 &&
		job.CandidateReproC == 0 &&
		vcs.SameRepo(job.KernelRepo, build.KernelRepo) &&
		job.KernelBranch == build.KernelBranch
}

func handleRetestedRepro(ctx context.Context, now time.Time, job *Job, jobKey *db.Key,
	bug *Bug, lastBuild *Build, req *dashapi.JobDoneReq) (*Bug, error) {
	bugKey := jobKey.Parent()
	if bug == nil {
		bug = new(Bug)
		if err := db.Get(ctx, bugKey, bug); err != nil {
			return nil, fmt.Errorf("failed to get bug: %v", bugKey)
		}
	}
	crashKey := db.NewKey(ctx, "Crash", "", job.CrashID, bugKey)
	crash := new(Crash)
	if err := db.Get(ctx, crashKey, crash); err != nil {
		return nil, fmt.Errorf("failed to get crash: %v", crashKey)
	}
	allTitles := gatherCrashTitles(req)
	// Update the crash.
	crash.LastReproRetest = now
	if req.Error == nil && !crash.ReproIsRevoked {
		// If repro testing itself failed, it might be just a temporary issue.
		switch job.Type {
		case JobTestPatch:
			// If there was any crash at all, the repro is still not worth discarding.
			crash.ReproIsRevoked = len(allTitles) == 0
		case JobBisectFix:
			// More than one commit is suspected => repro stopped working at some point.
			crash.ReproIsRevoked = len(req.Commits) > 0
		}
	}
	crash.UpdateReportingPriority(ctx, lastBuild, bug)
	if _, err := db.Put(ctx, crashKey, crash); err != nil {
		return nil, fmt.Errorf("failed to put crash: %w", err)
	}
	reproCrashes, crashKeys, err := queryCrashesForBug(ctx, bugKey, 2)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch crashes with repro: %w", err)
	}
	// Now we can update the bug.
	hasC := false
	hasSyz := false
	for id, bestCrash := range reproCrashes {
		if crashKeys[id].Equal(crashKey) {
			// In Datastore, we don't see previous writes in a transaction...
			bestCrash = crash
		}
		if bestCrash.ReproIsRevoked {
			continue
		}
		if bestCrash.ReproC > 0 {
			hasC = true
		}
		if bestCrash.ReproSyz > 0 {
			hasSyz = true
		}
	}
	bug.SetHeadReproLevel(hasC, hasSyz)
	if stringInList(allTitles, bug.Title) || stringListsIntersect(bug.AltTitles, allTitles) {
		// We don't want to confuse users, so only update LastTime if the generated crash
		// really relates to the existing bug.
		bug.LastTime = now
	}
	return bug, nil
}

func gatherCrashTitles(req *dashapi.JobDoneReq) []string {
	ret := slices.Clone(req.CrashAltTitles)
	if req.CrashTitle != "" {
		ret = append(ret, req.CrashTitle)
	}
	return ret
}

// resetJobs is called to indicate that, for the specified managers, all started jobs are no longer
// in progress.
func resetJobs(ctx context.Context, req *dashapi.JobResetReq) error {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("Finished=", time.Time{}).
		Filter("IsRunning=", true).
		GetAll(ctx, &jobs)
	if err != nil {
		return err
	}
	managerMap := map[string]bool{}
	for _, name := range req.Managers {
		managerMap[name] = true
	}
	for idx, job := range jobs {
		if !managerMap[job.Manager] {
			continue
		}
		jobKey := keys[idx]
		tx := func(ctx context.Context) error {
			job = new(Job)
			if err := db.Get(ctx, jobKey, job); err != nil {
				return fmt.Errorf("job %v: failed to get in tx: %w", jobKey, err)
			}
			if job.IsFinished() {
				// Just in case.
				return nil
			}
			job.IsRunning = false
			if _, err := db.Put(ctx, jobKey, job); err != nil {
				return fmt.Errorf("job %v: failed to put: %w", jobKey, err)
			}
			return nil
		}
		if err := runInTransaction(ctx, tx, nil); err != nil {
			return err
		}
	}
	return nil
}

// doneJob is called by syz-ci to mark completion of a job.
func doneJob(ctx context.Context, req *dashapi.JobDoneReq) error {
	jobID := req.ID
	jobKey, err := jobID2Key(ctx, req.ID)
	if err != nil {
		return err
	}
	// Datastore prohibits cross-group queries even inside XG transactions.
	// So we have to query last build for the manager before the transaction.
	job := new(Job)
	if err := db.Get(ctx, jobKey, job); err != nil {
		return fmt.Errorf("job %v: failed to get job: %w", jobID, err)
	}
	lastBuild, err := lastManagerBuild(ctx, job.Namespace, job.Manager)
	if err != nil {
		return err
	}
	now := timeNow(ctx)
	tx := func(ctx context.Context) error {
		job = new(Job)
		if err := db.Get(ctx, jobKey, job); err != nil {
			return fmt.Errorf("job %v: failed to get job: %w", jobID, err)
		}
		if !job.Finished.IsZero() {
			return fmt.Errorf("job %v: already finished", jobID)
		}
		var bug *Bug
		if isRetestReproJob(job, lastBuild) {
			var err error
			bug, err = handleRetestedRepro(ctx, now, job, jobKey, bug, lastBuild, req)
			if err != nil {
				return fmt.Errorf("job %v: failed to handle retested repro, %w", jobID, err)
			}
		}
		ns := job.Namespace
		if req.Build.ID != "" {
			if _, isNewBuild, err := uploadBuild(ctx, now, ns, &req.Build, BuildJob); err != nil {
				return err
			} else if !isNewBuild {
				log.Errorf(ctx, "job %v: duplicate build %v", jobID, req.Build.ID)
			}
		}
		if err := saveJobTexts(ctx, ns, job, req); err != nil {
			return err
		}
		saveJobCommits(ctx, job, req.Commits)
		job.BuildID = req.Build.ID
		job.CrashTitle = req.CrashTitle
		job.Finished = now
		job.IsRunning = false
		job.Flags = req.Flags
		if job.Type == JobBisectCause || job.Type == JobBisectFix {
			// Update bug.BisectCause/Fix status and also remember current bug reporting to send results.
			var err error
			bug, err = updateBugBisection(ctx, job, jobKey, req, bug, now)
			if err != nil {
				return err
			}
		}
		if jobKey, err = db.Put(ctx, jobKey, job); err != nil {
			return fmt.Errorf("failed to put job: %w", err)
		}
		if bug != nil {
			if _, err := db.Put(ctx, jobKey.Parent(), bug); err != nil {
				return fmt.Errorf("failed to put bug: %w", err)
			}
		}
		log.Infof(ctx, "DONE JOB %v: reported=%v reporting=%v", jobID, job.Reported, job.Reporting)
		return nil
	}
	if err = runInTransaction(ctx, tx, &db.TransactionOptions{XG: true}); err != nil {
		return err
	}
	reportCandidateReproCrash(ctx, job, jobKey, req)
	return postJob(ctx, jobKey, job)
}

func reportCandidateReproCrash(ctx context.Context, job *Job, jobKey *db.Key, req *dashapi.JobDoneReq) {
	if job.Type != JobTestPatch || job.CandidateReproC == 0 || req.CrashTitle == "" ||
		len(req.Error) > 0 || req.Build.ID == "" {
		return
	}
	reproC, _, err := getText(ctx, textReproC, job.CandidateReproC)
	if err != nil || len(reproC) == 0 {
		return
	}
	build, err := loadBuild(ctx, job.Namespace, req.Build.ID)
	if err != nil {
		return
	}
	crashReq := &dashapi.Crash{
		BuildID:     req.Build.ID,
		Title:       req.CrashTitle,
		AltTitles:   req.CrashAltTitles,
		Log:         req.CrashLog,
		Report:      req.CrashReport,
		ReproC:      reproC,
		Recipients:  req.CrashRecipients,
		GuiltyFiles: req.CrashGuiltyFiles,
		Corrupted:   req.CrashCorrupted,
		Suppressed:  req.CrashSuppressed,
	}
	// Backwards-compatible fallback for older syz-ci binaries that do not send CrashRecipients.
	if len(crashReq.Recipients) == 0 && len(crashReq.GuiltyFiles) == 0 && jobKey.Parent() != nil {
		if bugTitle, _, _ := splitDisplayTitle(job.BugTitle); req.CrashTitle == bugTitle {
			parent := new(Crash)
			if err := db.Get(ctx, db.NewKey(ctx, "Crash", "", job.CrashID, jobKey.Parent()), parent); err != nil {
				log.Errorf(ctx, "job %v: failed to get crash: %v", req.ID, err)
				return
			}
			crashReq.Maintainers = parent.Maintainers
			crashReq.GuiltyFiles = parent.ReportElements.GuiltyFiles
		}
	}
	if _, err := reportCrash(ctx, build, crashReq); err != nil {
		log.Errorf(ctx, "job %v: failed to report candidate repro crash: %v", req.ID, err)
	}
}

func saveJobTexts(ctx context.Context, ns string, job *Job, req *dashapi.JobDoneReq) error {
	var err error
	if job.Log, err = putText(ctx, ns, textLog, req.Log); err != nil {
		return err
	}
	if job.Error, err = putText(ctx, ns, textError, req.Error); err != nil {
		return err
	}
	if job.CrashLog, err = putText(ctx, ns, textCrashLog, req.CrashLog); err != nil {
		return err
	}
	if job.CrashReport, err = putText(ctx, ns, textCrashReport, req.CrashReport); err != nil {
		return err
	}
	return nil
}

func saveJobCommits(ctx context.Context, job *Job, commits []dashapi.Commit) {
	for _, com := range commits {
		cc := email.MergeEmailLists(com.CC,
			GetEmails(com.Recipients, dashapi.To),
			GetEmails(com.Recipients, dashapi.Cc))
		job.Commits = append(job.Commits, Commit{
			Hash:       com.Hash,
			Title:      com.Title,
			Author:     com.Author,
			AuthorName: com.AuthorName,
			CC:         strings.Join(sanitizeCC(ctx, cc), "|"),
			Date:       com.Date,
		})
	}
}

func postJob(ctx context.Context, jobKey *db.Key, job *Job) error {
	if job.TreeOrigin {
		err := treeOriginJobDone(ctx, jobKey, job)
		if err != nil {
			return fmt.Errorf("job %v: failed to execute tree origin handlers: %w", jobKey, err)
		}
	}
	err := doneCrossTreeBisection(ctx, jobKey, job)
	if err != nil {
		return fmt.Errorf("job %s: cross tree bisection handlers failed: %w", jobKey, err)
	}
	return nil
}

func updateBugBisection(ctx context.Context, job *Job, jobKey *db.Key, req *dashapi.JobDoneReq,
	bug *Bug, now time.Time) (*Bug, error) {
	if bug == nil {
		bug = new(Bug)
		if err := db.Get(ctx, jobKey.Parent(), bug); err != nil {
			return nil, fmt.Errorf("failed to get bug: %v", jobKey.Parent())
		}
	}
	result := BisectYes
	if len(req.Error) != 0 {
		result = BisectError
	} else if len(req.Commits) > 1 {
		result = BisectInconclusive
	} else if len(req.Commits) == 0 {
		result = BisectHorizont
	} else if job.isUnreliableBisect() {
		result = BisectUnreliable
	}
	if job.Type == JobBisectCause {
		bug.BisectCause = result
		bug.LastCauseBisect = now
	} else {
		bug.BisectFix = result
	}
	infraError := (req.Flags & dashapi.BisectResultInfraError) == dashapi.BisectResultInfraError
	if infraError {
		log.Errorf(ctx, "bisection of %q failed due to infra errors", job.BugTitle)
	}
	// If the crash still occurs on HEAD, update the bug's LastTime so that it will be
	// retried after 30 days.
	if job.Type == JobBisectFix && (result != BisectError || infraError) &&
		len(req.Commits) == 0 && len(req.CrashLog) != 0 {
		bug.BisectFix = BisectNot
		bug.LastTime = now
	}
	// If the cause bisection failed due to infrastructure problems, also repeat it.
	if job.Type == JobBisectCause && infraError {
		bug.BisectCause = BisectNot
	}
	_, bugReporting, _, _, _ := currentReporting(ctx, bug)
	// The bug is either already closed or not yet reported in the current reporting,
	// either way we don't need to report it. If it wasn't reported, it will be reported
	// with the bisection results.
	if bugReporting == nil || bugReporting.Reported.IsZero() ||
		// Don't report errors for non-user-initiated jobs.
		job.Error != 0 ||
		// Don't report unreliable/wrong bisections.
		job.isUnreliableBisect() {
		job.Reported = true
	} else {
		job.Reporting = bugReporting.Name
	}
	return bug, nil
}

// TODO: this is temporal for gradual bisection rollout.
// Notify only about successful cause bisection for now.
// For now we only enable this in tests.
var notifyAboutUnsuccessfulBisections = false

// There's really no reason to query all our completed jobs every time.
// If we did not report a finished job within a month, let it stay unreported.
const maxReportedJobAge = time.Hour * 24 * 30

func pollCompletedJobs(ctx context.Context, typ string) ([]*dashapi.BugReport, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("Finished>", timeNow(ctx).Add(-maxReportedJobAge)).
		Filter("Reported=", false).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, fmt.Errorf("failed to query jobs: %w", err)
	}
	var reports []*dashapi.BugReport
	for i, job := range jobs {
		if job.Reporting == "" {
			if job.User != "" && job.CandidateReproC == 0 {
				log.Criticalf(ctx, "no reporting for job %v", extJobID(keys[i]))
			}
			// In some cases (e.g. repro retesting, candidate repro testing), it's ok not to have a reporting.
			continue
		}
		reporting := getNsConfig(ctx, job.Namespace).ReportingByName(job.Reporting)
		if reporting.Config.Type() != typ {
			continue
		}
		if job.Type == JobBisectCause && !notifyAboutUnsuccessfulBisections && len(job.Commits) != 1 {
			continue
		}
		// If BisectFix results in a crash on HEAD, no notification is sent out.
		if job.Type == JobBisectFix && len(job.Commits) != 1 {
			continue
		}
		// If the bug is already known to be fixed, invalid or duplicate, do not report the bisection results.
		if job.Type == JobBisectCause || job.Type == JobBisectFix {
			bug := new(Bug)
			bugKey := keys[i].Parent()
			if err := db.Get(ctx, bugKey, bug); err != nil {
				return nil, fmt.Errorf("job %v: failed to get bug: %w", extJobID(keys[i]), err)
			}
			if len(bug.Commits) != 0 || bug.Status != BugStatusOpen {
				jobReported(ctx, extJobID(keys[i]))
				continue
			}
		}
		rep, err := createBugReportForJob(ctx, job, keys[i], reporting.Config)
		if err != nil {
			log.Errorf(ctx, "failed to create report for job: %v", err)
			continue
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func createBugReportForJob(ctx context.Context, job *Job, jobKey *db.Key, config any) (
	*dashapi.BugReport, error) {
	reportingConfig, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	crashLog, _, err := getText(ctx, textCrashLog, job.CrashLog)
	if err != nil {
		return nil, err
	}
	report, _, err := getText(ctx, textCrashReport, job.CrashReport)
	if err != nil {
		return nil, err
	}
	if len(report) > maxMailReportLen {
		report = report[:maxMailReportLen]
	}
	jobError, _, err := getText(ctx, textError, job.Error)
	if err != nil {
		return nil, err
	}
	build, err := loadBuild(ctx, job.Namespace, job.BuildID)
	if err != nil {
		return nil, err
	}
	bugKey := jobKey.Parent()
	crashKey := db.NewKey(ctx, "Crash", "", job.CrashID, bugKey)
	crash := new(Crash)
	if err := db.Get(ctx, crashKey, crash); err != nil {
		return nil, fmt.Errorf("failed to get crash: %w", err)
	}
	bug := new(Bug)
	if err := db.Get(ctx, bugKey, bug); err != nil {
		return nil, fmt.Errorf("failed to load job parent bug: %w", err)
	}
	bugReporting := bugReportingByName(bug, job.Reporting)
	if bugReporting == nil {
		return nil, fmt.Errorf("job bug has no reporting %q", job.Reporting)
	}
	kernelRepo := kernelRepoInfo(ctx, build)
	rep := &dashapi.BugReport{
		Type:            job.Type.toDashapiReportType(),
		Config:          reportingConfig,
		JobID:           extJobID(jobKey),
		ExtID:           job.ExtID,
		CC:              append(job.CC, kernelRepo.CC.Always...),
		Log:             crashLog,
		LogLink:         externalLink(ctx, textCrashLog, job.CrashLog),
		Report:          report,
		ReportLink:      externalLink(ctx, textCrashReport, job.CrashReport),
		ReproCLink:      externalLink(ctx, textReproC, crash.ReproC),
		ReproSyzLink:    externalLink(ctx, textReproSyz, crash.ReproSyz),
		ReproOpts:       crash.ReproOpts,
		MachineInfoLink: externalLink(ctx, textMachineInfo, crash.MachineInfo),
		CrashTitle:      job.CrashTitle,
		Error:           jobError,
		ErrorLink:       externalLink(ctx, textError, job.Error),
		PatchLink:       externalLink(ctx, textPatch, job.Patch),
	}
	if job.Type == JobBisectCause || job.Type == JobBisectFix {
		rep.Maintainers = slices.Concat(crash.Maintainers, kernelRepo.CC.Maintainers)
		rep.ExtID = bugReporting.ExtID
		if bugReporting.CC != "" {
			rep.CC = strings.Split(bugReporting.CC, "|")
		}
		var emails []string
		switch job.Type {
		case JobBisectCause:
			rep.BisectCause, emails = bisectFromJob(ctx, job)
		case JobBisectFix:
			rep.BisectFix, emails = bisectFromJob(ctx, job)
		}
		rep.Maintainers = append(rep.Maintainers, emails...)
	}
	if mgr := bug.managerConfig(ctx); mgr != nil {
		rep.CC = append(rep.CC, mgr.CC.Always...)
		if job.Type == JobBisectCause || job.Type == JobBisectFix {
			rep.Maintainers = append(rep.Maintainers, mgr.CC.Maintainers...)
		}
	}
	// Build error output and failing VM boot log can be way too long to inline.
	if len(rep.Error) > maxInlineError {
		rep.Error = rep.Error[len(rep.Error)-maxInlineError:]
		rep.ErrorTruncated = true
	}
	if err := fillBugReport(ctx, rep, bug, bugReporting, build); err != nil {
		return nil, err
	}
	return rep, nil
}

func bisectFromJob(ctx context.Context, job *Job) (*dashapi.BisectResult, []string) {
	bisect := &dashapi.BisectResult{
		LogLink:         externalLink(ctx, textLog, job.Log),
		CrashLogLink:    externalLink(ctx, textCrashLog, job.CrashLog),
		CrashReportLink: externalLink(ctx, textCrashReport, job.CrashReport),
		Fix:             job.Type == JobBisectFix,
		CrossTree:       job.IsCrossTree(),
	}
	for _, com := range job.Commits {
		bisect.Commits = append(bisect.Commits, com.toDashapi())
	}
	var newEmails []string
	if len(bisect.Commits) == 1 {
		bisect.Commit = bisect.Commits[0]
		bisect.Commits = nil
		com := job.Commits[0]
		newEmails = []string{com.Author}
		newEmails = append(newEmails, strings.Split(com.CC, "|")...)
	}
	if job.BackportedCommit.Title != "" {
		bisect.Backported = job.BackportedCommit.toDashapi()
	}
	return bisect, newEmails
}

func jobReported(ctx context.Context, jobID string) error {
	jobKey, err := jobID2Key(ctx, jobID)
	if err != nil {
		return err
	}
	now := timeNow(ctx)
	tx := func(ctx context.Context) error {
		job := new(Job)
		if err := db.Get(ctx, jobKey, job); err != nil {
			return fmt.Errorf("job %v: failed to get job: %w", jobID, err)
		}
		job.Reported = true
		// Auto-mark the bug as fixed by the result of fix bisection,
		// if the setting is enabled for the namespace.
		if job.Type == JobBisectFix &&
			getNsConfig(ctx, job.Namespace).FixBisectionAutoClose &&
			!job.IsCrossTree() &&
			len(job.Commits) == 1 {
			bug := new(Bug)
			bugKey := jobKey.Parent()
			if err := db.Get(ctx, bugKey, bug); err != nil {
				return fmt.Errorf("failed to get bug: %w", err)
			}
			if bug.Status == BugStatusOpen && len(bug.Commits) == 0 {
				bug.updateCommits([]string{job.Commits[0].Title}, now)
				if _, err := db.Put(ctx, bugKey, bug); err != nil {
					return fmt.Errorf("failed to put bug: %w", err)
				}
			}
		}
		if _, err := db.Put(ctx, jobKey, job); err != nil {
			return fmt.Errorf("failed to put job: %w", err)
		}
		return nil
	}
	return runInTransaction(ctx, tx, nil)
}

func handleExternalTestRequest(ctx context.Context, req *dashapi.TestPatchRequest) error {
	bug, bugKey, err := findBugByReportingID(ctx, req.BugID)
	if err != nil {
		return fmt.Errorf("failed to find the bug: %w", err)
	}
	bugReporting, _ := bugReportingByID(bug, req.BugID)
	if bugReporting == nil {
		return fmt.Errorf("failed to find the bug reporting object")
	}
	crash, crashKey, err := findCrashForBug(ctx, bug)
	if err != nil {
		return fmt.Errorf("failed to find a crash: %w", err)
	}
	_, _, err = addTestJob(ctx, &testJobArgs{
		crash:    crash,
		crashKey: crashKey,
		testReqArgs: testReqArgs{
			bug:          bug,
			bugKey:       bugKey,
			bugReporting: bugReporting,
			repo:         req.Repo,
			branch:       req.Branch,
			user:         req.User,
			link:         req.Link,
			patch:        req.Patch,
		},
	})
	return err
}

type jobSorter struct {
	jobs []*Job
	keys []*db.Key
}

func (sorter *jobSorter) Len() int { return len(sorter.jobs) }

func (sorter *jobSorter) Less(i, j int) bool {
	// Give priority to user-initiated jobs to reduce the perceived processing time.
	return sorter.jobs[i].User != "" && sorter.jobs[j].User == ""
}

func (sorter *jobSorter) Swap(i, j int) {
	sorter.jobs[i], sorter.jobs[j] = sorter.jobs[j], sorter.jobs[i]
	sorter.keys[i], sorter.keys[j] = sorter.keys[j], sorter.keys[i]
}

func loadPendingJob(ctx context.Context, managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("Finished=", time.Time{}).
		Filter("IsRunning=", false).
		Order("Attempts").
		Order("Created").
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to query jobs: %w", err)
	}
	sort.Stable(&jobSorter{jobs: jobs, keys: keys})
	for i, job := range jobs {
		switch job.Type {
		case JobTestPatch:
			if !managers[job.Manager].TestPatches {
				continue
			}
		case JobBisectCause, JobBisectFix:
			if job.Type == JobBisectCause && !managers[job.Manager].BisectCause ||
				job.Type == JobBisectFix && !managers[job.Manager].BisectFix {
				continue
			}
			// Don't retry bisection jobs too often.
			// This allows to have several syz-ci's doing bisection
			// and protects from bisection job crashing syz-ci.
			const bisectRepeat = 3 * 24 * time.Hour
			if timeSince(ctx, job.Created) < bisectRepeat ||
				timeSince(ctx, job.LastStarted) < bisectRepeat {
				continue
			}
		default:
			return nil, nil, fmt.Errorf("bad job type %v", job.Type)
		}
		return job, keys[i], nil
	}
	return nil, nil, nil
}

// activeManager determines the manager currently responsible for all bugs found by
// the specified manager.
func activeManager(ctx context.Context, manager, ns string) (string, *ConfigManager) {
	nsConfig := getNsConfig(ctx, ns)
	if mgr, ok := nsConfig.Managers[manager]; ok {
		if mgr.Decommissioned {
			return mgr.DelegatedTo, new(nsConfig.Managers[mgr.DelegatedTo])
		}
		return manager, &mgr
	}
	// This manager is not mentioned in the configuration, therefore it was
	// definitely not decommissioned.
	return manager, nil
}

// extJobID encodes the job key as "bugID|jobID". If the job has no parent bug, bugID is empty.
func extJobID(jobKey *db.Key) string {
	bugID := ""
	if bugKey := jobKey.Parent(); bugKey != nil {
		bugID = bugKey.StringID()
	}
	return fmt.Sprintf("%v|%v", bugID, jobKey.IntID())
}

func jobID2Key(ctx context.Context, id string) (*db.Key, error) {
	keyStr := strings.Split(id, "|")
	if len(keyStr) != 2 {
		return nil, fmt.Errorf("bad job id %q", id)
	}
	jobKeyID, err := strconv.ParseInt(keyStr[1], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad job id %q", id)
	}
	var bugKey *db.Key
	if keyStr[0] != "" {
		bugKey = db.NewKey(ctx, "Bug", keyStr[0], 0, nil)
	}
	jobKey := db.NewKey(ctx, "Job", "", jobKeyID, bugKey)
	return jobKey, nil
}

func fetchJob(ctx context.Context, key string) (*Job, *db.Key, error) {
	jobKey, err := db.DecodeKey(key)
	if err != nil {
		return nil, nil, err
	}
	job := new(Job)
	if err := db.Get(ctx, jobKey, job); err != nil {
		return nil, nil, fmt.Errorf("failed to get job: %w", err)
	}
	return job, jobKey, nil
}

func makeJobInfo(ctx context.Context, job *Job, jobKey *db.Key, bug *Bug, build *Build,
	crash *Crash) *dashapi.JobInfo {
	kernelRepo, kernelCommit := job.KernelRepo, job.KernelBranch
	if build != nil {
		kernelCommit = build.KernelCommit
	}
	link := fmt.Sprintf("/ai_job?id=%v", job.AIJobID)
	if bugKey := jobKey.Parent(); bugKey != nil {
		link = bugLink(bugKey.StringID())
	}
	info := &dashapi.JobInfo{
		JobKey:           jobKey.Encode(),
		Type:             dashapi.JobType(job.Type),
		Flags:            job.Flags,
		Created:          job.Created,
		BugLink:          link,
		ExternalLink:     job.Link,
		User:             job.User,
		Reporting:        job.Reporting,
		Namespace:        job.Namespace,
		Manager:          job.Manager,
		BugTitle:         job.BugTitle,
		KernelRepo:       job.KernelRepo,
		KernelBranch:     job.KernelBranch,
		KernelAlias:      kernelRepoInfoRaw(ctx, job.Namespace, job.KernelRepo, job.KernelBranch).Alias,
		KernelLink:       vcs.CommitLink(job.KernelRepo, job.KernelBranch),
		KernelCommit:     kernelCommit,
		KernelCommitLink: vcs.CommitLink(kernelRepo, kernelCommit),
		PatchLink:        textLink(textPatch, job.Patch),
		Attempts:         job.Attempts,
		Started:          job.LastStarted,
		Finished:         job.Finished,
		CrashTitle:       job.CrashTitle,
		CrashLogLink:     externalLink(ctx, textCrashLog, job.CrashLog),
		CrashReportLink:  externalLink(ctx, textCrashReport, job.CrashReport),
		LogLink:          externalLink(ctx, textLog, job.Log),
		ErrorLink:        externalLink(ctx, textError, job.Error),
		Reported:         job.Reported,
		InvalidatedBy:    job.InvalidatedBy,
		TreeOrigin:       job.TreeOrigin,
		OnMergeBase:      job.MergeBaseRepo != "",
	}
	if !job.Finished.IsZero() {
		info.Duration = job.Finished.Sub(job.LastStarted)
	}
	if job.Type == JobBisectCause || job.Type == JobBisectFix {
		// We don't report these yet (or at all), see pollCompletedJobs.
		if len(job.Commits) != 1 ||
			bug != nil && (len(bug.Commits) != 0 || bug.Status != BugStatusOpen) {
			info.Reported = true
		}
	}
	for _, com := range job.Commits {
		info.Commits = append(info.Commits, &dashapi.Commit{
			Hash:   com.Hash,
			Title:  com.Title,
			Author: fmt.Sprintf("%v <%v>", com.AuthorName, com.Author),
			CC:     strings.Split(com.CC, "|"),
			Date:   com.Date,
			Link:   vcs.CommitLink(kernelRepo, com.Hash),
		})
	}
	if len(info.Commits) == 1 {
		info.Commit = info.Commits[0]
		info.Commits = nil
	}
	if crash != nil {
		info.ReproCLink = externalLink(ctx, textReproC, crash.ReproC)
		info.ReproSyzLink = externalLink(ctx, textReproSyz, crash.ReproSyz)
	}
	if job.CandidateReproC != 0 {
		info.ReproCLink = externalLink(ctx, textReproC, job.CandidateReproC)
	}
	return info
}

type backportInfo struct {
	bug    *Bug
	job    *Job
	jobKey *db.Key

	// These are not filled by default.
	crash      *Crash
	crashBuild *Build
}

func relevantBackportJobs(ctx context.Context) ([]*backportInfo, error) {
	allBugs, _, bugsErr := loadAllBugs(ctx, func(query *db.Query) *db.Query {
		return query.Filter("FixCandidateJob>", "").Filter("Status=", BugStatusOpen)
	})
	if bugsErr != nil {
		return nil, bugsErr
	}
	var allJobKeys []*db.Key
	for _, bug := range allBugs {
		jobKey, decodeErr := db.DecodeKey(bug.FixCandidateJob)
		if decodeErr != nil {
			return nil, decodeErr
		}
		allJobKeys = append(allJobKeys, jobKey)
	}
	allJobs := make([]*Job, len(allJobKeys))
	err := db.GetMulti(ctx, allJobKeys, allJobs)
	if err != nil {
		return nil, err
	}
	var list []*backportInfo
	for i, job := range allJobs {
		// Some assertions just in case.
		jobKey := allJobKeys[i]
		if !job.IsCrossTree() {
			return nil, fmt.Errorf("job %s: expected to be cross-tree", jobKey)
		}
		if len(job.Commits) != 1 || job.InvalidatedBy != "" ||
			job.BackportedCommit.Title != "" {
			continue
		}
		list = append(list, &backportInfo{bug: allBugs[i], job: job, jobKey: jobKey})
	}
	return list, nil
}

func updateBackportCommits(ctx context.Context, ns string, commits []dashapi.Commit) error {
	if len(commits) == 0 {
		return nil
	}
	perTitle := map[string]dashapi.Commit{}
	for _, commit := range commits {
		perTitle[commit.Title] = commit
	}
	list, err := relevantBackportJobs(ctx)
	if err != nil {
		return fmt.Errorf("failed to query backport jobs: %w", err)
	}
	for _, info := range list {
		rawCommit, ok := perTitle[info.job.Commits[0].Title]
		if !ok {
			continue
		}
		if info.bug.Namespace != ns {
			continue
		}
		commit := Commit{
			Hash:       rawCommit.Hash,
			Title:      rawCommit.Title,
			Author:     rawCommit.Author,
			AuthorName: rawCommit.AuthorName,
			Date:       rawCommit.Date,
		}
		err := commitBackported(ctx, info.jobKey, commit)
		if err != nil {
			return fmt.Errorf("failed to update backport job: %w", err)
		}
	}
	return nil
}

func commitBackported(ctx context.Context, jobKey *db.Key, commit Commit) error {
	tx := func(ctx context.Context) error {
		job := new(Job)
		if err := db.Get(ctx, jobKey, job); err != nil {
			return fmt.Errorf("failed to get job: %w", err)
		}
		if job.BackportedCommit.Title != "" {
			// Nothing to update.
			return nil
		}
		job.BackportedCommit = commit
		job.Reported = false
		if _, err := db.Put(ctx, jobKey, job); err != nil {
			return fmt.Errorf("failed to put job: %w", err)
		}
		return nil
	}
	return runInTransaction(ctx, tx, nil)
}

type bugJobs struct {
	list []*bugJob
}

type bugJob struct {
	bug      *Bug
	job      *Job
	key      *db.Key
	crash    *Crash
	crashKey *db.Key
	build    *Build
}

func queryBugJobs(ctx context.Context, bug *Bug, jobType JobType) (*bugJobs, error) {
	// Just in case.
	const limitJobs = 25
	var jobs []*Job
	jobKeys, err := db.NewQuery("Job").
		Ancestor(bug.key(ctx)).
		Filter("Type=", jobType).
		Order("-Finished").
		Limit(limitJobs).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch bug jobs: %w", err)
	}
	bugKey := bug.key(ctx)
	ret := &bugJobs{}
	for i := range jobs {
		job := jobs[i]
		var crashKey *db.Key
		if job.CrashID != 0 {
			crashKey = db.NewKey(ctx, "Crash", "", job.CrashID, bugKey)
		}
		ret.list = append(ret.list, &bugJob{
			bug:      bug,
			job:      job,
			key:      jobKeys[i],
			crashKey: crashKey,
		})
	}
	return ret, nil
}

func queryBestBisection(ctx context.Context, bug *Bug, jobType JobType) (*bugJob, error) {
	jobs, err := queryBugJobs(ctx, bug, jobType)
	if err != nil {
		return nil, err
	}
	return jobs.bestBisection(), nil
}

// Find the most representative bisection result.
func (b *bugJobs) bestBisection() *bugJob {
	// Let's take the most recent finished one.
	for _, j := range b.list {
		if !j.job.IsFinished() {
			continue
		}
		if j.job.InvalidatedBy != "" {
			continue
		}
		if j.job.MergeBaseRepo != "" {
			// It was a cross-tree bisection.
			continue
		}
		return j
	}
	return nil
}

// Find the most representative fix candidate bisection result.
func (b *bugJobs) bestFixCandidate() *bugJob {
	// Let's take the most recent finished one.
	for _, j := range b.list {
		if !j.job.IsFinished() {
			continue
		}
		if j.job.InvalidatedBy != "" {
			continue
		}
		if !j.job.IsCrossTree() {
			continue
		}
		return j
	}
	return nil
}

func (b *bugJobs) all() []*bugJob {
	return b.list
}

func (j *bugJob) load(ctx context.Context) error {
	err := j.loadCrash(ctx)
	if err != nil {
		return fmt.Errorf("failed to load crash: %w", err)
	}
	return j.loadBuild(ctx)
}

func (j *bugJob) loadCrash(ctx context.Context) error {
	if j.crash != nil {
		return nil
	}
	j.crash = new(Crash)
	return db.Get(ctx, j.crashKey, j.crash)
}

func (j *bugJob) loadBuild(ctx context.Context) error {
	if j.build != nil {
		return nil
	}
	err := j.loadCrash(ctx)
	if err != nil {
		return fmt.Errorf("failed to load crash: %w", err)
	}
	j.build, err = loadBuild(ctx, j.bug.Namespace, j.crash.BuildID)
	if err != nil {
		return err
	}
	return nil
}

func fullBackportInfo(ctx context.Context, list []*backportInfo) error {
	crashLoader := &dependencyLoader[Crash]{}
	for _, info := range list {
		if info.job.CrashID == 0 {
			continue
		}
		bugKey := info.bug.key(ctx)
		crashLoader.add(db.NewKey(ctx, "Crash", "", info.job.CrashID, bugKey), func(crash *Crash) {
			info.crash = crash
		})
	}
	if err := crashLoader.load(ctx); err != nil {
		return fmt.Errorf("failed to load crashes: %w", err)
	}
	buildLoader := &dependencyLoader[Build]{}
	for _, info := range list {
		if info.crash == nil {
			continue
		}
		buildLoader.add(buildKey(ctx, info.bug.Namespace, info.crash.BuildID), func(build *Build) {
			info.crashBuild = build
		})
	}
	if err := buildLoader.load(ctx); err != nil {
		return fmt.Errorf("failed to load builds: %w", err)
	}
	return nil
}

func loadBugsWithHeadRepro(ctx context.Context) ([]bugItem, error) {
	// Query 1: Bugs with HeadHasCRepro = true.
	bugs1, keys1, err := loadAllBugs(ctx, func(query *db.Query) *db.Query {
		return query.Filter("Status=", BugStatusOpen).
			Filter("HeadHasCRepro=", true)
	})
	if err != nil {
		return nil, err
	}

	// Query 2: Bugs with HeadHasSyzRepro = true.
	bugs2, keys2, err := loadAllBugs(ctx, func(query *db.Query) *db.Query {
		return query.Filter("Status=", BugStatusOpen).
			Filter("HeadHasSyzRepro=", true)
	})
	if err != nil {
		return nil, err
	}

	// Merge and deduplicate the query results.
	var merged []bugItem
	seen := make(map[string]bool)

	add := func(bugs []*Bug, keys []*db.Key) {
		for i := range bugs {
			h := keys[i].StringID()
			if seen[h] {
				continue
			}
			seen[h] = true
			merged = append(merged, bugItem{bugs[i], keys[i]})
		}
	}
	add(bugs1, keys1)
	add(bugs2, keys2)

	return merged, nil
}

type testReproCReqArgs struct {
	bug     *Bug
	bugKey  *db.Key
	user    string
	manager string
	reproC  []byte
	aiJobID string
}

// handleTestReproCRequest creates a JobTestPatch job to test a C reproducer on a manager.
func handleTestReproCRequest(ctx context.Context, args *testReproCReqArgs) (*Job, *db.Key, error) {
	if len(args.reproC) == 0 {
		return nil, nil, &BadTestRequestError{"C reproducer is empty"}
	}
	crash, crashKey, err := findCrashForBug(ctx, args.bug)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find a crash for bug: %w", err)
	}
	targetMgr := args.manager
	if targetMgr == "" {
		targetMgr = crash.Manager
	}
	manager, _ := activeManager(ctx, targetMgr, args.bug.Namespace)
	var build *Build
	if manager != "" {
		build, err = lastManagerBuild(ctx, args.bug.Namespace, manager)
	} else {
		build, err = loadBuild(ctx, args.bug.Namespace, crash.BuildID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load build: %w", err)
	}
	return addTestJob(ctx, &testJobArgs{
		crash:     crash,
		crashKey:  crashKey,
		configRef: build.KernelConfig,
		testReqArgs: testReqArgs{
			bug:     args.bug,
			bugKey:  args.bugKey,
			user:    args.user,
			manager: manager,
			repo:    build.KernelRepo,
			branch:  build.KernelCommit,
			reproC:  args.reproC,
			aiJobID: args.aiJobID,
		},
	})
}

// addBuglessTestJob creates a JobTestPatch job to test a C reproducer from an AI job without an associated bug.
// The reproducer is tested on the last build of the manager. If it triggers a crash, the crash is reported
// as usual, so the bug will be found or created at that point (see reportCandidateReproCrash).
func addBuglessTestJob(ctx context.Context, aiJob *aidb.Job, user, manager string, reproC []byte) (
	*Job, *db.Key, error) {
	if len(reproC) == 0 {
		return nil, nil, &BadTestRequestError{"C reproducer is empty"}
	}
	manager, _ = activeManager(ctx, manager, aiJob.Namespace)
	build, err := lastManagerBuild(ctx, aiJob.Namespace, manager)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load build: %w", err)
	}
	reproCID, err := putText(ctx, aiJob.Namespace, textReproC, reproC)
	if err != nil {
		return nil, nil, err
	}
	job := &Job{
		Type:            JobTestPatch,
		Created:         timeNow(ctx),
		User:            user,
		Namespace:       aiJob.Namespace,
		Manager:         manager,
		BugTitle:        "AI job " + aiJob.ID,
		AIJobID:         aiJob.ID,
		KernelRepo:      build.KernelRepo,
		KernelBranch:    build.KernelCommit,
		KernelConfig:    build.KernelConfig,
		CandidateReproC: reproCID,
	}
	jobKey, err := db.Put(ctx, db.NewIncompleteKey(ctx, "Job", nil), job)
	if err != nil {
		if reproCID != 0 {
			if delErr := db.Delete(ctx, db.NewKey(ctx, textReproC, "", reproCID, nil)); delErr != nil {
				log.Errorf(ctx, "failed to delete reproC: %v", delErr)
			}
		}
		return nil, nil, fmt.Errorf("failed to put job: %w", err)
	}
	return job, jobKey, nil
}

// testAIJobReproC creates a job to test a C reproducer generated by the AI job.
// The bug is nil if the AI job is not associated with any.
func testAIJobReproC(ctx context.Context, aiJob *aidb.Job, bug *Bug, user, manager string, reproC []byte) (
	*Job, *db.Key, error) {
	if bug == nil {
		return addBuglessTestJob(ctx, aiJob, user, manager, reproC)
	}
	return handleTestReproCRequest(ctx, &testReproCReqArgs{
		bug:     bug,
		bugKey:  bug.key(ctx),
		user:    user,
		manager: manager,
		reproC:  reproC,
		aiJobID: aiJob.ID,
	})
}

// loadAIJobBug returns nil if the AI job is not associated with any bug.
func loadAIJobBug(ctx context.Context, aiJob *aidb.Job) (*Bug, error) {
	if aiJob.BugID.StringVal == "" {
		return nil, nil
	}
	return loadBug(ctx, aiJob.BugID.StringVal)
}

// extractAIJobReproC extracts raw C reproducer bytes and target manager from an AI job.
func extractAIJobReproC(aiJob *aidb.Job, bug *Bug) (reproC []byte, manager string) {
	outputs, err := castJobResults[ai.ReproCOutputs](aiJob)
	if err != nil || outputs.ReproC == "" {
		return nil, ""
	}
	if argsMap, ok := aiJob.Args.Value.(map[string]any); ok {
		manager, _ = argsMap["KernelConfigManager"].(string)
	}
	if manager == "" && bug != nil && len(bug.HappenedOn) > 0 {
		manager = bug.HappenedOn[0]
	}
	return []byte(outputs.ReproC), manager
}

// findTestReproCJob queries Datastore for an existing JobTestPatch job matching reproC under bugKey.
func findTestReproCJob(ctx context.Context, bugKey *db.Key, manager string, reproC []byte) (*Job, *db.Key, error) {
	query := db.NewQuery("Job").
		Ancestor(bugKey).
		Filter("Type=", JobTestPatch).
		Filter("Manager=", manager)
	var existingJobs []*Job
	keys, err := query.GetAll(ctx, &existingJobs)
	if err != nil {
		return nil, nil, err
	}
	for i, j := range existingJobs {
		if j.CandidateReproC != 0 {
			existingReproC, _, err := getText(ctx, textReproC, j.CandidateReproC)
			if err != nil {
				return nil, nil, err
			}
			if bytes.Equal(existingReproC, reproC) {
				return j, keys[i], nil
			}
		}
	}
	return nil, nil, nil
}

// hasTestReproCJob checks if any JobTestPatch job (pending or finished) exists for reproC on manager.
func hasTestReproCJob(ctx context.Context, aiJob *aidb.Job, bug *Bug, manager string, reproC []byte) (bool, error) {
	if bug != nil {
		job, _, err := findTestReproCJob(ctx, bug.key(ctx), manager, reproC)
		return job != nil, err
	}
	var jobs []*Job
	_, err := db.NewQuery("Job").
		Filter("AIJobID=", aiJob.ID).
		GetAll(ctx, &jobs)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(jobs, func(job *Job) bool {
		return job.Manager == manager
	}), nil
}

const reproCJobWindow = 14 * 24 * time.Hour

// createCReproTestJobs polls finished repro-c AI jobs and queues JobTestPatch jobs for active managers.
func createCReproTestJobs(ctx context.Context, managers map[string]dashapi.ManagerJobs) (*Job, *db.Key, error) {
	hasTestPatches := false
	for _, jobs := range managers {
		if jobs.TestPatches {
			hasTestPatches = true
			break
		}
	}
	if !hasTestPatches {
		return nil, nil, nil
	}
	since := timeNow(ctx).Add(-reproCJobWindow)
	aiJobs, err := aidb.LoadFinishedReproCJobs(ctx, since)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to LoadFinishedReproCJobs: %w", err)
	}
	for _, aiJob := range aiJobs {
		job, jobKey, err := createCReproTestJob(ctx, aiJob, managers)
		if err != nil {
			// Don't let one problematic AI job block testing of all others.
			log.Errorf(ctx, "failed to create test repro c job for AI job %v: %v", aiJob.ID, err)
			continue
		}
		if job != nil {
			return job, jobKey, nil
		}
	}
	return nil, nil, nil
}

func createCReproTestJob(ctx context.Context, aiJob *aidb.Job, managers map[string]dashapi.ManagerJobs) (
	*Job, *db.Key, error) {
	if getNsConfig(ctx, aiJob.Namespace).Decommissioned {
		return nil, nil, nil
	}
	bug, err := loadAIJobBug(ctx, aiJob)
	if err != nil {
		return nil, nil, err
	}
	if bug != nil && (bug.Status != BugStatusOpen || len(bug.Commits) > 0) {
		return nil, nil, nil
	}
	reproC, manager := extractAIJobReproC(aiJob, bug)
	if len(reproC) == 0 || manager == "" {
		return nil, nil, nil
	}
	activeMgr, _ := activeManager(ctx, manager, aiJob.Namespace)
	if activeMgr == "" || !managers[activeMgr].TestPatches {
		return nil, nil, nil
	}
	hasJob, err := hasTestReproCJob(ctx, aiJob, bug, activeMgr, reproC)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to check existing c repro job: %w", err)
	}
	if hasJob {
		return nil, nil, nil
	}
	return testAIJobReproC(ctx, aiJob, bug, "", activeMgr, reproC)
}
