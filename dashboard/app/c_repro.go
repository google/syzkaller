// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/hash"
	"github.com/google/syzkaller/pkg/vcs"
	db "google.golang.org/appengine/v2/datastore"
	"google.golang.org/appengine/v2/log"
	"google.golang.org/appengine/v2/memcache"
)

const (
	maxStandaloneCReproSize = 512 << 10 // 512 KiB, well below putText's 1000 KiB compressed limit

	cReproManagerAlivePeriod       = 6 * time.Hour
	cReproManagerTestPatchesPeriod = 24 * time.Hour
	testPatchesPollUpdatePeriod    = time.Hour

	maxStandaloneCReproPendingPerUser = 5
	maxStandaloneCReproPendingPerNS   = 10
	maxStandaloneCReproPerUserPerDay  = 20
	maxStandaloneCReproPerNSPerDay    = 50
)

type uiCReproPage struct {
	Header   *uiHeader
	Managers []string
	Jobs     *uiJobList
}

func cReproAccessLevel(cfg *Config) AccessLevel {
	if cfg == nil {
		return AccessAdmin
	}
	level := max(AccessUser, cfg.AccessLevel)
	if len(cfg.Reporting) > 0 {
		level = max(level, cfg.Reporting[0].AccessLevel)
	}
	return level
}

func handleCReproPage(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	if err := checkAccessLevel(ctx, r, AccessUser); err != nil {
		return err
	}
	hdr, err := commonHeader(ctx, r, w, "")
	if err != nil {
		return err
	}
	cfg := getNsConfig(ctx, hdr.Namespace)
	if err := checkAccessLevel(ctx, r, cReproAccessLevel(cfg)); err != nil {
		return err
	}
	hdr.Subpage = "/c_repro"
	user := currentUser(ctx)
	if user == nil {
		return ErrAccess
	}
	isAdmin := accessLevel(ctx, r) >= AccessAdmin
	if r.Method == http.MethodPost {
		switch action := r.PostFormValue("action"); action {
		case "":
			err := addStandaloneCReproJob(ctx, hdr.Namespace, r.PostFormValue("manager"), user.Email,
				r.PostFormValue("repro_c"))
			if err != nil {
				return err
			}
			return &ErrRedirect{fmt.Errorf("/%v/c_repro?queued=1", hdr.Namespace)}
		case "cancel":
			err := cancelStandaloneCReproJob(ctx, hdr.Namespace, r.PostFormValue("key"), user.Email, isAdmin)
			if err != nil {
				return err
			}
			return &ErrRedirect{fmt.Errorf("/%v/c_repro?cancelled=1", hdr.Namespace)}
		default:
			return fmt.Errorf("%w: unknown action %q", ErrClientBadRequest, action)
		}
	}
	switch {
	case r.URL.Query().Get("queued") == "1":
		hdr.Message = "C reproducer test job queued."
	case r.URL.Query().Get("cancelled") == "1":
		hdr.Message = "C reproducer test job cancelled."
	}
	managers, err := loadCReproManagers(ctx, hdr.Namespace)
	if err != nil {
		return err
	}
	jobs, err := loadStandaloneCReproJobs(ctx, hdr.Namespace, user.Email, isAdmin, hdr.CSRFToken)
	if err != nil {
		return err
	}
	return serveTemplate(w, "c_repro.html", &uiCReproPage{
		Header:   hdr,
		Managers: managers,
		Jobs:     &uiJobList{Title: "Recent C reproducer submissions:", Jobs: jobs},
	})
}

func recordTestPatchesPoll(ctx context.Context, managers map[string]dashapi.ManagerJobs) {
	now := timeNow(ctx)
	for name, jobs := range managers {
		if !jobs.TestPatches {
			continue
		}
		cacheKey := "test-patches-poll-" + hash.String([]byte(name))
		var last time.Time
		if _, err := memcache.Gob.Get(ctx, cacheKey, &last); err == nil &&
			!now.Before(last) && now.Sub(last) < testPatchesPollUpdatePeriod {
			continue
		}
		keys, err := db.NewQuery("Manager").
			Filter("Name=", name).
			KeysOnly().
			GetAll(ctx, nil)
		if err != nil {
			log.Warningf(ctx, "failed to query manager %v for test_patches poll: %v", name, err)
			continue
		}
		if len(keys) == 0 {
			continue
		}
		updated := true
		for _, key := range keys {
			tx := func(ctx context.Context) error {
				mgr := new(Manager)
				if err := db.Get(ctx, key, mgr); err != nil {
					return err
				}
				if !mgr.LastTestPatchesPoll.IsZero() &&
					!now.Before(mgr.LastTestPatchesPoll) &&
					now.Sub(mgr.LastTestPatchesPoll) < testPatchesPollUpdatePeriod {
					return nil
				}
				mgr.LastTestPatchesPoll = now
				_, err := db.Put(ctx, key, mgr)
				return err
			}
			if err := runInTransaction(ctx, tx, nil); err != nil {
				log.Warningf(ctx, "failed to update LastTestPatchesPoll for %v: %v", name, err)
				updated = false
			}
		}
		if updated {
			if err := setCachedObject(ctx, cacheKey, testPatchesPollUpdatePeriod, now); err != nil {
				log.Warningf(ctx, "failed to cache test_patches poll for %v: %v", name, err)
			}
		}
	}
}

func checkCReproManager(mgr *Manager, now time.Time) error {
	if mgr.CurrentBuild == "" {
		return fmt.Errorf("manager %q has no builds", mgr.Name)
	}
	if mgr.LastAlive.IsZero() || now.Sub(mgr.LastAlive) > cReproManagerAlivePeriod {
		return fmt.Errorf("manager %q is not active", mgr.Name)
	}
	if mgr.LastTestPatchesPoll.IsZero() || now.Sub(mgr.LastTestPatchesPoll) > cReproManagerTestPatchesPeriod {
		return fmt.Errorf("manager %q does not accept test jobs", mgr.Name)
	}
	return nil
}

func loadCReproManagers(ctx context.Context, ns string) ([]string, error) {
	managers, _, err := loadAllManagers(ctx, ns)
	if err != nil {
		return nil, err
	}
	now := timeNow(ctx)
	var names []string
	for _, mgr := range managers {
		if checkCReproManager(mgr, now) == nil {
			names = append(names, mgr.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

func checkStandaloneCReproQuota(ctx context.Context, ns, user string, now time.Time) error {
	var jobs []*Job
	_, err := db.NewQuery("Job").
		Filter("Namespace=", ns).
		Filter("Standalone=", true).
		Order("-Created").
		Limit(maxStandaloneCReproPerNSPerDay).
		GetAll(ctx, &jobs)
	if err != nil {
		return fmt.Errorf("failed to query standalone C reproducer jobs: %w", err)
	}
	var pendingNS, pendingUser, dayNS, dayUser int
	for _, job := range jobs {
		if job.Finished.IsZero() {
			pendingNS++
			if job.User == user {
				pendingUser++
			}
		}
		if now.Sub(job.Created) < 24*time.Hour {
			dayNS++
			if job.User == user {
				dayUser++
			}
		}
	}
	switch {
	case pendingUser >= maxStandaloneCReproPendingPerUser:
		return fmt.Errorf("%w: too many pending C reproducer jobs for user (limit %d)",
			ErrClientTooManyRequests, maxStandaloneCReproPendingPerUser)
	case pendingNS >= maxStandaloneCReproPendingPerNS:
		return fmt.Errorf("%w: too many pending C reproducer jobs in namespace (limit %d)",
			ErrClientTooManyRequests, maxStandaloneCReproPendingPerNS)
	case dayUser >= maxStandaloneCReproPerUserPerDay:
		return fmt.Errorf("%w: daily C reproducer job limit reached for user (%d per 24h)",
			ErrClientTooManyRequests, maxStandaloneCReproPerUserPerDay)
	case dayNS >= maxStandaloneCReproPerNSPerDay:
		return fmt.Errorf("%w: daily C reproducer job limit reached for namespace (%d per 24h)",
			ErrClientTooManyRequests, maxStandaloneCReproPerNSPerDay)
	}
	return nil
}

func acquireStandaloneCReproLock(ctx context.Context, ns string) (func(), error) {
	lockKey := "c-repro-submit-" + hash.String([]byte(ns))
	err := memcache.Add(ctx, &memcache.Item{
		Key:        lockKey,
		Value:      []byte{1},
		Expiration: 10 * time.Second,
	})
	if errors.Is(err, memcache.ErrNotStored) {
		return nil, fmt.Errorf("%w: another C reproducer submission is in progress, please retry",
			ErrClientTooManyRequests)
	}
	if err != nil {
		log.Warningf(ctx, "failed to acquire c_repro submit lock: %v", err)
		return func() {}, nil
	}
	return func() {
		if delErr := memcache.Delete(ctx, lockKey); delErr != nil && !errors.Is(delErr, memcache.ErrCacheMiss) {
			log.Warningf(ctx, "failed to release c_repro submit lock: %v", delErr)
		}
	}, nil
}

func addStandaloneCReproJob(ctx context.Context, ns, reqManager, user, rawReproC string) error {
	nsCfg := getNsConfig(ctx, ns)
	if nsCfg == nil || nsCfg.Decommissioned {
		return fmt.Errorf("%w: namespace is decommissioned", ErrClientBadRequest)
	}
	if nsCfg.DisableTestCommand != nil {
		return fmt.Errorf("%w: test requests are disabled for this namespace", ErrClientBadRequest)
	}
	if reqManager == "" {
		return fmt.Errorf("%w: manager is required", ErrClientBadRequest)
	}
	reproC := []byte(strings.ReplaceAll(rawReproC, "\r\n", "\n"))
	if len(bytes.TrimSpace(reproC)) == 0 {
		return fmt.Errorf("%w: C reproducer is empty", ErrClientBadRequest)
	}
	if len(reproC) > maxStandaloneCReproSize {
		return fmt.Errorf("%w: C reproducer is too large (max %d bytes)", ErrClientBadRequest, maxStandaloneCReproSize)
	}
	stop, err := emergentlyStopped(ctx)
	if err != nil {
		return err
	}
	if stop {
		return fmt.Errorf("%w: syzbot is in emergency stop state", ErrClientBadRequest)
	}
	manager, mgrConfig := activeManager(ctx, reqManager, ns)
	if manager == "" {
		return fmt.Errorf("%w: manager %q is decommissioned", ErrClientBadRequest, reqManager)
	}
	now := timeNow(ctx)
	mgr, err := loadManager(ctx, ns, manager)
	if err != nil {
		return err
	}
	if err := checkCReproManager(mgr, now); err != nil {
		return fmt.Errorf("%w: %w", ErrClientBadRequest, err)
	}
	build, err := loadBuild(ctx, ns, mgr.CurrentBuild)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrClientBadRequest, err)
	}
	if mgrConfig != nil && mgrConfig.RestrictedTestingRepo != "" &&
		!vcs.SameRepo(build.KernelRepo, mgrConfig.RestrictedTestingRepo) {
		return fmt.Errorf("%w: %s", ErrClientBadRequest, mgrConfig.RestrictedTestingReason)
	}
	if build.KernelConfig == 0 {
		return fmt.Errorf("%w: manager %q has no kernel config", ErrClientBadRequest, manager)
	}
	// Serialize concurrent submissions per namespace so parallel bursts cannot bypass quota checks.
	unlock, err := acquireStandaloneCReproLock(ctx, ns)
	if err != nil {
		return err
	}
	defer unlock()
	if err := checkStandaloneCReproQuota(ctx, ns, user, now); err != nil {
		return err
	}
	reproCID, err := putText(ctx, ns, textReproC, reproC)
	if err != nil {
		return err
	}
	job := &Job{
		Type:            JobTestPatch,
		Namespace:       ns,
		Manager:         manager,
		User:            user,
		Created:         now,
		CandidateReproC: reproCID,
		KernelRepo:      build.KernelRepo,
		KernelBranch:    cmp.Or(build.KernelBranch, build.KernelCommit),
		KernelConfig:    build.KernelConfig,
		Reported:        true,
		Standalone:      true,
	}
	if _, err := db.Put(ctx, db.NewIncompleteKey(ctx, "Job", nil), job); err != nil {
		if delErr := db.Delete(ctx, db.NewKey(ctx, textReproC, "", reproCID, nil)); delErr != nil {
			log.Errorf(ctx, "failed to delete reproC after job put error: %v", delErr)
		}
		return fmt.Errorf("failed to put job: %w", err)
	}
	log.Infof(ctx, "standalone c_repro job queued: ns=%v manager=%v user=%v", ns, manager, user)
	return nil
}

func cancelStandaloneCReproJob(ctx context.Context, ns, encodedKey, userEmail string, isAdmin bool) error {
	if encodedKey == "" {
		return fmt.Errorf("%w: key is required", ErrClientBadRequest)
	}
	jobKey, err := db.DecodeKey(encodedKey)
	if err != nil {
		return fmt.Errorf("%w: invalid job key: %w", ErrClientBadRequest, err)
	}
	if jobKey.Kind() != "Job" || jobKey.Parent() != nil {
		return fmt.Errorf("%w: %v is not a standalone C reproducer job key", ErrClientBadRequest, jobKey)
	}
	now := timeNow(ctx)
	tx := func(ctx context.Context) error {
		job := new(Job)
		if err := db.Get(ctx, jobKey, job); err != nil {
			if errors.Is(err, db.ErrNoSuchEntity) {
				return fmt.Errorf("%w: job not found", ErrClientNotFound)
			}
			return fmt.Errorf("failed to get job: %w", err)
		}
		if !job.Standalone || job.Namespace != ns {
			return fmt.Errorf("%w: %v is not a standalone C reproducer job in namespace %q",
				ErrClientBadRequest, jobKey, ns)
		}
		if !isAdmin && job.User != userEmail {
			return fmt.Errorf("%w: only the submitter or an admin can cancel this job", ErrClientForbidden)
		}
		if !job.Finished.IsZero() {
			return fmt.Errorf("%w: job is already finished", ErrClientBadRequest)
		}
		errID, err := putText(ctx, ns, textError, fmt.Appendf(nil, "cancelled by %s", userEmail))
		if err != nil {
			return fmt.Errorf("failed to save cancellation reason: %w", err)
		}
		if job.LastStarted.IsZero() {
			job.LastStarted = now
		}
		job.Finished = now
		job.IsRunning = false
		job.Error = errID
		if _, err := db.Put(ctx, jobKey, job); err != nil {
			return fmt.Errorf("failed to put job: %w", err)
		}
		return nil
	}
	if err := runInTransaction(ctx, tx, &db.TransactionOptions{XG: true}); err != nil {
		return err
	}
	log.Infof(ctx, "standalone c_repro job cancelled: ns=%v key=%v user=%v", ns, encodedKey, userEmail)
	return nil
}

func loadStandaloneCReproJobs(ctx context.Context, ns, userEmail string, isAdmin bool,
	csrfToken string) ([]*uiJob, error) {
	var jobs []*Job
	keys, err := db.NewQuery("Job").
		Filter("Namespace=", ns).
		Filter("Standalone=", true).
		Order("-Created").
		Limit(50).
		GetAll(ctx, &jobs)
	if err != nil {
		return nil, err
	}
	uiJobs := getUIJobs(ctx, keys, jobs)
	for i, job := range jobs {
		if job.Finished.IsZero() && (isAdmin || job.User == userEmail) {
			uiJobs[i].CancelJobKey = keys[i].Encode()
			uiJobs[i].CSRFToken = csrfToken
		}
	}
	return uiJobs, nil
}
