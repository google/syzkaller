// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/google/syzkaller/pkg/vcs"
	db "google.golang.org/appengine/v2/datastore"
	"google.golang.org/appengine/v2/log"
)

const maxStandaloneCReproSize = 512 << 10 // 512 KiB, well below putText's 1000 KiB compressed limit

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
	if r.Method == http.MethodPost {
		user := currentUser(ctx)
		if user == nil {
			return ErrAccess
		}
		err := addStandaloneCReproJob(ctx, hdr.Namespace, r.PostFormValue("manager"), user.Email,
			r.PostFormValue("repro_c"))
		if err != nil {
			return err
		}
		return &ErrRedirect{fmt.Errorf("/%v/c_repro?queued=1", hdr.Namespace)}
	}
	if r.URL.Query().Get("queued") == "1" {
		hdr.Message = "C reproducer test job queued."
	}
	managers, err := CachedManagerList(ctx, hdr.Namespace)
	if err != nil {
		return err
	}
	slices.Sort(managers)
	jobs, err := loadStandaloneCReproJobs(ctx, hdr.Namespace)
	if err != nil {
		return err
	}
	return serveTemplate(w, "c_repro.html", &uiCReproPage{
		Header:   hdr,
		Managers: managers,
		Jobs:     &uiJobList{Title: "Recent C reproducer submissions:", Jobs: jobs},
	})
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
	build, err := lastManagerBuild(ctx, ns, manager)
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
	reproCID, err := putText(ctx, ns, textReproC, reproC)
	if err != nil {
		return err
	}
	job := &Job{
		Type:            JobTestPatch,
		Namespace:       ns,
		Manager:         manager,
		User:            user,
		Created:         timeNow(ctx),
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

func loadStandaloneCReproJobs(ctx context.Context, ns string) ([]*uiJob, error) {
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
	return getUIJobs(ctx, keys, jobs), nil
}
