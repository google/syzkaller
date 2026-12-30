// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/spanner"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
	"github.com/google/syzkaller/syz-cluster/pkg/blob"
	"github.com/google/syzkaller/syz-cluster/pkg/db"
	"github.com/google/uuid"
)

type FindingService struct {
	findingRepo     *db.FindingRepository
	sessionTestRepo *db.SessionTestRepository
	buildRepo       *db.BuildRepository
	urls            *api.URLGenerator
	blobStorage     blob.Storage
	seriesRepo      *db.SeriesRepository
	sessionRepo     *db.SessionRepository
}

func NewFindingService(env *app.AppEnvironment) *FindingService {
	return &FindingService{
		findingRepo:     db.NewFindingRepository(env.Spanner),
		blobStorage:     env.BlobStorage,
		urls:            env.URLs,
		buildRepo:       db.NewBuildRepository(env.Spanner),
		sessionTestRepo: db.NewSessionTestRepository(env.Spanner),
		seriesRepo:      db.NewSeriesRepository(env.Spanner),
		sessionRepo:     db.NewSessionRepository(env.Spanner),
	}
}

func (s *FindingService) Save(ctx context.Context, req *api.RawFinding) error {
	return s.findingRepo.Store(ctx, &db.FindingID{
		SessionID: req.SessionID,
		TestName:  req.TestName,
		Title:     req.Title,
	}, func(session *db.Session, old *db.Finding) (*db.Finding, error) {
		if !session.FinishedAt.IsNull() {
			// We may have already sent a report, so the findings must stay as they are.
			return nil, fmt.Errorf("session is already finished")
		}
		if old != nil && (old.CReproURI != "" || len(req.CRepro) == 0) {
			// The existing finding already has a C reproducer, no reason to update.
			return nil, nil
		}
		finding := &db.Finding{
			ID:            uuid.NewString(),
			SessionID:     req.SessionID,
			TestName:      req.TestName,
			Title:         req.Title,
			CreatedAt:     spanner.NullTime{Time: time.Now(), Valid: true},
			ConfirmedByAI: spanner.NullBool{Bool: req.ConfirmedByAI, Valid: req.ConfirmedByAI},
			SkipReport:    spanner.NullBool{Bool: req.SkipReport, Valid: req.SkipReport},
		}
		// TODO: if it's not actually added, these blobs will be orphaned.
		err := s.saveAssets(finding, req)
		if err != nil {
			return nil, err
		}
		return finding, nil
	})
}

func (s *FindingService) saveAssets(finding *db.Finding, req *api.RawFinding) error {
	type saveAsset struct {
		saveTo *string
		value  []byte
		name   string
	}
	for _, asset := range []saveAsset{
		{&finding.LogURI, req.Log, "log"},
		{&finding.ReportURI, req.Report, "report"},
		{&finding.SyzReproURI, req.SyzRepro, "syz_repro"},
		{&finding.SyzReproOptsURI, req.SyzReproOpts, "syz_repro_opts"},
		{&finding.CReproURI, req.CRepro, "c_repro"},
		{&finding.TriageTrajectoryURI.StringVal, req.TriageTrajectory, "triage_trajectory"},
	} {
		if len(asset.value) == 0 {
			continue
		}
		var err error
		*asset.saveTo, err = s.blobStorage.Write(bytes.NewReader(asset.value), "Finding", finding.ID, asset.name)
		if err != nil {
			return fmt.Errorf("failed to save %s: %w", asset.name, err)
		}
	}
	finding.TriageTrajectoryURI.Valid = finding.TriageTrajectoryURI.StringVal != ""
	return nil
}

func (s *FindingService) InvalidateSession(ctx context.Context, sessionID string) error {
	findings, err := s.findingRepo.ListForSession(ctx, sessionID, 0)
	if err != nil {
		return err
	}
	for _, finding := range findings {
		err := s.findingRepo.Update(ctx, finding.ID, func(finding *db.Finding) error {
			finding.SetInvalidatedAt(time.Now())
			return nil
		})
		if err != nil {
			return fmt.Errorf("failed to update finding %s: %w", finding.ID, err)
		}
	}
	return nil
}

func (s *FindingService) List(ctx context.Context, sessionID string, limit int) ([]*api.Finding, error) {
	list, err := s.findingRepo.ListForSession(ctx, sessionID, db.NoLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to query the list: %w", err)
	}
	list = slices.DeleteFunc(list, func(f *db.Finding) bool { return f.SkipReport.Bool })
	list = deduplicateFindings(list)
	if limit != db.NoLimit && len(list) > limit {
		list = list[:limit]
	}
	tests, err := s.sessionTestRepo.BySession(ctx, sessionID)
	if err != nil {
		return nil, fmt.Errorf("failed to query session tests: %w", err)
	}
	testPerName := map[string]*db.FullSessionTest{}
	for _, test := range tests {
		testPerName[test.TestName] = test
	}
	var ret []*api.Finding
	for _, item := range list {
		finding := &api.Finding{
			Title:         item.Title,
			LogURL:        s.urls.FindingLog(item.ID),
			ConfirmedByAI: item.ConfirmedByAI.Bool,
		}
		if item.SyzReproURI != "" {
			finding.LinkSyzRepro = s.urls.FindingSyzRepro(item.ID)
		}
		if item.CReproURI != "" {
			finding.LinkCRepro = s.urls.FindingCRepro(item.ID)
		}
		if item.TriageTrajectoryURI.StringVal != "" {
			finding.LinkTriageTrajectory = s.urls.FindingTriageTrajectory(item.ID)
		}
		if !item.InvalidatedAt.IsNull() {
			finding.Invalidated = true
		}
		build := testPerName[item.TestName].PatchedBuild
		if build != nil {
			finding.Build = makeBuildInfo(s.urls, build)
		}
		bytes, err := blob.ReadAllBytes(s.blobStorage, item.ReportURI)
		if err != nil {
			return nil, fmt.Errorf("failed to read the report: %w", err)
		}
		finding.Report = string(bytes)
		ret = append(ret, finding)
	}
	return ret, nil
}

func (s *FindingService) ListPreviousFindings(ctx context.Context, req *api.ListPreviousFindingsReq) ([]string, error) {
	series, err := s.seriesRepo.GetByID(ctx, req.SeriesID)
	if err != nil {
		return nil, fmt.Errorf("failed to get series: %w", err)
	}
	if series == nil {
		return nil, fmt.Errorf("series not found: %w", db.ErrEntityNotFound)
	}
	previousVersions, err := s.seriesRepo.ListPreviousVersions(ctx, series)
	if err != nil {
		return nil, fmt.Errorf("failed to list previous versions: %w", err)
	}
	var ret []string
	var allFindings []*db.Finding
	for _, ver := range previousVersions {
		sessions, err := s.sessionRepo.ListForSeries(ctx, ver)
		if err != nil {
			return nil, fmt.Errorf("failed to list sessions for series %s: %w", ver.ID, err)
		}
		if len(sessions) == 0 {
			continue
		}
		// For now let's only consider the latest session.
		sessionID := sessions[0].ID
		matches, err := s.matchesPrevFindingsReq(ctx, sessionID, req)
		if err != nil {
			return nil, err
		}
		if !matches {
			continue
		}

		findings, err := s.findingRepo.ListForSession(ctx, sessionID, 0)
		if err != nil {
			return nil, fmt.Errorf("failed to list findings for session %s: %w", sessionID, err)
		}
		for _, finding := range findings {
			if !finding.InvalidatedAt.IsNull() {
				continue
			}
			if finding.CReproURI == "" && finding.SyzReproURI == "" {
				continue
			}
			allFindings = append(allFindings, finding)
		}
	}
	allFindings = deduplicateFindings(allFindings)
	for _, f := range allFindings {
		ret = append(ret, f.ID)
	}
	return ret, nil
}

var ErrFindingNotFound = fmt.Errorf("finding not found")

func (s *FindingService) Get(ctx context.Context, id string) (*api.RawFinding, error) {
	finding, err := s.findingRepo.GetByID(ctx, id)
	if errors.Is(err, db.ErrEntityNotFound) {
		return nil, ErrFindingNotFound
	} else if err != nil {
		return nil, fmt.Errorf("failed to get finding: %w", err)
	}
	if finding == nil {
		return nil, ErrFindingNotFound
	}
	ret := &api.RawFinding{
		Title:     finding.Title,
		SessionID: finding.SessionID,
		TestName:  finding.TestName,
	}
	if finding.CReproURI != "" {
		ret.CRepro, err = blob.ReadAllBytes(s.blobStorage, finding.CReproURI)
		if err != nil {
			return nil, fmt.Errorf("failed to read c repro: %w", err)
		}
	}
	if finding.SyzReproURI != "" {
		ret.SyzRepro, err = blob.ReadAllBytes(s.blobStorage, finding.SyzReproURI)
		if err != nil {
			return nil, fmt.Errorf("failed to read syz repro: %w", err)
		}
	}
	if finding.SyzReproOptsURI != "" {
		ret.SyzReproOpts, err = blob.ReadAllBytes(s.blobStorage, finding.SyzReproOptsURI)
		if err != nil {
			return nil, fmt.Errorf("failed to read syz repro opts: %w", err)
		}
	}
	return ret, nil
}

func (s *FindingService) matchesPrevFindingsReq(
	ctx context.Context, sessionID string, req *api.ListPreviousFindingsReq) (bool, error) {
	if req.Arch == "" && req.Config == "" {
		return true, nil
	}
	tests, err := s.sessionTestRepo.BySession(ctx, sessionID)
	if err != nil {
		return false, fmt.Errorf("failed to get session tests: %w", err)
	}
	if len(tests) == 0 {
		return false, nil
	}
	// It's enough to check one test.
	buildID := tests[0].AnyBuildID()
	if buildID == "" {
		return false, nil
	}
	build, err := s.buildRepo.GetByID(ctx, buildID)
	if err != nil {
		return false, fmt.Errorf("failed to get build %s: %w", buildID, err)
	}
	if req.Arch != "" && build.Arch != req.Arch {
		return false, nil
	}
	if req.Config != "" && build.ConfigName != req.Config {
		return false, nil
	}
	return true, nil
}

func deduplicateFindings(findings []*db.Finding) []*db.Finding {
	grouped := make(map[string][]*db.Finding)
	for _, f := range findings {
		grouped[f.Title] = append(grouped[f.Title], f)
	}

	var ret []*db.Finding
	for _, group := range grouped {
		best := group[0]
		for _, f := range group[1:] {
			if isBetterFinding(f, best) {
				best = f
			}
		}
		ret = append(ret, best)
	}
	// Ensure the result is deterministic.
	slices.SortFunc(ret, func(a, b *db.Finding) int {
		return strings.Compare(a.Title, b.Title)
	})
	return ret
}

func isBetterFinding(newF, oldF *db.Finding) bool {
	// 1. Prefer C repro.
	if newF.CReproURI != "" && oldF.CReproURI == "" {
		return true
	}
	if newF.CReproURI == "" && oldF.CReproURI != "" {
		return false
	}
	// 2. Prefer Syz repro.
	if newF.SyzReproURI != "" && oldF.SyzReproURI == "" {
		return true
	}
	if newF.SyzReproURI == "" && oldF.SyzReproURI != "" {
		return false
	}
	// 3. First reporterd come first.
	if newF.CreatedAt.Valid != oldF.CreatedAt.Valid {
		return newF.CreatedAt.Valid
	}
	if newF.CreatedAt.Valid {
		return newF.CreatedAt.Time.Before(oldF.CreatedAt.Time)
	}
	return newF.ID < oldF.ID
}
