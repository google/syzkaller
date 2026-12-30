// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package reporter

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/syz-cluster/pkg/app"
	"github.com/google/syzkaller/syz-cluster/pkg/db"
)

const (
	// The frequency of checking for new results to report.
	generateReportsPeriod = time.Minute
	// How many result to check at each loop iteration.
	generateReportsLimit = 5
	// Consider only recently finished sessions.
	// It helps optimize DB queries + older sessions are not relevant anyway.
	relevantReportAge = time.Hour * 24 * 3
)

type ReportGenerator struct {
	sessionRepo *db.SessionRepository
	reportRepo  *db.ReportRepository
	jobRepo     *db.JobRepository
	findingRepo *db.FindingRepository
	// See EmailConfig.AutoReportDailyLimit.
	autoReportDailyLimit int
}

func NewGenerator(env *app.AppEnvironment) *ReportGenerator {
	rg := &ReportGenerator{
		sessionRepo: db.NewSessionRepository(env.Spanner),
		reportRepo:  db.NewReportRepository(env.Spanner),
		jobRepo:     db.NewJobRepository(env.Spanner),
		findingRepo: db.NewFindingRepository(env.Spanner),
	}
	if env.Config.EmailReporting != nil {
		rg.autoReportDailyLimit = env.Config.EmailReporting.AutoReportDailyLimit
	}
	return rg
}

func (rg *ReportGenerator) Loop(ctx context.Context) {
	for {
		err := rg.Process(ctx, generateReportsLimit)
		if err != nil {
			app.Errorf("failed to process reports: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(generateReportsPeriod):
		}
	}
}

func (rg *ReportGenerator) Process(ctx context.Context, limit int) error {
	list, err := rg.sessionRepo.MissingReportList(ctx,
		time.Now().Add(-relevantReportAge), limit)
	if err != nil {
		return fmt.Errorf("failed to query sessions: %w", err)
	}
	for _, session := range list {
		report := &db.SessionReport{
			SessionID:  session.ID,
			Moderation: true,
			Reporter:   api.LKMLReporter,
		}
		if session.JobID.Valid {
			job, err := rg.jobRepo.GetByID(ctx, session.JobID.StringVal)
			if err != nil {
				return fmt.Errorf("failed to query job: %w", err)
			}
			report.Moderation = false
			report.Reporter = job.Reporter
		} else if session.Direct.Valid && session.Direct.Bool {
			report.Moderation = false
		} else {
			autoReport, err := rg.shouldAutoReport(ctx, session, report.Reporter)
			if err != nil {
				return fmt.Errorf("failed to check auto-report eligibility: %w", err)
			}
			report.Moderation = !autoReport
		}
		err := rg.reportRepo.Insert(ctx, report)
		if err != nil {
			return fmt.Errorf("failed to insert the report: %w", err)
		}
	}
	return nil
}

// shouldAutoReport tells whether the session's findings may be reported without moderation.
func (rg *ReportGenerator) shouldAutoReport(ctx context.Context, session *db.Session, reporter string) (bool, error) {
	if rg.autoReportDailyLimit <= 0 {
		return false, nil
	}
	findings, err := rg.findingRepo.ListForSession(ctx, session.ID, db.NoLimit)
	if err != nil {
		return false, fmt.Errorf("failed to query findings: %w", err)
	}
	findings = slices.DeleteFunc(findings, func(f *db.Finding) bool { return f.SkipReport.Bool })
	unconfirmed := slices.ContainsFunc(findings, func(f *db.Finding) bool { return !f.ConfirmedByAI.Bool })
	if len(findings) == 0 || unconfirmed {
		return false, nil
	}
	count, err := rg.reportRepo.CountRecentUpstream(ctx, reporter, time.Now().Add(-24*time.Hour))
	if err != nil {
		return false, fmt.Errorf("failed to count recent reports: %w", err)
	}
	return count < rg.autoReportDailyLimit, nil
}
