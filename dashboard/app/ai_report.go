// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"slices"
	"strings"

	"cloud.google.com/go/spanner"
	"github.com/google/syzkaller/dashboard/app/aidb"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/vcs"
	"google.golang.org/appengine/v2/log"
)

const SourceWebUI = "web ui"

func apiAIReportCommand(ctx context.Context, req *dashapi.SendExternalCommandReq) (any, error) {
	var handler func(context.Context, *dashapi.SendExternalCommandReq) (*dashapi.SendExternalCommandResp, error)
	var allowOwnEmail bool
	switch {
	case req.Upstream != nil:
		handler = handleUpstreamCommand
	case req.Reject != nil:
		handler = handleRejectCommand
	case req.Unreject != nil:
		handler = handleUnrejectCommand
	case req.Hold != nil || req.Unhold != nil:
		handler = handleHoldCommand
	case req.Comment != nil:
		handler = handleCommentCommand
		allowOwnEmail = true
	default:
		return nil, fmt.Errorf("unknown command")
	}
	if req.OwnEmail && !allowOwnEmail {
		return nil, fmt.Errorf("%w: commands from own email are not allowed", ErrClientBadRequest)
	}

	if req.Source != "" && req.MessageExtID != "" {
		processed, err := aidb.IsCommandProcessed(ctx, string(req.Source), req.MessageExtID)
		if err != nil {
			return nil, err
		}
		if processed {
			return &dashapi.SendExternalCommandResp{}, nil // Idempotent no-op.
		}
	}

	resp, err := handler(ctx, req)

	if err != nil {
		if errors.Is(err, dashapi.ErrReportNotFound) {
			return &dashapi.SendExternalCommandResp{Error: dashapi.ErrReportNotFound.Error()}, nil
		}
		return nil, err
	}
	return resp, nil
}

func handleUpstreamCommand(ctx context.Context, req *dashapi.SendExternalCommandReq,
) (*dashapi.SendExternalCommandResp, error) {
	reporting, job, err := lookupJobByExtReq(ctx, req)
	if err != nil {
		return nil, err
	}

	err = processUpstreamSubcommand(ctx, job, reporting, req)
	if err != nil {
		return handleCommandError(ctx, job, reporting, req, aidb.ActionApprove, err)
	}

	return &dashapi.SendExternalCommandResp{}, nil
}

func checkActionAuthorized(ctx context.Context, job *aidb.Job, req *dashapi.SendExternalCommandReq) error {
	nsCfg := getNsConfig(ctx, job.Namespace)
	if nsCfg.AI == nil || len(nsCfg.AI.AllowedCommandAuthors) == 0 {
		return nil
	}

	// Verify the request came through an authenticated channel (DKIM must be OK).
	if !req.DKIM {
		return &aidb.ErrNotAuthorized{
			Reason: "Command ignored: sender identity could not be verified (DKIM failed or missing).",
		}
	}

	author := email.CanonicalEmail(req.Author)
	for _, allowed := range nsCfg.AI.AllowedCommandAuthors {
		allowed = strings.ToLower(allowed)
		if allowed == author || strings.HasSuffix(author, "@"+allowed) {
			return nil
		}
	}
	return &aidb.ErrNotAuthorized{
		Reason: "You are not authorized to send this command. Please contact the system administrators.",
	}
}

func filterOwnEmails(ctx context.Context, emails []string) []string {
	own := make(map[string]bool)
	for _, addr := range ownEmails(ctx) {
		own[email.CanonicalEmail(addr)] = true
	}
	// Use CanonicalEmail so syzbot+<extid>@... addresses are also matched.
	res := slices.DeleteFunc(slices.Clone(emails), func(addr string) bool {
		return own[email.CanonicalEmail(addr)]
	})
	if len(res) == 0 {
		return nil
	}
	return res
}

func filterStageEmails(nsCfg *Config, emails []string) []string {
	if nsCfg == nil || nsCfg.AI == nil {
		return emails
	}
	var stageEmails []string
	for _, stage := range nsCfg.AI.Stages {
		if stage.MailingList != "" {
			stageEmails = append(stageEmails, stage.MailingList)
		}
	}
	return email.SubtractEmails(emails, stageEmails)
}

func processUpstreamSubcommand(ctx context.Context, job *aidb.Job,
	currentReporting *aidb.JobReporting, req *dashapi.SendExternalCommandReq) error {
	if err := checkActionAuthorized(ctx, job, req); err != nil {
		return err
	}
	if err := checkJobUpstreamable(job); err != nil {
		return err
	}
	// checkJobUpstreamable only catches reply-only jobs; guard against a command
	// targeting a reply reporting on a job that also produced a patch, just in case.
	if currentReporting != nil && currentReporting.InReplyTo != "" {
		return &aidb.ErrCannotUpstream{Reason: "Cannot upstream a comment reply."}
	}

	upstreamedBy := email.FormatAddress(req.AuthorName, req.Author)

	nsCfg := getNsConfig(ctx, job.Namespace)
	if nsCfg.AI == nil || len(nsCfg.AI.Stages) == 0 {
		return aidb.UpstreamReportCommand(ctx, aidb.UpstreamReportArgs{
			Job:           job,
			CommandSource: string(req.Source),
			CommandExtID:  req.MessageExtID,
			User:          req.Author,
		})
	}

	currentStage := ""
	if currentReporting != nil {
		currentStage = currentReporting.Stage
	}

	nextStageCfg, err := determineNextStage(ctx, nsCfg.AI, job, currentStage)
	if err != nil {
		return err
	}
	nextStage := nextStageCfg.Name

	var extraCcList, addedCcList, removedCcList []string
	if currentReporting != nil {
		extraCcList = currentReporting.ExtraCcList
		addedCcList = currentReporting.AddedCcList
		removedCcList = currentReporting.RemovedCcList
	}
	extraCcList = email.MergeEmailLists(extraCcList, req.Cc)
	extraCcList = filterOwnEmails(ctx, extraCcList)
	extraCcList = filterStageEmails(nsCfg, extraCcList)

	return aidb.UpstreamReportCommand(ctx, aidb.UpstreamReportArgs{
		Job: job,
		Reporting: &aidb.JobReporting{
			Stage:         nextStage,
			Source:        nextStageCfg.ServingIntegration,
			UpstreamedAt:  spanner.NullTime{Time: aidb.TimeNow(ctx), Valid: true},
			UpstreamedBy:  spanner.NullString{StringVal: upstreamedBy, Valid: upstreamedBy != ""},
			Version:       spanner.NullInt64{Int64: 1, Valid: true},
			ExtraCcList:   extraCcList,
			AddedCcList:   addedCcList,
			RemovedCcList: removedCcList,
		},
		NoParallel:    nextStageCfg.NoParallelReports,
		CommandSource: string(req.Source),
		CommandExtID:  req.MessageExtID,
		User:          req.Author,
		Reason:        "",
	})
}

func aiJobUsesReportingStages(ctx context.Context, job *aidb.Job) bool {
	nsCfg := getNsConfig(ctx, job.Namespace)
	if nsCfg.AI == nil || len(nsCfg.AI.Stages) == 0 {
		return false
	}
	return job.Type == ai.WorkflowPatching || job.Type == ai.WorkflowPatchIteration
}

func checkJobUpstreamable(job *aidb.Job) error {
	if job.Type != ai.WorkflowPatching && job.Type != ai.WorkflowPatchIteration {
		return &aidb.ErrCannotUpstream{Reason: fmt.Sprintf("cannot upstream job of type %v", job.Type)}
	}
	// Prevent upstreaming if the job didn't actually produce a patch (e.g. reply-only iteration).
	if job.Results.Valid {
		if res, ok := job.Results.Value.(map[string]any); ok {
			diff, _ := res["PatchDiff"].(string)
			if diff == "" {
				return &aidb.ErrCannotUpstream{Reason: "Cannot upstream a job that did not produce a patch."}
			}
		}
	}
	return nil
}

func determineNextStage(ctx context.Context, cfg *AIConfig, job *aidb.Job,
	currentStage string) (*AIPatchStageConfig, error) {
	reportings, err := aidb.LoadJobReportings(ctx, job.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to load job reportings: %w", err)
	}
	reported := make(map[string]bool)
	for _, r := range reportings {
		reported[r.Stage] = true
	}
	currentIndex := -1
	if currentStage != "" {
		currentIndex = cfg.StageIndexByName(currentStage)
		if currentIndex == -1 {
			return nil, &aidb.ErrCannotUpstream{Reason: fmt.Sprintf("current stage %s not found in config", currentStage)}
		}
	}

	// Check if any stage after currentStage has already been reported.
	for i := currentIndex + 1; i < len(cfg.Stages); i++ {
		if reported[cfg.Stages[i].Name] {
			return nil, &aidb.ErrCannotUpstream{
				Reason: fmt.Sprintf("cannot proceed to next stage, a later stage %s was already reported", cfg.Stages[i].Name),
			}
		}
	}

	if currentIndex+1 >= len(cfg.Stages) {
		return nil, &aidb.ErrCannotUpstream{Reason: "no valid next stage found, all stages reported"}
	}

	return &cfg.Stages[currentIndex+1], nil
}

func handleRejectCommand(ctx context.Context,
	req *dashapi.SendExternalCommandReq) (*dashapi.SendExternalCommandResp, error) {
	reporting, job, err := lookupJobByExtReq(ctx, req)
	if err != nil {
		return nil, err
	}

	reason := ""
	if req.Reject != nil {
		reason = req.Reject.Reason
	}

	err = checkActionAuthorized(ctx, job, req)
	if err == nil {
		err = aidb.RejectReportCommand(ctx, aidb.RejectReportArgs{
			Job:           job,
			ReportingID:   reporting.ID,
			CommandSource: string(req.Source),
			CommandExtID:  req.MessageExtID,
			User:          req.Author,
			Reason:        reason,
		})
	}
	if err != nil {
		return handleCommandError(ctx, job, reporting, req, aidb.ActionReject, err)
	}

	return &dashapi.SendExternalCommandResp{}, nil
}

func apiAIPollReport(ctx context.Context, req *dashapi.PollExternalReportReq) (any, error) {
	reportings, err := aidb.LoadPendingJobReportingBySource(ctx, string(req.Source))
	if err != nil {
		return nil, fmt.Errorf("failed to load pending reportings: %w", err)
	}
	for _, r := range reportings {
		job, err := aidb.LoadJob(ctx, r.JobID)
		if err != nil {
			return nil, fmt.Errorf("failed to load job %v: %w", r.JobID, err)
		}
		nsCfg := getNsConfig(ctx, job.Namespace)
		if nsCfg.AI == nil {
			log.Errorf(ctx, "ai is disabled for namespace %s, yet job %v has reportings", job.Namespace, job.ID)
			continue
		}
		idx := nsCfg.AI.StageIndexByName(r.Stage)
		if idx == -1 {
			// TODO: this could only happen if the config changed between the reporting creation
			// and now. In this case, we should probably just delete / reject this reporting.
			log.Errorf(ctx, "ai job reporting stage %s not found in config (id %v)", r.Stage, r.ID)
			continue
		}
		stageCfg := &nsCfg.AI.Stages[idx]
		bug, canReport := bugForAIPatch(ctx, job)
		if !canReport {
			continue
		}
		if job.Type != ai.WorkflowPatching && job.Type != ai.WorkflowPatchIteration {
			log.Errorf(ctx, "unsupported job type for external reporting: %s (job %v)", job.Type, job.ID)
			return nil, fmt.Errorf("unsupported job type: %s", job.Type)
		}

		version := 1
		if r.Version.Valid {
			version = int(r.Version.Int64)
		}

		result := &dashapi.ReportPollResult{
			ID: r.ID,
		}

		var authors []string
		if r.UpstreamedBy.Valid && r.UpstreamedBy.StringVal != "" {
			authors = append(authors, r.UpstreamedBy.StringVal)
		}

		switch job.Type {
		case ai.WorkflowPatching:
			res, err := castJobResults[ai.PatchingOutputs](job)
			if err != nil {
				return nil, fmt.Errorf("failed to cast job results: %w", err)
			}
			result.Patch, err = makeNewReportResult(ctx, job, r, &res, version, authors)
			if err != nil {
				return nil, err
			}
		case ai.WorkflowPatchIteration:
			err = populateIterationReportResult(ctx, job, r, version, stageCfg.ReplyToComments, result, authors)
			if err != nil {
				return nil, err
			}
		}

		if result.Patch != nil {
			var links []string
			var closes []string
			if bug != nil {
				link, reporter := bugInfoForPatch(ctx, bug)
				closes = append(closes, link)
				if reporter != "" && !email.ContainsEmail(result.Patch.ReportedBy, reporter) {
					result.Patch.ReportedBy = append([]string{reporter}, result.Patch.ReportedBy...)
				}
			}
			links = append(links, fmt.Sprintf("%s/ai_job?id=%s", appURL(ctx), job.ID))
			result.Patch.Links = links
			result.Patch.Closes = closes
		}

		result.To = []string{stageCfg.MailingList}
		if stageCfg.MergePatchCc {
			if result.Patch != nil {
				result.To = append(result.To, result.Patch.To...)
				result.Cc = append(result.Cc, result.Patch.Cc...)
			} else {
				result.Cc = append(result.Cc, r.AddedCcList...)
			}
		}

		result.Cc = append(result.Cc, email.SubtractEmails(r.ExtraCcList, result.Cc)...)
		// Reviewers may have asked to drop some of the people who joined the discussion.
		result.Cc = email.SubtractEmails(result.Cc, r.RemovedCcList)
		result.Cc = email.SubtractEmails(unique(result.Cc), result.To)

		result.CanUpstream = idx < len(nsCfg.AI.Stages)-1
		if result.Patch == nil {
			result.CanUpstream = false
		}
		result.AddressComments = stageCfg.AddressComments

		return &dashapi.PollExternalReportResp{
			Result: result,
		}, nil
	}
	return &dashapi.PollExternalReportResp{}, nil
}

// aiPatchesPublished says whether AI-generated patches of the namespace leave the dashboard:
// they are reported to the AI reporting stages (all of them are public for now) or uploaded to gerrit.
func aiPatchesPublished(cfg *AIConfig) bool {
	return cfg != nil && (len(cfg.Stages) != 0 || cfg.UploadPatchesToGerrit)
}

// isPublic says whether the bug is visible to everybody.
func (bug *Bug) isPublic(ctx context.Context) bool {
	return bug.reportingAccessLevel(ctx) == AccessPublic
}

// canPatchBug says whether AI patching jobs may be created for the bug.
// Published AI patches would disclose the bug, so they are only possible for public bugs.
func canPatchBug(ctx context.Context, bug *Bug) bool {
	return bug.isPublic(ctx) || !aiPatchesPublished(getNsConfig(ctx, bug.Namespace).AI)
}

// bugForAIPatch returns the bug of the job (nil if the job is not associated with a bug) and says
// whether the patches of the job may be published. Patching jobs are not created for the bugs
// whose patches may not be published (see canPatchBug), so this is only the last line of defense.
func bugForAIPatch(ctx context.Context, job *aidb.Job) (*Bug, bool) {
	if !job.BugID.Valid {
		return nil, true
	}
	bug, err := loadBug(ctx, job.BugID.StringVal)
	if err != nil {
		log.Errorf(ctx, "failed to load the bug of AI job %v: %v", job.ID, err)
		return nil, false
	}
	if !bug.isPublic(ctx) {
		log.Errorf(ctx, "AI job %v: refusing to publish a patch for non-public bug %v", job.ID, job.BugID.StringVal)
		return nil, false
	}
	return bug, true
}

func makeNewReportResult(ctx context.Context, job *aidb.Job, reporting *aidb.JobReporting,
	res *ai.PatchingOutputs, version int, authors []string) (*dashapi.NewReportResult, error) {
	if res.PatchDescription == "" {
		return nil, fmt.Errorf("patch generation result can't be empty")
	}

	subject, body, _ := strings.Cut(res.PatchDescription, "\n")
	subject = strings.TrimSpace(subject)
	body = strings.Trim(body, "\n\r")

	if subject == "" {
		return nil, fmt.Errorf("title line can't be empty")
	}

	trajectory, err := aidb.LoadTrajectory(ctx, job.ID)
	if err != nil {
		return nil, err
	}
	models := mainModels(trajectory)
	var to, cc []string
	var gitAuthors []string
	var seen []string
	for _, a := range authors {
		// Email recipients ('To'/'Cc') must adhere to RFC 5322 (quoting special characters like commas).
		to = append(to, a)
		seen = append(seen, a)
		// Git patch metadata ('Authors') must be unquoted (e.g. for in-body 'From:' and 'Signed-off-by:').
		gitAuthors = append(gitAuthors, vcs.FormatGitAuthor(a))
	}

	for _, rec := range reporting.CurrentRecipients(res.Recipients) {
		if email.ContainsEmail(seen, rec.Email) {
			continue
		}
		seen = append(seen, rec.Email)

		addr := mail.Address{Name: rec.Name, Address: rec.Email}
		if rec.To {
			to = append(to, addr.String())
		} else {
			cc = append(cc, addr.String())
		}
	}

	return &dashapi.NewReportResult{
		Subject:     subject,
		Body:        body,
		GitDiff:     res.PatchDiff,
		BaseCommit:  res.KernelCommit,
		BaseTree:    res.KernelRepo,
		Version:     version,
		To:          to,
		Cc:          cc,
		Tools:       models,
		Authors:     gitAuthors,
		Fixes:       res.Fixes,
		ReviewedBy:  res.ReviewedBy,
		AckedBy:     res.AckedBy,
		TestedBy:    res.TestedBy,
		ReportedBy:  res.ReportedBy,
		SuggestedBy: res.SuggestedBy,
	}, nil
}

// mainModels returns the (at most 2) models that generated most of the output.
func mainModels(trajectory []*aidb.TrajectorySpan) []string {
	const maxModels = 2
	tokens := make(map[string]int64)
	for _, span := range trajectory {
		// We only collect models from "llm" type spans because they represent the actual
		// successful executions of the model. "agent" type spans represent the agent
		// configuration and contain the full model pool (including models that might have failed).
		if span.Type == "llm" && span.Model != "" {
			tokens[span.Model] += span.OutputTokens.Int64 + span.OutputThoughtsTokens.Int64
		}
	}
	models := slices.SortedFunc(maps.Keys(tokens), func(a, b string) int {
		return cmp.Or(cmp.Compare(tokens[b], tokens[a]), cmp.Compare(a, b))
	})
	return models[:min(len(models), maxModels)]
}

func populateIterationReportResult(ctx context.Context, job *aidb.Job, reporting *aidb.JobReporting,
	version int, replyToComments bool, result *dashapi.ReportPollResult, authors []string) error {
	res, err := castJobResults[ai.PatchIterationOutputs](job)
	if err != nil {
		return fmt.Errorf("failed to cast job results: %w", err)
	}

	if reporting.InReplyTo == "" {
		result.Patch, err = makeNewReportResult(ctx, job, reporting, &ai.PatchingOutputs{
			KernelRepo:       res.KernelRepo,
			KernelBranch:     res.KernelBranch,
			KernelCommit:     res.KernelCommit,
			PatchDescription: res.PatchDescription,
			PatchDiff:        res.PatchDiff,
			Recipients:       res.Recipients,
			Fixes:            res.Fixes,
			ReviewedBy:       res.ReviewedBy,
			AckedBy:          res.AckedBy,
			TestedBy:         res.TestedBy,
			ReportedBy:       res.ReportedBy,
			SuggestedBy:      res.SuggestedBy,
		}, version, authors)
		if err != nil {
			return err
		}
		result.Patch.Changelog = collectChangelog(ctx, job.ID, reporting.Stage)
	} else if replyToComments && len(res.Replies) > 0 {
		var comments []*aidb.JobComment
		if job.ParentReportingID.Valid {
			comments, _ = aidb.LoadJobCommentsByReporting(ctx, job.ParentReportingID.StringVal)
		}

		for _, r := range res.Replies {
			if r.ReplyTo != reporting.InReplyTo {
				continue
			}
			author := ""
			for _, c := range comments {
				if c.ExtID == r.ReplyTo {
					author = c.Author
					if result.ThreadSubject == "" && c.Subject.Valid && c.Subject.StringVal != "" {
						result.ThreadSubject = c.Subject.StringVal
					}
					break
				}
			}
			result.Replies = append(result.Replies, &dashapi.ReplyResult{
				Quote:       r.Quote,
				Body:        r.Text,
				ReplyExtID:  r.ReplyTo,
				ReplyAuthor: author,
			})
			break
		}
	}
	return nil
}

func apiAIConfirmReport(ctx context.Context, req *dashapi.ConfirmPublishedReq) (any, error) {
	if err := aidb.JobReportingPublished(ctx, req.ReportID, req.PublishedExtID); err != nil {
		return nil, fmt.Errorf("failed to mark published: %w", err)
	}
	return nil, nil
}

func handleCommandError(ctx context.Context, job *aidb.Job, reporting *aidb.JobReporting,
	req *dashapi.SendExternalCommandReq, action string, err error) (*dashapi.SendExternalCommandResp, error) {
	var cannotUpstreamErr *aidb.ErrCannotUpstream
	var cannotRejectErr *aidb.ErrCannotReject
	var cannotUnrejectErr *aidb.ErrCannotUnreject
	var notAuthorizedErr *aidb.ErrNotAuthorized

	switch {
	case errors.As(err, &cannotUpstreamErr),
		errors.As(err, &cannotRejectErr),
		errors.As(err, &cannotUnrejectErr),
		errors.As(err, &notAuthorizedErr):
		errReason := err.Error()
		if req.Source != "" && req.MessageExtID != "" {
			_ = aidb.LogCommand(ctx, aidb.LogCommandArgs{
				JobID:         job.ID,
				ReportingID:   reporting.ID,
				CommandSource: string(req.Source),
				CommandExtID:  req.MessageExtID,
				User:          req.Author,
				Action:        action,
				Error:         errReason,
			})
		}
		return &dashapi.SendExternalCommandResp{Error: errReason}, nil
	default:
		return nil, err
	}
}

func lookupJobByExtReq(ctx context.Context, req *dashapi.SendExternalCommandReq) (
	*aidb.JobReporting, *aidb.Job, error) {
	extID := req.RootExtID
	if extID == "" {
		return nil, nil, fmt.Errorf("RootExtID must be provided")
	}

	reporting, err := aidb.LoadJobReportingByExtID(ctx, extID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to lookup job reporting: %w", err)
	}
	if reporting == nil {
		return nil, nil, dashapi.ErrReportNotFound
	}

	job, err := aidb.LoadJob(ctx, reporting.JobID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load job: %w", err)
	}
	if job == nil {
		return nil, nil, fmt.Errorf("job %v not found", reporting.ID)
	}
	return reporting, job, nil
}

func handleUnrejectCommand(ctx context.Context,
	req *dashapi.SendExternalCommandReq) (*dashapi.SendExternalCommandResp, error) {
	reporting, job, err := lookupJobByExtReq(ctx, req)
	if err != nil {
		return nil, err
	}

	err = checkActionAuthorized(ctx, job, req)
	if err == nil {
		err = aidb.UnrejectReportCommand(ctx, aidb.UnrejectReportArgs{
			Job:           job,
			ReportingID:   reporting.ID,
			CommandSource: string(req.Source),
			CommandExtID:  req.MessageExtID,
			User:          req.Author,
		})
	}
	if err != nil {
		return handleCommandError(ctx, job, reporting, req, aidb.ActionUnreject, err)
	}

	return &dashapi.SendExternalCommandResp{}, nil
}

// handleHoldCommand remembers the request not to report the bug of the patch further
// (or to stop doing so). The request ends up in Bug.AIPatch.Held.
func handleHoldCommand(ctx context.Context,
	req *dashapi.SendExternalCommandReq) (*dashapi.SendExternalCommandResp, error) {
	reporting, job, err := lookupJobByExtReq(ctx, req)
	if err != nil {
		return nil, err
	}
	// The email may also contain a review of the patch.
	// Save it first: the journal record below marks the email as processed.
	if req.Comment != nil {
		if err := saveJobComment(ctx, job, reporting, req); err != nil {
			return nil, err
		}
	}
	action := aidb.ActionHold
	if req.Unhold != nil {
		action = aidb.ActionUnhold
	}
	if err := checkActionAuthorized(ctx, job, req); err != nil {
		return handleCommandError(ctx, job, reporting, req, action, err)
	}
	err = aidb.LogCommand(ctx, aidb.LogCommandArgs{
		JobID:         job.ID,
		ReportingID:   reporting.ID,
		CommandSource: string(req.Source),
		CommandExtID:  req.MessageExtID,
		User:          req.Author,
		Action:        action,
	})
	if err != nil {
		return nil, err
	}
	return &dashapi.SendExternalCommandResp{}, nil
}

func handleCommentCommand(ctx context.Context,
	req *dashapi.SendExternalCommandReq) (*dashapi.SendExternalCommandResp, error) {
	reporting, job, err := lookupJobByExtReq(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := saveJobComment(ctx, job, reporting, req); err != nil {
		return nil, err
	}
	return &dashapi.SendExternalCommandResp{}, nil
}

func saveJobComment(ctx context.Context, job *aidb.Job, reporting *aidb.JobReporting,
	req *dashapi.SendExternalCommandReq) error {
	textID, err := putText(ctx, job.Namespace, textJobComment, []byte(req.Comment.Body))
	if err != nil {
		return fmt.Errorf("failed to store comment body: %w", err)
	}

	extraCc := filterOwnEmails(ctx, req.Cc)
	nsCfg := getNsConfig(ctx, job.Namespace)
	extraCc = filterStageEmails(nsCfg, extraCc)

	err = aidb.SaveJobComment(ctx, &aidb.JobComment{
		ReportingID:  reporting.ID,
		ExtID:        req.MessageExtID,
		Subject:      spanner.NullString{StringVal: req.Comment.Subject, Valid: req.Comment.Subject != ""},
		Author:       req.Author,
		BodyURI:      fmt.Sprintf("text://%v", textID),
		Date:         aidb.TimeNow(ctx),
		OwnEmail:     req.OwnEmail,
		Processed:    req.OwnEmail,
		VerifiedDKIM: req.DKIM,
	}, extraCc)
	if err != nil && !errors.Is(err, aidb.ErrDuplicateComment) {
		return err
	}
	return nil
}
