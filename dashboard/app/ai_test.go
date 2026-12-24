// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/spanner"
	"github.com/google/syzkaller/dashboard/app/aidb"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/aflow/ai"
	"github.com/google/syzkaller/pkg/aflow/trajectory"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/subsystem"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	db "google.golang.org/appengine/v2/datastore"
)

func TestAIMigrations(t *testing.T) {
	// Ensure spanner DDL files are syntax-correct and idempotent.
	// NewSpannerCtx already run the "up" statements, so we start with "down".
	c := NewSpannerCtx(t)
	defer c.Close()

	up, err := loadUpDDLStatements()
	require.NoError(t, err)
	down, err := loadDownDDLStatements()
	require.NoError(t, err)

	require.NoError(t, executeSpannerDDL(c.ctx, down))
	require.NoError(t, executeSpannerDDL(c.ctx, up))
	require.NoError(t, executeSpannerDDL(c.ctx, down))
	require.NoError(t, executeSpannerDDL(c.ctx, up))
}

func TestAIBugWorkflows(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	// KCSAN bug w/o repro.
	crash1 := testCrash(build, 1)
	crash1.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash1)
	bugExtID1 := c.aiClient.pollEmailExtID()
	kcsanBug, _, _ := c.loadBug(bugExtID1)

	// Bug2: KASAN bug with repro.
	crash2 := testCrashWithRepro(build, 2)
	crash2.Title = "KASAN: head-use-after-free in foo"
	c.aiClient.ReportCrash(crash2)
	bugExtID2 := c.aiClient.pollEmailExtID()
	kasanBug, _, _ := c.loadBug(bugExtID2)

	requireWorkflows := func(bug *Bug, want []string) {
		got, err := aiBugWorkflows(c.ctx, bug)
		require.NoError(t, err)
		var names []string
		for _, w := range got {
			names = append(names, w.Name)
		}
		require.Equal(t, want, names)
	}
	requireWorkflows(kcsanBug, nil)
	requireWorkflows(kasanBug, nil)

	c.pollAIJob(t, "agent-test-bug-workflow",
		dashapi.AIWorkflow{Type: "patching", Name: "patching"},
		dashapi.AIWorkflow{Type: "patching", Name: "patching-foo"},
		dashapi.AIWorkflow{Type: "patching", Name: "patching-bar"},
	)

	// This should make patching-foo inactive.
	c.advanceTime(2 * 24 * time.Hour)

	c.pollAIJob(t, "agent-test-bug-workflow",
		dashapi.AIWorkflow{Type: "patching", Name: "patching"},
		dashapi.AIWorkflow{Type: "patching", Name: "patching-bar"},
		dashapi.AIWorkflow{Type: "patching", Name: "patching-baz"},
		dashapi.AIWorkflow{Type: "assessment-kcsan", Name: "assessment-kcsan"},
	)

	c.pollAIJob(t, "agent-test-bug-workflow-2",
		dashapi.AIWorkflow{Type: "patching", Name: "patching"},
		dashapi.AIWorkflow{Type: "patching", Name: "patching-bar"},
		dashapi.AIWorkflow{Type: "patching", Name: "patching-qux"},
		dashapi.AIWorkflow{Type: "assessment-kcsan", Name: "assessment-kcsan"},
		dashapi.AIWorkflow{Type: "assessment-kcsan", Name: "assessment-kcsan-foo"},
	)

	requireWorkflows(kcsanBug, []string{"assessment-kcsan", "assessment-kcsan-foo"})
	requireWorkflows(kasanBug, []string{"patching", "patching-bar", "patching-baz", "patching-qux"})
}

func TestAIRestrictedClient(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.pollAIJob(t, "restricted-client", dashapi.AIWorkflow{Type: "patching", Name: "patching"})

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrashWithRepro(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()
	bug, _, _ := c.loadBug(extID)

	_, err := c.POSTForm(fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx)),
		url.Values{"ai-job-create": []string{"patching"}})
	require.NoError(t, err)

	restrictedClient := c.makeClient(agentRestrictedClient, agentRestrictedKey, false)
	_, err = restrictedClient.AIJobPoll(&dashapi.AIJobPollReq{
		AgentName:    "restricted-client",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: "patching", Name: "patching"},
		},
	})
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(),
		`the client is not allowed to execute AI jobs without "-foobar" suffix`))

	job := c.pollAIJob(t, "restricted-client", dashapi.AIWorkflow{Type: "patching", Name: "patching"})
	require.True(t, job.ID != "")

	job, err = restrictedClient.AIJobPoll(&dashapi.AIJobPollReq{
		AgentName:    "restricted-client2",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: "patching", Name: "patching-foobar"},
		},
	})
	require.NoError(t, err)
	require.Equal(t, job.ID, "")

	_, err = c.POSTForm(fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx)),
		url.Values{"ai-job-create": []string{"patching-foobar"}})
	require.NoError(t, err)

	job, err = restrictedClient.AIJobPoll(&dashapi.AIJobPollReq{
		AgentName:    "restricted-client3",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: "patching", Name: "patching-foobar"},
		},
	})
	require.NoError(t, err)
	require.True(t, job.ID != "")
	require.Equal(t, job.Workflow, "patching-foobar")

	_, err = restrictedClient.AIJobPoll(&dashapi.AIJobPollReq{
		AgentName:    "restricted-client4",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: "patching", Name: "patching"},
			{Type: "patching", Name: "patching-foobar"},
		},
	})
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(),
		`the client is not allowed to execute AI jobs without "-foobar" suffix`))
}

func TestAIJob(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.BuildEnv.VMType = "qemu"
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	crash.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailBug()

	resp := c.pollAIWorkflow(t, ai.WorkflowAssessmentKCSAN)
	require.NotEqual(t, resp.ID, "")
	require.Equal(t, resp.Workflow, "assessment-kcsan")
	require.Equal(t, resp.Args, map[string]any{
		"BugTitle":        "KCSAN: data-race in foo / bar",
		"CrashReport":     "report1",
		"CrashLog":        "log1",
		"CrashCommit":     "1111111111111111111111111111111111111111",
		"KernelRepo":      "repo1",
		"KernelCommit":    "1111111111111111111111111111111111111111",
		"KernelConfig":    "config1",
		"SyzkallerCommit": "syzkaller_commit1",
		"TargetOS":        "linux",
		"TargetArch":      "amd64",
		"TargetVMArch":    "amd64",
		"VMType":          "qemu",
		"ReproSyz":        "",
		"ReproC":          "",
		"ReproOpts":       "",
		"BaseRepository":  "git://ai/base.git",
		"BaseBranch":      "ai-base",
		"BaseCommit":      "RC",
	})

	resp2 := c.pollAIJob(t, "agent-test-job2", dashapi.AIWorkflow{Type: "assessment-kcsan", Name: "assessment-kcsan"})
	require.Equal(t, resp2.ID, "")

	require.NoError(t, c.agentClient.AITrajectoryLog(&dashapi.AITrajectoryReq{
		JobID: resp.ID,
		Span: &trajectory.Span{
			Seq:     0,
			Type:    trajectory.SpanFlow,
			Name:    "assessment-kcsan",
			Started: c.mockedTime,
		},
	}))

	require.NoError(t, c.agentClient.AITrajectoryLog(&dashapi.AITrajectoryReq{
		JobID: resp.ID,
		Span: &trajectory.Span{
			Seq:     1,
			Type:    trajectory.SpanAgent,
			Name:    "agent",
			Prompt:  "do something",
			Started: c.mockedTime,
		},
	}))

	require.NoError(t, c.agentClient.AITrajectoryLog(&dashapi.AITrajectoryReq{
		JobID: resp.ID,
		Span: &trajectory.Span{
			Seq:      1,
			Type:     trajectory.SpanAgent,
			Name:     "agent",
			Prompt:   "do something",
			Started:  c.mockedTime,
			Finished: c.mockedTime.Add(time.Second),
			Reply:    "something",
		},
	}))

	require.NoError(t, c.agentClient.AITrajectoryLog(&dashapi.AITrajectoryReq{
		JobID: resp.ID,
		Span: &trajectory.Span{
			Seq:      0,
			Type:     trajectory.SpanFlow,
			Name:     "assessment-kcsan",
			Started:  c.mockedTime,
			Finished: c.mockedTime.Add(time.Second),
		},
	}))

	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"Explanation": "foo",
			"Benign":      false,
		},
	}))
}

func TestAIJobNotFound(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	_, err := c.GET("/ai_job?id=non-existent-id")
	require.Error(t, err)
	expectFailureStatus(t, err, http.StatusNotFound)
}

func TestAIJobLongError(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	crash.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailExtID()

	resp, err := c.agentClient.AIJobPoll(&dashapi.AIJobPollReq{
		AgentName:    "agent-test-long-error",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowAssessmentKCSAN, Name: string(ai.WorkflowAssessmentKCSAN)},
		},
	})
	require.NoError(t, err)
	require.NotEmpty(t, resp.ID)

	rootCause := "sys/dev/kcov.c:93:6: error: use of undeclared identifier 'kcov_cold123'"
	longError := "build failed\n" + rootCause + "\n" + strings.Repeat("kernel config prompt failed\n", 300)
	require.Greater(t, len(longError), 4<<10)
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    resp.ID,
		Error: longError,
	}))

	job, err := aidb.LoadJob(c.ctx, resp.ID)
	require.NoError(t, err)
	require.Equal(t, longError, job.Error)

	page, err := c.GET(fmt.Sprintf("/ai_job?id=%v", resp.ID))
	require.NoError(t, err)
	pageText := html.UnescapeString(string(page))
	require.Contains(t, pageText, rootCause)
	require.Contains(t, pageText, "kernel config prompt failed")
	require.Contains(t, pageText, "truncated to first 200 bytes")
}

func TestTruncateAIJobError(t *testing.T) {
	err := strings.Repeat("x", maxAIJobDoneErrorLen+1)

	truncated := truncateAIJobError(err)

	require.Len(t, truncated, maxAIJobDoneErrorLen+len("\n... [truncated]"))
	require.True(t, strings.HasSuffix(truncated, "\n... [truncated]"))
}

func TestLoadTextArg(t *testing.T) {
	c := NewCtx(t)
	defer c.Close()

	textID, err := putText(c.ctx, "test1", textKernelConfig, []byte("config"))
	require.NoError(t, err)
	tests := []struct {
		name    string
		arg     any
		text    string
		wantErr bool
	}{
		{name: "text", arg: json.Number(fmt.Sprint(textID)), text: "config"},
		{name: "zero", arg: json.Number("0")},
		{name: "unset"},
		{name: "missing", arg: json.Number("999999"), wantErr: true},
		{name: "float", arg: json.Number("1.5"), wantErr: true},
		{name: "string", arg: "1", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			text, err := loadTextArg(c.ctx, test.arg, textKernelConfig)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.text, text)
		})
	}
}

func TestAIJobActions(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrashWithRepro(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()
	bug, _, _ := c.loadBug(extID)

	c.pollAIJob(t, "agent-name", dashapi.AIWorkflow{Type: "patching", Name: "patching"})

	jobCreateURL := fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx))
	values := url.Values{}
	values.Set("ai-job-create", "patching")
	_, err := c.AuthPOSTForm(AccessPublic, jobCreateURL, values)
	require.Error(t, err)
	// Redirect to login page.
	require.Contains(t, err.Error(), fmt.Sprint(http.StatusTemporaryRedirect))
	_, err = c.AuthPOSTForm(AccessUser, jobCreateURL, values)
	require.NoError(t, err)

	resp := c.pollAIJob(t, "agent-name", dashapi.AIWorkflow{Type: "patching", Name: "patching"})
	require.NotEqual(t, resp.ID, "")
	require.Equal(t, resp.Workflow, "patching")
	require.Equal(t, resp.Args, map[string]any{
		"BugTitle":        "title1",
		"CrashReport":     "report1",
		"CrashLog":        "log1",
		"CrashCommit":     "1111111111111111111111111111111111111111",
		"KernelRepo":      "repo1",
		"KernelCommit":    "1111111111111111111111111111111111111111",
		"KernelConfig":    "config1",
		"SyzkallerCommit": "syzkaller_commit1",
		"TargetOS":        "linux",
		"TargetArch":      "amd64",
		"TargetVMArch":    "amd64",
		"VMType":          "",
		"ReproSyz":        "syncfs(1)",
		"ReproC":          "int main() { return 1; }",
		"ReproOpts":       "repro opts 1",
		"BaseRepository":  "git://ai/base.git",
		"BaseBranch":      "ai-base",
		"BaseCommit":      "RC",
	})
	require.NoError(t, c.globalClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      resp.ID,
		Results: map[string]any{"PatchDiff": "diff", "PatchDescription": "description subject\n\ndescription body"},
	}))

	jobAssessURL := fmt.Sprintf("/ai_job?id=%v", resp.ID)
	values = url.Values{}
	values.Set("action", "set_correctness")
	values.Set("correct", aiCorrectnessCorrect)
	_, err = c.AuthPOSTForm(AccessPublic, jobAssessURL, values)
	require.Error(t, err)
	// Redirect to login page.
	require.Contains(t, err.Error(), fmt.Sprint(http.StatusTemporaryRedirect))
	_, err = c.AuthPOSTForm(AccessUser, jobAssessURL, values)
	require.NoError(t, err)

	// Test crash w/o C repro.
	crash2 := testCrashWithRepro(build, 2)
	crash2.ReproC = nil
	c.aiClient.ReportCrash(crash2)
	extID2 := c.aiClient.pollEmailExtID()
	bug2, _, _ := c.loadBug(extID2)

	jobCreateURL2 := fmt.Sprintf("/bug?id=%v", bug2.keyHash(c.ctx))
	values = url.Values{}
	values.Set("ai-job-create", "patching")
	_, err = c.AuthPOSTForm(AccessUser, jobCreateURL2, values)
	require.NoError(t, err)

	resp2 := c.pollAIJob(t, "agent-name2", dashapi.AIWorkflow{Type: "patching", Name: "patching"})
	require.NotEqual(t, resp2.ID, "")
	require.Equal(t, resp2.Workflow, "patching")
	require.Equal(t, resp2.Args, map[string]any{
		"BugTitle":        "title2",
		"CrashReport":     "report2",
		"CrashLog":        "log2",
		"CrashCommit":     "1111111111111111111111111111111111111111",
		"KernelRepo":      "repo1",
		"KernelCommit":    "1111111111111111111111111111111111111111",
		"KernelConfig":    "config1",
		"SyzkallerCommit": "syzkaller_commit1",
		"TargetOS":        "linux",
		"TargetArch":      "amd64",
		"TargetVMArch":    "amd64",
		"VMType":          "",
		"ReproSyz":        "syncfs(2)",
		"ReproC":          "",
		"ReproOpts":       "repro opts 2",
		"BaseRepository":  "git://ai/base.git",
		"BaseBranch":      "ai-base",
		"BaseCommit":      "RC",
	})
}

func TestAIAssessmentKCSAN(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	crash.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	resp := c.pollAIWorkflow(t, ai.WorkflowAssessmentKCSAN)
	require.Equal(t, resp.Workflow, string(ai.WorkflowAssessmentKCSAN))

	_, err := c.GET(fmt.Sprintf("/ai_job?id=%v", resp.ID))
	require.NoError(t, err)

	// Verify JSON output.
	respJSON, err := c.GET(fmt.Sprintf("/ai_job?id=%v&json=1", resp.ID))
	require.NoError(t, err)
	require.Contains(t, string(respJSON), `"Trajectory"`)

	// Verify export output.
	respExportJSON, err := c.GET(fmt.Sprintf("/ai_job?id=%v&export=1", resp.ID))
	require.NoError(t, err)
	var exportResp dashapi.AIJobPollResp
	require.NoError(t, json.Unmarshal(respExportJSON, &exportResp))
	require.Equal(t, resp.ID, exportResp.ID)
	require.Equal(t, string(ai.WorkflowAssessmentKCSAN), exportResp.Workflow)

	// Since the job is not completed, setting correctness must fail.
	values := url.Values{}
	values.Set("action", "set_correctness")
	values.Set("correct", aiCorrectnessCorrect)
	_, err = c.POSTForm(fmt.Sprintf("/ai_job?id=%v", resp.ID), values)
	require.Error(t, err)

	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"Benign":      true,
			"Explanation": "I don't care about races.",
		},
	}))

	// Now setting correctness must not fail.
	_, err = c.POSTForm(fmt.Sprintf("/ai_job?id=%v", resp.ID), values)
	require.NoError(t, err)

	// Verify history via UI helper to also test parsing logic.
	uiHistory, err := LoadUIJobReviewHistory(c.ctx, resp.ID)
	require.NoError(t, err)
	require.Len(t, uiHistory, 1)
	require.Equal(t, uiHistory[0].Correct, aiCorrectnessCorrect)
	require.NotEmpty(t, uiHistory[0].User)

	bug, _, _ := c.loadBug(extID)
	labels := bug.LabelValues(RaceLabel)
	require.Len(t, labels, 1)
	require.Equal(t, labels[0].Value, BenignRace)

	c.advanceTime(time.Second)

	// Re-mark the result as incorrect, this should remove the label.
	valuesIncorrect := url.Values{}
	valuesIncorrect.Set("action", "set_correctness")
	valuesIncorrect.Set("correct", aiCorrectnessIncorrect)
	_, err = c.POSTForm(fmt.Sprintf("/ai_job?id=%v", resp.ID), valuesIncorrect)
	require.NoError(t, err)

	uiHistory, err = LoadUIJobReviewHistory(c.ctx, resp.ID)
	require.NoError(t, err)
	require.Len(t, uiHistory, 2)
	require.Equal(t, uiHistory[0].Correct, aiCorrectnessIncorrect)
	require.Equal(t, uiHistory[1].Correct, aiCorrectnessCorrect)

	bug, _, _ = c.loadBug(extID)
	labels = bug.LabelValues(RaceLabel)
	require.Len(t, labels, 0)
}

func TestAIAssessmentSecurity(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	nextAssessment := SecurityAssessmentLabels{Prio: HighPrioBug, Route: "route-a"}
	c.SetAIConfig("ains", &AIConfig{
		SecurityAssessment: func(*Bug, ai.AssessmentSecurityOutputs) SecurityAssessmentLabels {
			return nextAssessment
		},
	})

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	crash.Title = "WARNING: route label bug"
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	firstJobID := c.runSecurityAssessment(t)
	bug, _, _ := c.loadBug(extID)
	require.Equal(t, []BugLabel{{Label: PriorityLabel, Value: string(HighPrioBug), Link: firstJobID}},
		bug.LabelValues(PriorityLabel))
	require.Equal(t, []BugLabel{{Label: RouteLabel, Value: "route-a", Link: firstJobID}},
		bug.LabelValues(RouteLabel))

	// Subsequent assessments can update non-user prio, but never overwrite route once set.
	nextAssessment = SecurityAssessmentLabels{Prio: NormalPrioBug, Route: "route-b"}
	secondJobID := c.createAIJob(extID, string(ai.WorkflowAssessmentSecurity), "")
	require.Equal(t, secondJobID, c.runSecurityAssessment(t))
	bug, _, _ = c.loadBug(extID)
	assert.Equal(t, []BugLabel{{Label: PriorityLabel, Value: string(NormalPrioBug), Link: secondJobID}},
		bug.LabelValues(PriorityLabel))
	assert.Equal(t, []BugLabel{{Label: RouteLabel, Value: "route-a", Link: firstJobID}},
		bug.LabelValues(RouteLabel))

	// Marking the first job as incorrect neither unsets route nor reverts prio.
	_, err := c.POSTForm(fmt.Sprintf("/ai_job?id=%v", firstJobID), url.Values{
		"action":  {"set_correctness"},
		"correct": {aiCorrectnessIncorrect},
	})
	require.NoError(t, err)
	bug, _, _ = c.loadBug(extID)
	assert.Equal(t, []BugLabel{{Label: PriorityLabel, Value: string(NormalPrioBug), Link: secondJobID}},
		bug.LabelValues(PriorityLabel))
	assert.Equal(t, []BugLabel{{Label: RouteLabel, Value: "route-a", Link: firstJobID}},
		bug.LabelValues(RouteLabel))

	// Manually set labels are not overwritten by subsequent assessments.
	require.NoError(t, updateSingleBug(c.ctx, bug.key(c.ctx), func(bug *Bug) error {
		labelSet := makeLabelSet(c.ctx, bug)
		return bug.SetLabels(labelSet, []BugLabel{
			{Label: PriorityLabel, Value: string(LowPrioBug), SetBy: "user@email.com"},
		})
	}))
	nextAssessment = SecurityAssessmentLabels{Prio: HighPrioBug, Route: "route-c"}
	thirdJobID := c.createAIJob(extID, string(ai.WorkflowAssessmentSecurity), "")
	require.Equal(t, thirdJobID, c.runSecurityAssessment(t))
	bug, _, _ = c.loadBug(extID)
	assert.True(t, bug.HasLabel(PriorityLabel, string(LowPrioBug)))
	assert.True(t, bug.HasLabel(RouteLabel, "route-a"))
}

func (ctx *Ctx) runSecurityAssessment(t *testing.T) string {
	resp := ctx.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity)
	require.NotEmpty(t, resp.ID)
	require.NoError(t, ctx.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      resp.ID,
		Results: map[string]any{"Explanation": "Test"},
	}))
	return resp.ID
}

func TestAIJobsFiltering(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	crash.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailBug()

	pollResp := c.pollAIJob(t, "some-agent",
		dashapi.AIWorkflow{Type: ai.WorkflowAssessmentKCSAN, Name: string(ai.WorkflowAssessmentKCSAN)},
		dashapi.AIWorkflow{Type: ai.WorkflowPatching, Name: "patching"},
	)
	require.NotEmpty(t, pollResp.ID)

	resp, err := c.GET("/ains/ai")
	require.NoError(t, err)
	require.Contains(t, string(resp), "KCSAN: data-race")

	// Filter by correct workflow.
	resp, err = c.GET("/ains/ai?workflow=" + string(ai.WorkflowAssessmentKCSAN))
	require.NoError(t, err)
	require.Contains(t, string(resp), "KCSAN: data-race")

	// Filter by usage of another workflow (should hide it).
	resp, err = c.GET("/ains/ai?workflow=patching")
	require.NoError(t, err)
	require.NotContains(t, string(resp), "KCSAN: data-race")

	// Verify JSON output.
	resp, err = c.GET("/ains/ai?json=1")
	require.NoError(t, err)
	require.Contains(t, string(resp), `"Workflow": "assessment-kcsan"`)
}

func TestAIJobCustomCommit(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	crash := testCrashWithRepro(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()
	bug, _, _ := c.loadBug(extID)

	c.pollAIWorkflow(t, ai.WorkflowPatching)

	c.createAIJob(extID, string(ai.WorkflowPatching), "custom123")

	jobs, err := aidb.LoadBugJobs(c.ctx, bug.keyHash(c.ctx))
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	job := jobs[0]

	require.True(t, job.Args.Valid)
	args := job.Args.Value.(map[string]any)
	require.Equal(t, "custom123", args["BaseCommit"])
}

func TestAIJobAutoCreate(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	crash.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailExtID()

	pollReq := &dashapi.AIJobPollReq{
		AgentName:    "agent-test-auto-create",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowAssessmentKCSAN, Name: string(ai.WorkflowAssessmentKCSAN)},
		},
	}
	// KCSAN job should be created.
	pollResp0, _ := c.agentClient.AIJobPoll(pollReq)
	require.NotEqual(t, pollResp0.ID, "")

	// This job failed, and should be recreated after a day or so.
	c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    pollResp0.ID,
		Error: "error",
	})
	c.advanceTime(24 * time.Hour)
	pollResp3, _ := c.agentClient.AIJobPoll(pollReq)
	require.NotEqual(t, pollResp3.ID, "")
	require.NotEqual(t, pollResp3.ID, pollResp0.ID)

	// This job failed, and should also be recreated, but now after 2 days.
	c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    pollResp3.ID,
		Error: "error",
	})
	c.advanceTime(36 * time.Hour)
	pollResp4, _ := c.agentClient.AIJobPoll(pollReq)
	require.Equal(t, pollResp4.ID, "")

	c.advanceTime(24 * time.Hour)
	pollResp5, _ := c.agentClient.AIJobPoll(pollReq)
	require.NotEqual(t, pollResp5.ID, "")
	require.NotEqual(t, pollResp5.ID, pollResp3.ID)

	// This finishes successfully, and must never be recreated again.
	c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: pollResp5.ID,
		Results: map[string]any{
			"Explanation": "foo",
			"Benign":      false,
		},
	})

	c.advanceTime(10 * 24 * time.Hour)
	pollResp6, _ := c.agentClient.AIJobPoll(pollReq)
	require.Equal(t, pollResp6.ID, "")
	c.advanceTime(30 * 24 * time.Hour)
	pollResp7, _ := c.agentClient.AIJobPoll(pollReq)
	require.Equal(t, pollResp7.ID, "")
}

func TestAIAutoPatch(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// The title of the bug that must not be patched automatically.
	excluded := ""
	c.SetAIConfig("ains", &AIConfig{
		Stages:    []AIPatchStageConfig{{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com"}},
		AutoPatch: func(bug *Bug) bool { return bug.Title != excluded },
	})
	patching := dashapi.AIWorkflow{Type: ai.WorkflowPatching, Name: string(ai.WorkflowPatching)}

	// Bug 0 does not have a reproducer, bugs 1-4 have it and go from the oldest to the newest one.
	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	crashes := []*dashapi.Crash{testCrash(build, 0)}
	for i := 1; i <= 4; i++ {
		crashes = append(crashes, testCrashWithRepro(build, i))
	}
	for _, crash := range crashes {
		_, err := c.aiClient.ReportCrash(crash)
		require.NoError(t, err)
		c.advanceTime(time.Minute)
	}

	// Newer bugs go first. Each job goes to a new agent: an agent that polls again
	// while it has an unfinished job is considered restarted, and gets its job again.
	job4 := c.pollAIJob(t, "agent1", patching)
	require.Equal(t, crashes[4].Title, job4.Args["BugTitle"])
	job3 := c.pollAIJob(t, "agent2", patching)
	require.Equal(t, crashes[3].Title, job3.Args["BugTitle"])

	// No new jobs while maxPatchJobsInProgress jobs are in progress.
	require.Empty(t, c.pollAIJob(t, "agent0", patching).ID)

	// Polling another workflow evaluates remaining stale bugs and marks patching pending on them.
	kcsan := dashapi.AIWorkflow{Type: ai.WorkflowAssessmentKCSAN, Name: string(ai.WorkflowAssessmentKCSAN)}
	require.Empty(t, c.pollAIJob(t, "agent0", kcsan).ID)

	// A pending bug that is not eligible anymore when its turn comes is skipped.
	excluded = crashes[2].Title
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: job4.ID, Error: "failed"}))
	require.Empty(t, c.pollAIJob(t, "agent0", patching).ID)
	job1 := c.pollAIJob(t, "agent3", patching)
	require.Equal(t, crashes[1].Title, job1.Args["BugTitle"])

	// Failed jobs are not retried.
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: job3.ID, Error: "failed"}))
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: job1.ID, Error: "failed"}))
	c.advanceTime(3 * 24 * time.Hour)
	require.Empty(t, c.pollAIJob(t, "agent0", patching).ID)
	require.Empty(t, c.pollAIJob(t, "agent0", patching).ID)

	// A bug becomes eligible once it gets a reproducer.
	_, err := c.aiClient.ReportCrash(testCrashWithRepro(build, 0))
	require.NoError(t, err)
	job0 := c.pollAIJob(t, "agent4", patching)
	require.Equal(t, crashes[0].Title, job0.Args["BugTitle"])
}

func TestAIAutoPatchReportedBug(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages:    []AIPatchStageConfig{{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com"}},
		AutoPatch: func(bug *Bug) bool { return !bug.Reporting[0].Reported.IsZero() },
	})
	patching := dashapi.AIWorkflow{Type: ai.WorkflowPatching, Name: string(ai.WorkflowPatching)}

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	crash := testCrashWithRepro(build, 1)
	_, err := c.aiClient.ReportCrash(crash)
	require.NoError(t, err)
	require.Empty(t, c.pollAIJob(t, "agent0", patching).ID)

	// The bug is considered again once it is reported, without waiting for the next day.
	c.aiClient.pollEmailBug()
	require.Equal(t, crash.Title, c.pollAIJob(t, "agent1", patching).Args["BugTitle"])
}

func TestAIDecommissionedNamespace(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	_, err := c.aiClient.ReportCrash(testCrash(build, 1))
	require.NoError(t, err)
	c.aiClient.pollEmailExtID()

	// AI jobs are not created automatically in decommissioned namespaces.
	c.decommission("ains")
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity).ID)
}

func TestAIPendingJobs(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	crash.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()
	// Initial poll for only "patching". Ensures "assessment-kcsan" is left in pending.
	pollResp := c.pollAIJob(t, "patching-agent", dashapi.AIWorkflow{Type: ai.WorkflowPatching, Name: "patching-job"})
	require.Empty(t, pollResp.ID) // No patching jobs for KCSAN

	// No AI jobs should be created yet since the KCSAN workflow is just pending.
	bug, _, _ := c.loadBug(extID)
	jobs, err := aidb.LoadBugJobs(c.ctx, bug.keyHash(c.ctx))
	require.NoError(t, err)
	require.Empty(t, jobs)

	// Poll for "assessment-kcsan" should pick up the pending job via Phase 1 fast-path.
	pollRespKcsan := c.pollAIJob(t, "kcsan-agent", dashapi.AIWorkflow{Type: ai.WorkflowAssessmentKCSAN, Name: "kcsan-job"})
	require.NotEmpty(t, pollRespKcsan.ID)
	require.Equal(t, "kcsan-job", pollRespKcsan.Workflow)
}

func TestAIJobParallelPoll(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	crash.Title = "KCSAN: data-race in foo / bar"
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	// Spawn multiple routines to poll for jobs concurrently.
	var eg errgroup.Group
	const numPollers = 15
	var assignedJobs int32
	for i := range numPollers {
		eg.Go(func() error {
			pollResp, err := c.agentClient.AIJobPoll(&dashapi.AIJobPollReq{
				AgentName:    fmt.Sprintf("agent-%v", i),
				CodeRevision: prog.GitRevision,
				Workflows: []dashapi.AIWorkflow{
					{Type: ai.WorkflowAssessmentKCSAN, Name: "kcsan-job"},
				},
			})
			if err == nil && pollResp.ID != "" {
				atomic.AddInt32(&assignedJobs, 1)
			}
			return err
		})
	}
	require.NoError(t, eg.Wait())

	require.Equal(t, int32(1), assignedJobs)

	// Ensure exactly 1 Job entity actually exists in the Datastore.
	bug, _, _ := c.loadBug(extID)
	jobs, err := aidb.LoadBugJobs(c.ctx, bug.keyHash(c.ctx))
	require.NoError(t, err)
	require.Equal(t, 1, len(jobs))
}

func TestAIAgentLastActive(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	agentName := "test-agent-123"
	pollReq := &dashapi.AIJobPollReq{
		AgentName:    agentName,
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowRepro, Name: string(ai.WorkflowRepro)},
		},
	}
	c.agentClient.AIJobPoll(pollReq)
	c.createAIJob(extID, string(ai.WorkflowRepro), "")
	c.advanceTime(time.Hour)

	// Poll, get the repro job and verify the last active timestamp.
	pollResp, _ := c.agentClient.AIJobPoll(pollReq)
	require.NotEqual(t, pollResp.ID, "")

	agent, err := aidb.LoadAgent(c.ctx, agentName)
	require.NoError(t, err)
	require.WithinDuration(t, c.mockedTime, agent.LastActive, 30*time.Second)

	c.advanceTime(24 * time.Hour)

	// Send trajectory, verify the last active timestamp;
	require.NoError(t, c.agentClient.AITrajectoryLog(&dashapi.AITrajectoryReq{
		AgentName: agentName,
		JobID:     pollResp.ID,
		Span: &trajectory.Span{
			Seq:     0,
			Type:    trajectory.SpanFlow,
			Name:    string(ai.WorkflowRepro),
			Started: c.mockedTime,
		},
	}))

	agent, err = aidb.LoadAgent(c.ctx, agentName)
	require.NoError(t, err)
	require.WithinDuration(t, c.mockedTime, agent.LastActive, 30*time.Second)
}

const (
	testAgentRestart = "test-agent-restarts"
	testAgentStalled = "test-agent-stalled"
	testAgentFresh   = "test-agent-fresh"
)

func TestAIAgentRestart(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	pollReq := &dashapi.AIJobPollReq{
		AgentName:    testAgentRestart,
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowRepro, Name: string(ai.WorkflowRepro)},
		},
	}

	// Poll first to register the workflow in the Agents table.
	c.agentClient.AIJobPoll(pollReq)

	jobID := c.createAIJob(extID, string(ai.WorkflowRepro), "")
	c.advanceTime(1 * time.Hour)

	pollResp1, _ := c.agentClient.AIJobPoll(pollReq)
	require.Equal(t, pollResp1.ID, jobID)

	// Emulate agent restart.

	c.advanceTime(1 * time.Hour)
	pollResp2, _ := c.agentClient.AIJobPoll(pollReq)
	require.NotEqual(t, pollResp2.ID, "")
	require.NotEqual(t, pollResp2.ID, pollResp1.ID)
	require.Equal(t, pollResp1.Workflow, pollResp2.Workflow)
	require.Equal(t, pollResp1.Args, pollResp2.Args)

	job1, err := aidb.LoadJob(c.ctx, pollResp1.ID)
	require.NoError(t, err)
	require.True(t, job1.Finished.Valid)
	require.Contains(t, job1.Error, "restarted")
}

func TestAIAgentJobOvertake(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrash(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	pollReq := &dashapi.AIJobPollReq{
		AgentName:    testAgentStalled,
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowRepro, Name: string(ai.WorkflowRepro)},
		},
	}

	// Poll first to register the workflow in the Agents table.
	c.agentClient.AIJobPoll(pollReq)

	jobID := c.createAIJob(extID, string(ai.WorkflowRepro), "")
	c.advanceTime(1 * time.Hour)

	// Too early to give the job to another agent.
	pollResp1, _ := c.agentClient.AIJobPoll(pollReq)
	require.Equal(t, pollResp1.ID, jobID)

	pollReqFresh := &dashapi.AIJobPollReq{
		AgentName:    testAgentFresh,
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowRepro, Name: string(ai.WorkflowRepro)},
		},
	}

	c.advanceTime(1 * time.Hour)
	pollRespFresh, _ := c.agentClient.AIJobPoll(pollReqFresh)
	require.Equal(t, pollRespFresh.ID, "")

	c.advanceTime(8 * time.Hour)

	// An agent requesting a different workflow should not get the stale repro job.
	pollReqPatching := &dashapi.AIJobPollReq{
		AgentName:    testAgentFresh,
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowPatching, Name: string(ai.WorkflowPatching)},
		},
	}
	pollRespPatching, _ := c.agentClient.AIJobPoll(pollReqPatching)
	require.Equal(t, pollRespPatching.ID, "")

	// But if workflow matches, it should get the job.
	pollRespFreshOvertake, _ := c.agentClient.AIJobPoll(pollReqFresh)
	require.NotEqual(t, pollRespFreshOvertake.ID, "")
	require.NotEqual(t, pollRespFreshOvertake.ID, pollResp1.ID)

	job1, err := aidb.LoadJob(c.ctx, pollResp1.ID)
	require.NoError(t, err)
	require.True(t, job1.Finished.Valid)
	require.Contains(t, job1.Error, "inactive")

	job2, err := aidb.LoadJob(c.ctx, pollRespFreshOvertake.ID)
	require.NoError(t, err)
	require.True(t, job2.Started.Valid)
	require.False(t, job2.Finished.Valid)
	require.Equal(t, job2.Error, "")
}

func TestCompactAIJobs(t *testing.T) {
	now := time.Now()
	jobs := []*aidb.Job{
		{ID: "1", Workflow: "W1", Created: now.Add(-1 * time.Hour), Aborted: true},
		{ID: "2", Workflow: "W1", Created: now.Add(-2 * time.Hour), Aborted: false},
		{ID: "3", Workflow: "W2", Created: now.Add(-3 * time.Hour), Aborted: true},
		{ID: "4", Workflow: "W2", Created: now.Add(-4 * time.Hour), Aborted: true},
		{ID: "5", Workflow: "W3", Created: now.Add(-5 * time.Hour), Aborted: true},
	}

	got := compactAIJobs(jobs)
	require.Len(t, got, 4)
	assert.Equal(t, "1", got[0].ID)
	assert.Equal(t, "2", got[1].ID)
	assert.Equal(t, "3", got[2].ID)
	assert.Equal(t, "5", got[3].ID)
}

func TestAIJobNamespaces(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// Add a restricted client to config via transformContext.
	c.transformContext = func(ctx context.Context) context.Context {
		cfg := *getConfig(ctx)
		newClients := map[string]APIClient{}
		maps.Copy(newClients, cfg.Clients)
		newClients["restricted-ai"] = APIClient{
			Key:             "restrictedkey123456",
			Methods:         AIMethods,
			AIJobNamespaces: []string{"ains"}, // Only allow "ains"
		}
		cfg.Clients = newClients
		return contextWithConfig(ctx, &cfg)
	}

	restrictedClient := c.makeClient("restricted-ai", "restrictedkey123456", false)
	unrestrictedClient := c.makeClient("unrestricted-ai", "unrestrictedkey1234", false)

	// Create a job in access-public namespace (which restricted client should NOT see).
	jobIDPublic, err := aidb.CreateJob(c.ctx, &aidb.Job{
		Type:      ai.WorkflowRepro,
		Workflow:  string(ai.WorkflowRepro),
		Namespace: "access-public",
	})
	require.NoError(t, err)

	pollReq := &dashapi.AIJobPollReq{
		AgentName:    "restricted-agent",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: ai.WorkflowRepro, Name: string(ai.WorkflowRepro)},
		},
	}

	// Poll should NOT return the job for access-public because the client is restricted to ains.
	pollResp1, err := restrictedClient.AIJobPoll(pollReq)
	require.NoError(t, err)
	require.NotEqual(t, jobIDPublic, pollResp1.ID)

	// Unrestricted client should get the job.
	pollRespGlobal, err := unrestrictedClient.AIJobPoll(pollReq)
	require.NoError(t, err)
	require.Equal(t, jobIDPublic, pollRespGlobal.ID)

	// Create a job for ains (which restricted client CAN see).
	jobIDAins, err := aidb.CreateJob(c.ctx, &aidb.Job{
		Type:      ai.WorkflowRepro,
		Workflow:  string(ai.WorkflowRepro),
		Namespace: "ains",
	})
	require.NoError(t, err)

	pollResp2, err := restrictedClient.AIJobPoll(pollReq)
	require.NoError(t, err)
	require.Equal(t, jobIDAins, pollResp2.ID)

	// Unrestricted client should also be able to see jobs in ains.
	jobIDAins2, err := aidb.CreateJob(c.ctx, &aidb.Job{
		Type:      ai.WorkflowRepro,
		Workflow:  string(ai.WorkflowRepro),
		Namespace: "ains",
	})
	require.NoError(t, err)

	pollReq3 := &dashapi.AIJobPollReq{
		AgentName:    "unrestricted-agent-3",
		CodeRevision: "unknown",
		Workflows:    []dashapi.AIWorkflow{{Type: ai.WorkflowRepro, Name: "repro"}},
	}
	pollResp3, err := unrestrictedClient.AIJobPoll(pollReq3)
	require.NoError(t, err)
	require.Equal(t, jobIDAins2, pollResp3.ID)

	// Verify trajectory log upload.
	err = restrictedClient.AITrajectoryLog(&dashapi.AITrajectoryReq{JobID: jobIDPublic, Span: &trajectory.Span{}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not authorized")

	err = restrictedClient.AITrajectoryLog(&dashapi.AITrajectoryReq{JobID: jobIDAins, Span: &trajectory.Span{}})
	require.NoError(t, err)

	// .. and job completion.
	err = restrictedClient.AIJobDone(&dashapi.AIJobDoneReq{ID: jobIDPublic})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not authorized")

	err = restrictedClient.AIJobDone(&dashapi.AIJobDoneReq{ID: jobIDAins})
	require.NoError(t, err)
}

func TestAIManualJobCreate(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.Manager = "manager1"
	_, err := apiUploadBuild(c.ctx, "ains", build)
	require.NoError(t, err)

	_, err = c.agentClient.AIJobPoll(&dashapi.AIJobPollReq{AgentName: "agent-name",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: "repro-c", Name: "repro-c"},
		},
	})
	require.NoError(t, err)

	body, err := c.POSTForm("/ains/ai", url.Values{
		"ai-job-create":  []string{"repro-c"},
		"KernelRepo":     []string{""},
		"KernelCommit":   []string{"123456"},
		"KernelConfig":   []string{".config"},
		"BugDescription": []string{"test bug"},
		"TargetArch":     []string{"amd64"},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "Kernel repo git address is required")

	body, err = c.POSTForm("/ains/ai", url.Values{
		"ai-job-create":  []string{"repro-c"},
		"KernelRepo":     []string{"https://repo.test"},
		"KernelCommit":   []string{""},
		"KernelConfig":   []string{".config"},
		"BugDescription": []string{"test bug"},
		"TargetArch":     []string{"amd64"},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "Kernel Commit Hash or branch name is required")

	body, err = c.POSTForm("/ains/ai", url.Values{
		"ai-job-create":  []string{"repro-c"},
		"KernelRepo":     []string{"https://repo.test"},
		"KernelCommit":   []string{"123456"},
		"BugDescription": []string{"test bug"},
		"TargetArch":     []string{"amd64"},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "either a custom kernel config or a manager is required")

	body, err = c.POSTForm("/ains/ai", url.Values{
		"ai-job-create":  []string{"repro-c"},
		"KernelRepo":     []string{"https://repo.test"},
		"KernelCommit":   []string{"123456"},
		"KernelConfig":   []string{"test config"},
		"BugDescription": []string{"test bug"},
		"TargetArch":     []string{"amd64"},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "AI workflow repro-c is created")

	job, err := c.agentClient.AIJobPoll(&dashapi.AIJobPollReq{
		AgentName:    "agent-name",
		CodeRevision: prog.GitRevision,
		Workflows: []dashapi.AIWorkflow{
			{Type: "repro-c", Name: "repro-c"},
		},
	})
	require.NoError(t, err)
	require.NotEqual(t, "", job.ID)
	require.Equal(t, "repro-c", job.Workflow)

	args := job.Args
	require.Equal(t, "test bug", args["BugDescription"])
	require.Equal(t, "https://repo.test", args["KernelRepo"])
	require.Equal(t, "123456", args["KernelCommit"])

	// Test creation with KernelConfigManager.
	body, err = c.POSTForm("/ains/ai", url.Values{
		"ai-job-create":       []string{"repro-c"},
		"KernelRepo":          []string{"https://repo.test"},
		"KernelCommit":        []string{"123456"},
		"KernelConfigManager": []string{"manager1"},
		"BugDescription":      []string{"test bug 2"},
		"TargetArch":          []string{"amd64"},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "AI workflow repro-c is created")

	jobManager := c.pollAIJob(t, "agent-manager", dashapi.AIWorkflow{Type: "repro-c", Name: "repro-c"})
	require.NotEqual(t, "", jobManager.ID)
	require.Equal(t, "repro-c", jobManager.Workflow)
	require.Equal(t, "test bug 2", jobManager.Args["BugDescription"])
	require.Equal(t, "manager1", jobManager.Args["KernelConfigManager"])
	require.Equal(t, "config1", jobManager.Args["KernelConfig"])

	body, err = c.POSTForm("/ains/ai", url.Values{
		"ai-job-create": []string{"patching"},
		"ReproC":        []string{"int main() {}"},
		"KernelConfig":  []string{".config"},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "AI workflow patching is created")

	job = c.pollAIJob(t, "agent-name2", dashapi.AIWorkflow{Type: "patching", Name: "patching"})
	require.NotEqual(t, "", job.ID, job)
	require.Equal(t, "patching", job.Workflow)
	require.Equal(t, "int main() {}", job.Args["ReproC"])
	require.Contains(t, job.Args, "ReproSyz")
	require.Equal(t, "", job.Args["ReproSyz"])
	require.Contains(t, job.Args, "ReproOpts")
	require.Equal(t, "", job.Args["ReproOpts"])
	require.Equal(t, "git://ai/base.git", job.Args["BaseRepository"])
	require.Equal(t, "ai-base", job.Args["BaseBranch"])
	require.Equal(t, "RC", job.Args["BaseCommit"])

	_, err = c.AuthGET(AccessUser, "/ains/ai")
	require.NoError(t, err)

	_, err = c.AuthGET(AccessUser, fmt.Sprintf("/ai_job?id=%v", job.ID))
	require.NoError(t, err)

	// Verify that a public user cannot access the job page.
	_, err = c.AuthGET(AccessPublic, fmt.Sprintf("/ai_job?id=%v", job.ID))
	require.Error(t, err)
	require.Contains(t, err.Error(), "307")
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      job.ID,
		Results: map[string]any{"status": "success"},
	})
	require.NoError(t, err)
}

func TestAIManualJobCreateManagerTarget(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	compatBuild := testBuild(1)
	compatBuild.Manager = "ci-qemu2-arm64-compat"
	compatBuild.OS = targets.Linux
	compatBuild.Arch = targets.ARM
	compatBuild.VMArch = targets.ARM64
	compatBuild.BuildEnv = dashapi.BuildEnv{
		VMType:   "qemu",
		QemuArgs: "-machine virt,virtualization=on,gic-version=4 -cpu cortex-a57 -accel tcg,thread=multi",
	}
	_, err := apiUploadBuild(c.ctx, "ains", compatBuild)
	require.NoError(t, err)

	gceArm64Build := testBuild(2)
	gceArm64Build.Manager = "ci-upstream-gce-arm64"
	gceArm64Build.OS = targets.Linux
	gceArm64Build.Arch = targets.ARM64
	gceArm64Build.VMArch = targets.ARM64
	gceArm64Build.BuildEnv = dashapi.BuildEnv{
		VMType:      "gce",
		MachineType: "c4a-standard-2",
	}
	_, err = apiUploadBuild(c.ctx, "ains", gceArm64Build)
	require.NoError(t, err)

	// Register agent workflows before polling.
	c.pollAIJob(t, "agent-manager",
		dashapi.AIWorkflow{Type: "repro-c", Name: "repro-c"},
		dashapi.AIWorkflow{Type: "patching", Name: "patching"},
	)

	// Manual repro-c with a compat arm-on-arm64 manager preserves TargetVMArch.
	body, err := c.POSTForm("/ains/ai", url.Values{
		"ai-job-create":       []string{"repro-c"},
		"KernelRepo":          []string{"https://repo.test"},
		"KernelCommit":        []string{"123456"},
		"KernelConfigManager": []string{"ci-qemu2-arm64-compat"},
		"BugDescription":      []string{"compat bug"},
		"TargetArch":          []string{"arm"},
	})
	require.NoError(t, err)
	require.Contains(t, string(body), "AI workflow repro-c is created")

	job := c.pollAIJob(t, "agent-manager", dashapi.AIWorkflow{Type: "repro-c", Name: "repro-c"})
	assert.Equal(t, "ci-qemu2-arm64-compat", job.Args["KernelConfigManager"])
	assert.Equal(t, targets.Linux, job.Args["TargetOS"])
	assert.Equal(t, targets.ARM, job.Args["TargetArch"])
	assert.Equal(t, targets.ARM64, job.Args["TargetVMArch"])
	assert.Equal(t, "qemu", job.Args["VMType"])
	assert.Equal(t, compatBuild.BuildEnv.QemuArgs, job.Args["QemuArgs"])
	assert.NotContains(t, job.Args, "MachineType")
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      job.ID,
		Results: map[string]any{"status": "success"},
	}))

	// Manual patching has hidden TargetOS/TargetArch and inherits arch/vmarch/vmtype from the manager.
	for _, tc := range []struct {
		manager         string
		wantArch        string
		wantVMArch      string
		wantVMType      string
		wantMachineType string
		wantQemuArgs    string
	}{
		{
			manager:         "ci-upstream-gce-arm64",
			wantArch:        targets.ARM64,
			wantVMArch:      targets.ARM64,
			wantVMType:      "gce",
			wantMachineType: "c4a-standard-2",
		},
		{
			manager:      "ci-qemu2-arm64-compat",
			wantArch:     targets.ARM,
			wantVMArch:   targets.ARM64,
			wantVMType:   "qemu",
			wantQemuArgs: compatBuild.BuildEnv.QemuArgs,
		},
	} {
		body, err := c.POSTForm("/ains/ai", url.Values{
			"ai-job-create":       []string{"patching"},
			"ReproC":              []string{"int main() {}"},
			"KernelConfigManager": []string{tc.manager},
		})
		require.NoError(t, err)
		require.Contains(t, string(body), "AI workflow patching is created")

		job := c.pollAIJob(t, "agent-manager", dashapi.AIWorkflow{Type: "patching", Name: "patching"})
		assert.Equal(t, tc.manager, job.Args["KernelConfigManager"])
		assert.Equal(t, targets.Linux, job.Args["TargetOS"])
		assert.Equal(t, tc.wantArch, job.Args["TargetArch"])
		assert.Equal(t, tc.wantVMArch, job.Args["TargetVMArch"])
		assert.Equal(t, tc.wantVMType, job.Args["VMType"])
		if tc.wantMachineType != "" {
			assert.Equal(t, tc.wantMachineType, job.Args["MachineType"])
		} else {
			assert.NotContains(t, job.Args, "MachineType")
		}
		if tc.wantQemuArgs != "" {
			assert.Equal(t, tc.wantQemuArgs, job.Args["QemuArgs"])
		} else {
			assert.NotContains(t, job.Args, "QemuArgs")
		}
		require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
			ID:      job.ID,
			Results: map[string]any{"status": "success"},
		}))
	}
}

func TestAIReproCJobCreateFromBugPage(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	build2 := testBuild(2)
	build2.Manager = "manager2"
	build2.Arch = "arm64"
	c.aiClient.UploadBuild(build2)
	crash := testCrashWithRepro(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()
	bug, _, _ := c.loadBug(extID)

	c.pollAIWorkflow(t, ai.WorkflowType("repro-c"))

	jobCreateURL := fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx))
	values := url.Values{}
	values.Set("ai-job-create", "repro-c")
	values.Set("KernelConfigManager", "manager2")
	_, err := c.AuthPOSTForm(AccessUser, jobCreateURL, values)
	require.NoError(t, err)

	resp := c.pollAIWorkflow(t, ai.WorkflowType("repro-c"))
	require.NotEqual(t, "", resp.ID)
	require.Equal(t, "repro-c", resp.Workflow)

	require.Equal(t, "title1\n\nreport1", resp.Args["BugDescription"])
	require.Equal(t, "manager2", resp.Args["KernelConfigManager"])
	require.Equal(t, "config2", resp.Args["KernelConfig"])
	require.Equal(t, "arm64", resp.Args["TargetArch"])
}

func TestAIBugJobBuildEnv(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	qemuBuild := testBuild(1)
	qemuBuild.Arch = targets.ARM64
	qemuBuild.VMArch = targets.ARM64
	qemuBuild.BuildEnv = dashapi.BuildEnv{
		VMType:   "qemu",
		QemuArgs: "-machine virt,virtualization=on,gic-version=4,mte=on -cpu max -accel tcg,thread=multi",
	}
	c.aiClient.UploadBuild(qemuBuild)

	gceBuild := testBuild(2)
	gceBuild.Manager = "gce-manager"
	gceBuild.Arch = targets.ARM64
	gceBuild.VMArch = targets.ARM64
	gceBuild.BuildEnv = dashapi.BuildEnv{
		VMType:      "gce",
		MachineType: "c4a-standard-2",
	}
	c.aiClient.UploadBuild(gceBuild)

	crash := testCrashWithRepro(qemuBuild, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()
	bug, _, _ := c.loadBug(extID)

	// Register workflow before polling created jobs.
	c.pollAIWorkflow(t, ai.WorkflowReproC)

	bugURL := fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx))
	_, err := c.AuthPOSTForm(AccessUser, bugURL, url.Values{
		"ai-job-create": []string{"repro-c"},
	})
	require.NoError(t, err)

	resp := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, resp.ID)
	assert.Equal(t, "qemu", resp.Args["VMType"])
	assert.Equal(t, qemuBuild.BuildEnv.QemuArgs, resp.Args["QemuArgs"])
	assert.NotContains(t, resp.Args, "MachineType")
	require.NoError(t, c.globalClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      resp.ID,
		Results: map[string]any{"status": "success"},
	}))

	// Overriding KernelConfigManager clears stale QemuArgs and adopts the target manager's MachineType.
	_, err = c.AuthPOSTForm(AccessUser, bugURL, url.Values{
		"ai-job-create":       []string{"repro-c"},
		"KernelConfigManager": []string{"gce-manager"},
	})
	require.NoError(t, err)

	respOverride := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, respOverride.ID)
	assert.Equal(t, "gce", respOverride.Args["VMType"])
	assert.Equal(t, "c4a-standard-2", respOverride.Args["MachineType"])
	assert.NotContains(t, respOverride.Args, "QemuArgs")
}

func TestAIJobRestart(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.SetAIConfig("ains", &AIConfig{
		Stages: []AIPatchStageConfig{
			{Name: "moderation", ServingIntegration: "lore", MailingList: "moderation@test.com", AddressComments: true},
		},
	})

	// 1. Setup bug and patching job 1.
	extID, jobID1 := c.setupAIPatchJob(t)

	// Poll job 1 (now it is RUNNING).
	resp1 := c.pollAIWorkflow(t, ai.WorkflowPatching)
	require.Equal(t, jobID1, resp1.ID)

	jobURL1 := fmt.Sprintf("/ai_job?id=%v", jobID1)
	values := url.Values{}
	values.Set("action", "restart")

	// Try to restart RUNNING job -> should fail with 400
	_, err := c.AuthPOSTForm(AccessUser, jobURL1, values)
	require.Error(t, err)
	c.expectBadReqest(err)
	require.Contains(t, err.Error(), "cannot restart a running job")

	// Mark job 1 as SUCCESSFUL.
	c.finishAIPatchJob(t, jobID1, nil)

	// Try to restart SUCCESSFUL job -> should fail with 400
	_, err = c.AuthPOSTForm(AccessUser, jobURL1, values)
	require.Error(t, err)
	c.expectBadReqest(err)
	require.Contains(t, err.Error(), "cannot restart a successful job")

	// Create job 2 (a failed patching job).
	jobID2 := c.createAIJob(extID, "patching", "")
	resp2 := c.pollAIWorkflow(t, ai.WorkflowPatching)
	require.Equal(t, jobID2, resp2.ID)

	// Mark job 2 as FAILED.
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    jobID2,
		Error: "some workflow error",
	})
	require.NoError(t, err)

	jobURL2 := fmt.Sprintf("/ai_job?id=%v", jobID2)

	// Public user cannot restart.
	_, err = c.AuthPOSTForm(AccessPublic, jobURL2, values)
	require.Error(t, err)

	// User can restart FAILED job, and it should redirect to the new job.
	_, err = c.AuthPOSTForm(AccessUser, jobURL2, values)
	require.Error(t, err)
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	require.Equal(t, http.StatusFound, httpErr.Code)
	loc := httpErr.Headers.Get("Location")
	require.True(t, strings.HasPrefix(loc, "/ai_job?id="))
	newJobID := strings.TrimPrefix(loc, "/ai_job?id=")
	require.NotEmpty(t, newJobID)
	require.NotEqual(t, jobID2, newJobID)

	// Restarting the job again while the new job is still queued does not queue one more job.
	_, err = c.AuthPOSTForm(AccessUser, jobURL2, values)
	require.ErrorAs(t, err, &httpErr)
	require.Equal(t, http.StatusFound, httpErr.Code)
	require.Equal(t, loc, httpErr.Headers.Get("Location"))
	queuedJobID, err := aidb.RestartJob(c.ctx, jobID2)
	require.ErrorIs(t, err, aidb.ErrDuplicateJob)
	require.Equal(t, newJobID, queuedJobID)

	// Verify the new job is polled and has same arguments.
	pollResp := c.pollAIWorkflow(t, ai.WorkflowPatching)
	require.Equal(t, newJobID, pollResp.ID)
	require.Equal(t, "patching", pollResp.Workflow)
	require.NotEmpty(t, pollResp.Args["BugTitle"])
	require.Equal(t, "amd64", pollResp.Args["TargetArch"])

	// 2. Setup patch iteration job to test it cannot be restarted.
	// Confirm published report for job 1 (moderation stage).
	c.pollAndConfirmReport(t, "lore", "msg-id-moderation")

	// Simulate comment arrival on the thread.
	_, err = c.globalClient.AIReportCommand(&dashapi.SendExternalCommandReq{
		Source:       dashapi.AIJobSourceLore,
		RootExtID:    "msg-id-moderation",
		MessageExtID: "<comment-1>",
		Author:       "reviewer@email.com",
		Comment:      &dashapi.CommentCommand{Body: "Please fix this"},
	})
	require.NoError(t, err)

	c.advanceTime(31 * time.Minute)

	// Poll for patch iteration job.
	respIteration := c.pollAIWorkflow(t, ai.WorkflowPatchIteration)
	require.NotEmpty(t, respIteration.ID)

	// Mark patch iteration job as FAILED.
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    respIteration.ID,
		Error: "iteration failed",
	})
	require.NoError(t, err)

	// Try to restart FAILED patch-iteration job -> should fail with 400.
	patchIterationJobURL := fmt.Sprintf("/ai_job?id=%v", respIteration.ID)
	_, err = c.AuthPOSTForm(AccessUser, patchIterationJobURL, values)
	require.Error(t, err)
	c.expectBadReqest(err)
	require.Contains(t, err.Error(), "cannot restart a patch iteration workflow")
}

// Test that the same workflow is not queued several times for the same bug.
func TestAIJobQueueDedup(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	extID, jobID := c.setupAIPatchJob(t)
	bug, _, _ := c.loadBug(extID)
	bugID := bug.keyHash(c.ctx)
	countJobs := func(workflow ai.WorkflowType) int {
		jobs, err := aidb.LoadBugJobs(c.ctx, bugID)
		require.NoError(t, err)
		count := 0
		for _, job := range jobs {
			if job.Workflow == string(workflow) {
				count++
			}
		}
		return count
	}
	bugURL := fmt.Sprintf("/bug?extid=%v", extID)
	createPatching := url.Values{"ai-job-create": {string(ai.WorkflowPatching)}}

	// The patching job is still queued, so one more is not created, and the page links to the queued job.
	body, err := c.AuthPOSTForm(AccessUser, bugURL, createPatching)
	require.NoError(t, err)
	require.Contains(t, string(body), "AI workflow patching is already queued for this bug"+
		fmt.Sprintf(` (<a href="/ai_job?id=%v">details</a>)`, jobID))
	require.Equal(t, 1, countJobs(ai.WorkflowPatching))

	// A job of another workflow can be queued for the bug.
	// The workflow is registered by a separate agent, since polls replace the set of workflows of the agent.
	reproWorkflow := dashapi.AIWorkflow{Type: ai.WorkflowRepro, Name: string(ai.WorkflowRepro)}
	require.Empty(t, c.pollAIJob(t, "repro-agent", reproWorkflow).ID)
	c.createAIJob(extID, reproWorkflow.Name, "")
	require.Equal(t, 1, countJobs(ai.WorkflowRepro))

	// Once the job is started, the same workflow can be queued again.
	require.Equal(t, jobID, c.pollAIWorkflow(t, ai.WorkflowPatching).ID)
	body, err = c.AuthPOSTForm(AccessUser, bugURL, createPatching)
	require.NoError(t, err)
	require.Contains(t, string(body), "AI workflow patching is created")
	require.Equal(t, 2, countJobs(ai.WorkflowPatching))

	// Jobs without a bug are never duplicates, and jobs for different bugs are not duplicates of each other.
	createJob := func(otherBug string) (string, error) {
		return aidb.CreateJob(c.ctx, &aidb.Job{
			Type:      ai.WorkflowPatching,
			Workflow:  string(ai.WorkflowPatching),
			Namespace: "ains",
			BugID:     spanner.NullString{StringVal: otherBug, Valid: otherBug != ""},
		})
	}
	for range 2 {
		_, err := createJob("")
		require.NoError(t, err)
	}
	otherJobID, err := createJob("other-bug")
	require.NoError(t, err)
	// ID of the queued job is returned along with the error.
	dupJobID, err := createJob("other-bug")
	require.ErrorIs(t, err, aidb.ErrDuplicateJob)
	require.Equal(t, otherJobID, dupJobID)
}

func TestManualAIWorkflows(t *testing.T) {
	assert.Nil(t, manualAIWorkflows(nil))
	assert.Nil(t, manualAIWorkflows(&Config{}))
}

func (ctx *Ctx) setupAITestReproC(t *testing.T, maintainers ...string) (string, *Bug, *dashapi.JobPollResp) {
	t.Helper()

	build := testBuild(1)
	build.KernelRepo = "git://syzkaller.org"
	ctx.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	crash.Maintainers = maintainers
	ctx.aiClient.ReportCrash(crash)
	extID := ctx.aiClient.pollEmailExtID()
	bug, _, _ := ctx.loadBug(extID)

	ctx.pollAIWorkflow(t, ai.WorkflowReproC)

	jobCreateURL := fmt.Sprintf("/bug?id=%v", bug.keyHash(ctx.ctx))
	values := url.Values{"ai-job-create": {string(ai.WorkflowReproC)}}
	_, err := ctx.AuthPOSTForm(AccessUser, jobCreateURL, values)
	require.NoError(t, err)

	aiJobResp := ctx.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, aiJobResp.ID)
	require.NoError(t, ctx.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: aiJobResp.ID,
		Results: map[string]any{
			"ReproC": "int main() { return 0; }",
		},
	}))

	testValues := url.Values{
		"id":     {aiJobResp.ID},
		"action": {"test_repro_c"},
	}
	_, err = ctx.AuthPOSTForm(AccessUser, "/ai_job", testValues)
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	require.Equal(t, http.StatusFound, httpErr.Code)
	require.Equal(t, fmt.Sprintf("/bug?id=%v", bug.keyHash(ctx.ctx)), httpErr.Headers.Get("Location"))

	pollResp, err := ctx.globalClient.JobPoll(&dashapi.JobPollReq{
		Managers: map[string]dashapi.ManagerJobs{
			build.Manager: {TestPatches: true},
		},
	})
	require.NoError(t, err)
	require.Equal(t, dashapi.JobTestPatch, pollResp.Type)
	require.Equal(t, build.KernelCommit, pollResp.KernelBranch)
	require.Equal(t, "int main() { return 0; }", string(pollResp.ReproC))

	// The test must also be displayed on the AI job page.
	page, err := ctx.AuthGET(AccessUser, "/ai_job?id="+aiJobResp.ID)
	require.NoError(t, err)
	require.Contains(t, string(page), "C reproducer tests:")
	return extID, bug, pollResp
}

func TestAITestReproC(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	maintainers := []string{"maintainer@kernel.org"}
	extID, bug, pollResp := c.setupAITestReproC(t, maintainers...)

	// Complete the test job with a crash matching the bug title.
	jobDoneReq := &dashapi.JobDoneReq{
		ID:         pollResp.ID,
		Build:      *testBuild(2),
		CrashTitle: bug.Title,
	}
	require.NoError(t, c.globalClient.JobDone(jobDoneReq))

	// The newly added repro must have caused reporting of a reproducer.
	msg := c.pollEmailBug()
	require.NotNil(t, msg)

	bug, dbCrash, _ := c.loadBug(extID)
	require.True(t, bug.HasCRepro)
	require.True(t, bug.HeadHasCRepro)
	// The new primary crash must inherit the maintainers of the original crash.
	require.NotZero(t, dbCrash.ReproC)
	require.Equal(t, maintainers, dbCrash.Maintainers)

	// Verify that the reproducer link is reported in the email and serves the augmented C reproducer via HTTP.
	reproCLink := externalLink(c.ctx, textReproC, dbCrash.ReproC)
	require.Contains(t, msg.Body, reproCLink)
	wantReproC := []byte(fmt.Sprintf("// %v/bug?id=%v\nint main() { return 0; }",
		appURL(c.ctx), bug.keyHash(c.ctx)))
	c.checkURLContents(reproCLink, wantReproC)
}

func TestAITestReproCCrashMetadata(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	_, bug, pollResp := c.setupAITestReproC(t, "orig-maintainer@kernel.org")

	// Complete the test job with a different crash title carrying syz-ci recipients and guilty files.
	const newTitle = "KASAN: slab-use-after-free in downstream_fn"
	require.NoError(t, c.globalClient.JobDone(&dashapi.JobDoneReq{
		ID:          pollResp.ID,
		Build:       *testBuild(2),
		CrashTitle:  newTitle,
		CrashReport: []byte("downstream crash report"),
		CrashRecipients: dashapi.Recipients{
			{Address: mail.Address{Address: "downstream@kernel.org"}, Type: dashapi.To},
			{Address: mail.Address{Address: "downstream-cc@vger.kernel.org"}, Type: dashapi.Cc},
		},
		CrashGuiltyFiles: []string{"mm/slub.c"},
	}))

	newBug, err := findExistingBugForCrash(c.ctx, bug.Namespace, []string{newTitle})
	require.NoError(t, err)
	require.NotNil(t, newBug)
	newCrash, _, err := findCrashForBug(c.ctx, newBug)
	require.NoError(t, err)
	assert.Equal(t, []string{"downstream-cc@vger.kernel.org", "downstream@kernel.org"}, newCrash.Maintainers)
	assert.Equal(t, []string{"mm/slub.c"}, newCrash.ReportElements.GuiltyFiles)
}

func TestAutoTestReproC(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.KernelRepo = "git://syzkaller.org"
	c.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()
	bug, _, _ := c.loadBug(extID)

	c.pollAIWorkflow(t, ai.WorkflowReproC)

	jobCreateURL := fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx))
	values := url.Values{}
	values.Set("ai-job-create", string(ai.WorkflowReproC))
	_, err := c.AuthPOSTForm(AccessUser, jobCreateURL, values)
	require.NoError(t, err)

	aiJobResp := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, aiJobResp.ID)

	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: aiJobResp.ID,
		Results: map[string]any{
			"ReproC": "int main() { return 0; }",
		},
	})
	require.NoError(t, err)

	// Manager polls job with TestPatches = true -> should automatically get the JobTestPatch job.
	pollResp, err := c.globalClient.JobPoll(&dashapi.JobPollReq{
		Managers: map[string]dashapi.ManagerJobs{
			build.Manager: {TestPatches: true},
		},
	})
	require.NoError(t, err)
	require.Equal(t, dashapi.JobTestPatch, pollResp.Type)
	require.Equal(t, "int main() { return 0; }", string(pollResp.ReproC))

	// Complete the test job.
	require.NoError(t, c.globalClient.JobDone(&dashapi.JobDoneReq{
		ID:         pollResp.ID,
		Build:      *testBuild(2),
		CrashTitle: bug.Title,
	}))

	// Subsequent poll should not re-trigger testing for already finished repro job.
	pollResp2, err := c.globalClient.JobPoll(&dashapi.JobPollReq{
		Managers: map[string]dashapi.ManagerJobs{
			build.Manager: {TestPatches: true},
		},
	})
	require.NoError(t, err)
	require.Empty(t, pollResp2.ID)

	// Test edge case: AI job with empty ReproC result should not trigger a test job.
	crash2 := testCrash(build, 2)
	c.aiClient.ReportCrash(crash2)
	extID2 := c.aiClient.pollEmailExtID()
	bug2, _, _ := c.loadBug(extID2)

	jobCreateURL2 := fmt.Sprintf("/bug?id=%v", bug2.keyHash(c.ctx))
	values2 := url.Values{}
	values2.Set("ai-job-create", string(ai.WorkflowReproC))
	_, err = c.AuthPOSTForm(AccessUser, jobCreateURL2, values2)
	require.NoError(t, err)

	aiJobResp2 := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, aiJobResp2.ID)

	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: aiJobResp2.ID,
		Results: map[string]any{
			"ReproC": "",
		},
	})
	require.NoError(t, err)

	pollResp3, err := c.globalClient.JobPoll(&dashapi.JobPollReq{
		Managers: map[string]dashapi.ManagerJobs{
			build.Manager: {TestPatches: true},
		},
	})
	require.NoError(t, err)
	require.Empty(t, pollResp3.ID)

	// Test edge case: Closed bug should not trigger a test job.
	crash3 := testCrash(build, 3)
	c.aiClient.ReportCrash(crash3)
	extID3 := c.aiClient.pollEmailExtID()
	bug3, _, _ := c.loadBug(extID3)
	bugKey3 := bug3.key(c.ctx)

	jobCreateURL3 := fmt.Sprintf("/bug?id=%v", bug3.keyHash(c.ctx))
	values3 := url.Values{}
	values3.Set("ai-job-create", string(ai.WorkflowReproC))
	_, err = c.AuthPOSTForm(AccessUser, jobCreateURL3, values3)
	require.NoError(t, err)

	aiJobResp3 := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, aiJobResp3.ID)

	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: aiJobResp3.ID,
		Results: map[string]any{
			"ReproC": "int main() { return 0; }",
		},
	})
	require.NoError(t, err)

	// Close the bug before manager polls.
	bug3.Status = BugStatusFixed
	_, err = db.Put(c.ctx, bugKey3, bug3)
	require.NoError(t, err)

	pollResp4, err := c.globalClient.JobPoll(&dashapi.JobPollReq{
		Managers: map[string]dashapi.ManagerJobs{
			build.Manager: {TestPatches: true},
		},
	})
	require.NoError(t, err)
	require.Empty(t, pollResp4.ID)
}

func TestAutoTestBuglessReproC(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	otherBuild := testBuild(2)
	c.aiClient.UploadBuild(otherBuild)

	poll := func(manager string) *dashapi.JobPollResp {
		t.Helper()
		// Job generation is throttled, see throttleJobGeneration.
		c.advanceTime(2 * jobGenerationPeriod)
		return c.globalClient.pollSpecificJobs(manager, dashapi.ManagerJobs{TestPatches: true})
	}

	aiJobID := c.createManualReproCJob(t, url.Values{"KernelConfigManager": {build.Manager}})
	// This one must never be tested: there's no manager, so we don't know where to do it.
	// The most recent AI jobs are considered first, so it also must not prevent testing of the older one.
	c.advanceTime(time.Minute)
	c.createManualReproCJob(t, url.Values{"KernelConfig": {"custom config"}})

	require.Empty(t, poll(otherBuild.Manager).ID)
	pollResp := poll(build.Manager)
	require.NotEmpty(t, pollResp.ID)
	assert.Equal(t, dashapi.JobTestPatch, pollResp.Type)
	assert.Equal(t, build.Manager, pollResp.Manager)
	assert.Equal(t, "int main() { return 0; }", string(pollResp.ReproC))
	job, _ := c.loadSingleJob()
	assert.Equal(t, aiJobID, job.AIJobID)

	// The reproducer must be tested only once, regardless of whether the test has already finished.
	require.Empty(t, poll(build.Manager).ID)
	jobBuild := testBuild(3)
	jobBuild.Manager = build.Manager
	require.NoError(t, c.globalClient.JobDone(&dashapi.JobDoneReq{
		ID:          pollResp.ID,
		Build:       *jobBuild,
		CrashTitle:  "KASAN: use-after-free in foo",
		CrashReport: []byte("crash report"),
	}))
	require.Empty(t, poll(build.Manager).ID)

	bug, _, _ := c.loadBug(c.aiClient.pollEmailExtID())
	assert.Equal(t, "KASAN: use-after-free in foo", bug.Title)
	assert.True(t, bug.HasCRepro)
}

// createManualReproCJob creates a repro-c AI job that is not associated with any bug and
// completes it with a C reproducer.
func (ctx *Ctx) createManualReproCJob(t *testing.T, params url.Values) string {
	t.Helper()
	// Poll to make the workflow active.
	require.Empty(t, ctx.pollAIWorkflow(t, ai.WorkflowReproC).ID)

	values := url.Values{
		"ai-job-create":  {string(ai.WorkflowReproC)},
		"KernelRepo":     {"https://repo.test"},
		"KernelCommit":   {"123456"},
		"BugDescription": {"test bug"},
		"TargetArch":     {targets.AMD64},
	}
	maps.Copy(values, params)
	_, err := ctx.AuthPOSTForm(AccessUser, "/ains/ai", values)
	require.NoError(t, err)

	resp := ctx.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, resp.ID)
	require.NoError(t, ctx.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:      resp.ID,
		Results: map[string]any{"ReproC": "int main() { return 0; }"},
	}))
	return resp.ID
}

func TestAITestBuglessReproC(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	otherBuild := testBuild(2)
	c.aiClient.UploadBuild(otherBuild)

	jobURL := "/ai_job?id=" + c.createManualReproCJob(t, url.Values{"KernelConfigManager": {build.Manager}})
	page, err := c.AuthGET(AccessUser, jobURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), fmt.Sprintf("Default (%v)", build.Manager))
	for _, test := range []struct{ selected, want string }{
		{"", build.Manager},
		{otherBuild.Manager, otherBuild.Manager},
	} {
		_, err := c.AuthPOSTForm(AccessUser, jobURL, url.Values{"action": {"test_repro_c"}, "manager": {test.selected}})
		var httpErr *HTTPError
		require.ErrorAs(t, err, &httpErr)
		require.Equal(t, http.StatusFound, httpErr.Code)
		require.Equal(t, jobURL, httpErr.Headers.Get("Location"))

		pollResp := c.globalClient.pollSpecificJobs(test.want, dashapi.ManagerJobs{TestPatches: true})
		require.NotEmpty(t, pollResp.ID)
		page, err := c.AuthGET(AccessUser, jobURL)
		require.NoError(t, err)
		assert.Contains(t, string(page), fmt.Sprintf(`title="ains/">%v</td>`, test.want))
	}

	// Selecting an unknown manager must return 400.
	_, err = c.AuthPOSTForm(AccessUser, jobURL, url.Values{"action": {"test_repro_c"}, "manager": {"unknown-manager"}})
	expectFailureStatus(t, err, http.StatusBadRequest)

	// If the job was created with a custom config, there's no default manager.
	jobURL = "/ai_job?id=" + c.createManualReproCJob(t, url.Values{"KernelConfig": {"custom config"}})
	page, err = c.AuthGET(AccessUser, jobURL)
	require.NoError(t, err)
	assert.NotContains(t, string(page), "C reproducer tests:")
	assert.Contains(t, string(page), "Select manager...")
	_, err = c.AuthPOSTForm(AccessUser, jobURL, url.Values{"action": {"test_repro_c"}})
	expectFailureStatus(t, err, http.StatusBadRequest)
}

func TestAITestReproCErrors(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// Invalid action.
	values := url.Values{}
	values.Set("id", "non-existent-id")
	values.Set("action", "invalid_action")
	_, err := c.AuthPOSTForm(AccessUser, "/ai_job", values)
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	require.Equal(t, http.StatusNotFound, httpErr.Code)
}

func TestAIJobsErrorVisibility(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	crash := testCrashWithRepro(build, 1)
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	// Poll to make workflow active.
	c.pollAIWorkflow(t, ai.WorkflowPatching)

	// Create a job.
	jobID := c.createAIJob(extID, string(ai.WorkflowPatching), "")

	// Fail the job with an error.
	errText := "Some sensitive error message: password=123"
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    jobID,
		Error: errText,
	}))

	// Log a command error to create a history entry with an error.
	historyErrText := "Some sensitive history error: password=456"
	require.NoError(t, aidb.LogCommand(c.ctx, aidb.LogCommandArgs{
		JobID:         jobID,
		CommandSource: "email",
		CommandExtID:  "msg-id",
		User:          "reviewer@google.com",
		Action:        "upstream",
		Error:         historyErrText,
	}))

	// Upload a trajectory span with an error.
	trajectoryErrText := "Some sensitive trajectory error: password=789"
	require.NoError(t, c.agentClient.AITrajectoryLog(&dashapi.AITrajectoryReq{
		AgentName: "test-agent",
		JobID:     jobID,
		Span: &trajectory.Span{
			Seq:      0,
			Type:     trajectory.SpanFlow,
			Name:     string(ai.WorkflowPatching),
			Started:  c.mockedTime,
			Finished: c.mockedTime.Add(time.Minute),
			Error:    trajectoryErrText,
		},
	}))

	// 1. Check via GET /ai_job as Admin (should see all errors and Error column).
	respAdmin, err := c.AuthGET(AccessAdmin, fmt.Sprintf("/ai_job?id=%v", jobID))
	require.NoError(t, err)
	require.Contains(t, string(respAdmin), errText)
	require.Contains(t, string(respAdmin), historyErrText)
	require.Contains(t, string(respAdmin), trajectoryErrText)
	require.Contains(t, string(respAdmin), ">Error</a></th>")

	// 2. Check via GET /ai_job as User (should NOT see errors, but see placeholder, and NO Error column).
	respUser, err := c.AuthGET(AccessUser, fmt.Sprintf("/ai_job?id=%v", jobID))
	require.NoError(t, err)
	require.NotContains(t, string(respUser), errText)
	require.NotContains(t, string(respUser), historyErrText)
	require.NotContains(t, string(respUser), trajectoryErrText)
	require.Contains(t, string(respUser), aiErrorPlaceholder)
	require.NotContains(t, string(respUser), ">Error</a></th>")

	// 3. Check JSON output as Admin.
	respAdminJSON, err := c.AuthGET(AccessAdmin, fmt.Sprintf("/ai_job?id=%v&json=1", jobID))
	require.NoError(t, err)
	require.Contains(t, string(respAdminJSON), errText)

	// 4. Check JSON output as User (should NOT see error, but see placeholder).
	respUserJSON, err := c.AuthGET(AccessUser, fmt.Sprintf("/ai_job?id=%v&json=1", jobID))
	require.NoError(t, err)
	require.NotContains(t, string(respUserJSON), errText)
	require.Contains(t, string(respUserJSON), aiErrorPlaceholder)

	// 5. Check via GET /ains/ai (summary page) as Admin (should see error and Error column).
	respSummaryAdmin, err := c.AuthGET(AccessAdmin, "/ains/ai")
	require.NoError(t, err)
	require.Contains(t, string(respSummaryAdmin), errText)
	require.Contains(t, string(respSummaryAdmin), ">Error</a></th>")

	// 6. Check via GET /ains/ai (summary page) as User (should NOT see error or
	// placeholder, and NO Error column).
	respSummaryUser, err := c.AuthGET(AccessUser, "/ains/ai")
	require.NoError(t, err)
	require.NotContains(t, string(respSummaryUser), errText)
	require.NotContains(t, string(respSummaryUser), aiErrorPlaceholder)
	require.NotContains(t, string(respSummaryUser), ">Error</a></th>")
	// 7. Check bug page as Admin (should see error and Error column).
	bug, _, _ := c.loadBug(extID)
	bugURL := fmt.Sprintf("/bug?id=%v", bug.keyHash(c.ctx))
	respBugAdmin, err := c.AuthGET(AccessAdmin, bugURL)
	require.NoError(t, err)
	require.Contains(t, string(respBugAdmin), errText)
	require.Contains(t, string(respBugAdmin), ">Error</a></th>")

	// 8. Check bug page as User (should NOT see error or placeholder, and NO Error column).
	respBugUser, err := c.AuthGET(AccessUser, bugURL)
	require.NoError(t, err)
	require.NotContains(t, string(respBugUser), errText)
	require.NotContains(t, string(respBugUser), aiErrorPlaceholder)
	require.NotContains(t, string(respBugUser), ">Error</a></th>")
}

func TestAIGraphBuilders(t *testing.T) {
	jan := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	feb := time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC)

	checkCol := func(col uiGraphColumn, hint string, ann float32, vals ...float32) {
		require.Equal(t, hint, col.Hint)
		require.Equal(t, ann, col.Annotation)
		require.Len(t, col.Vals, len(vals))
		for i, v := range vals {
			require.Equal(t, v, col.Vals[i].Val)
		}
	}

	// Token and job type token graph tests.
	tokenStats := []*aidb.MonthlyTokenStat{
		{Type: "patching", Model: "gemini-2.5-pro", Month: jan, TotalTokens: 1000},
		{Type: "repro-c", Model: "gemini-2.5-pro", Month: jan, TotalTokens: 250},
		{Type: "repro-c", Model: "gemini-2.0-flash", Month: jan, TotalTokens: 600},
		{Type: "repro-c", Model: "gemini-2.5-pro", Month: feb, TotalTokens: 2400},
	}
	tokenGraph := createAITokenGraph(tokenStats)
	require.Len(t, tokenGraph.Headers, 2)
	require.Equal(t, "gemini-2.0-flash", tokenGraph.Headers[0].Name)
	require.Equal(t, "gemini-2.5-pro", tokenGraph.Headers[1].Name)
	require.Len(t, tokenGraph.Columns, 2)
	checkCol(tokenGraph.Columns[0], "Jan-26", 1850, 600, 1250)
	checkCol(tokenGraph.Columns[1], "Feb-26", 2400, 0, 2400)

	jobTypeTokenGraph := createAIJobTypeTokenGraph(tokenStats)
	require.Len(t, jobTypeTokenGraph.Headers, 2)
	require.Equal(t, "patching", jobTypeTokenGraph.Headers[0].Name)
	require.Equal(t, "repro-c", jobTypeTokenGraph.Headers[1].Name)
	require.Len(t, jobTypeTokenGraph.Columns, 2)
	checkCol(jobTypeTokenGraph.Columns[0], "Jan-26", 1850, 1000, 850)
	checkCol(jobTypeTokenGraph.Columns[1], "Feb-26", 2400, 0, 2400)

	// Finished jobs and job types graph test.
	jobTypeStats := []*aidb.MonthlyJobTypeStat{
		{Type: "patching", Month: jan, Count: 1},
		{Type: "repro-c", Month: feb, Count: 2},
	}
	finishedGraph := createAIFinishedJobsGraph(jobTypeStats)
	require.Len(t, finishedGraph.Headers, 1)
	require.Equal(t, "Finished Jobs", finishedGraph.Headers[0].Name)
	require.Len(t, finishedGraph.Columns, 2)
	checkCol(finishedGraph.Columns[0], "Jan-26", 1, 1)
	checkCol(finishedGraph.Columns[1], "Feb-26", 2, 2)

	jobTypesGraph := createAIJobTypesGraph(jobTypeStats)
	require.Len(t, jobTypesGraph.Headers, 2)
	require.Equal(t, "patching", jobTypesGraph.Headers[0].Name)
	require.Equal(t, "repro-c", jobTypesGraph.Headers[1].Name)
	require.Len(t, jobTypesGraph.Columns, 2)
	checkCol(jobTypesGraph.Columns[0], "Jan-26", 1, 1, 0)
	checkCol(jobTypesGraph.Columns[1], "Feb-26", 2, 0, 2)
}

func TestAIGraphsEndpoint(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	// Public and regular users cannot access the graphs page.
	_, err := c.AuthGET(AccessPublic, "/ains/graph/ai")
	require.Error(t, err)
	_, err = c.AuthGET(AccessUser, "/ains/graph/ai")
	require.Error(t, err)

	// Admin can access the page.
	respAdmin, err := c.AuthGET(AccessAdmin, "/ains/graph/ai")
	require.NoError(t, err)
	require.Contains(t, string(respAdmin), "Total Token Consumption (Per Model)")

	// Non-AI namespace is rejected even for admin.
	_, err = c.AuthGET(AccessAdmin, "/test1/graph/ai")
	require.Error(t, err)
}

func TestWorkflowsForBugReproC(t *testing.T) {
	c := NewCtx(t)
	defer c.Close()

	now := timeNow(c.ctx)
	base := func() *Bug {
		return &Bug{
			Namespace: "ains",
			Title:     "kernel BUG at mm/page_alloc.c",
			Status:    BugStatusOpen,
			HasReport: true,
			FirstTime: now.Add(-19 * time.Hour),
			LastTime:  now.Add(-19 * time.Hour),
		}
	}
	withPatch := func(age time.Duration) func(*Bug) {
		return func(b *Bug) {
			b.DiscussionInfo = []BugDiscussionInfo{{
				Source:  "lore",
				Summary: DiscussionSummary{LastPatchMessage: now.Add(-age)},
			}}
		}
	}

	tests := []struct {
		name string
		mod  func(*Bug)
		want bool
	}{
		{name: "eligible", want: true},
		{name: "too young (<=18h)", mod: func(b *Bug) { b.FirstTime = now.Add(-18 * time.Hour) }},
		{name: "stale (>30d)", mod: func(b *Bug) { b.LastTime = now.Add(-31 * 24 * time.Hour) }},
		{name: "has C repro", mod: func(b *Bug) { b.HasCRepro = true }},
		{name: "no report", mod: func(b *Bug) { b.HasReport = false }},
		{name: "fixed", mod: func(b *Bug) { b.Status = BugStatusFixed }},
		{name: "commits", mod: func(b *Bug) { b.Commits = []string{"fix"} }},
		{name: "INFO: prefix", mod: func(b *Bug) { b.Title = "INFO: task hung in foo" }},
		{
			name: "panic: prefix (userspace syzkaller panic)",
			mod:  func(b *Bug) { b.Title = "panic: runtime error: floating point error" },
		},
		{
			name: "go runtime error",
			mod:  func(b *Bug) { b.Title = "go runtime error: slice bounds out of range" },
		},
		{name: "SYZFAIL", mod: func(b *Bug) { b.Title = "SYZFAIL: something failed" }},
		{name: "SYZFATAL", mod: func(b *Bug) { b.Title = "SYZFATAL: unit test error" }},
		{name: "build error", mod: func(b *Bug) { b.Title = "bpf build error" }},
		{name: "boot error", mod: func(b *Bug) { b.Title = "riscv/fixes boot error: can't ssh into the instance" }},
		{name: "test error", mod: func(b *Bug) { b.Title = "upstream test error: WARNING in __queue_work" }},
		{name: "no output", mod: func(b *Bug) { b.Title = "no output from test machine" }},
		{name: "lost connection", mod: func(b *Bug) { b.Title = "lost connection to test machine" }},
		{name: "unexpected reboot", mod: func(b *Bug) { b.Title = "unexpected kernel reboot" }},
		{name: "corrupted report", mod: func(b *Bug) { b.Title = corruptedReportTitle }},
		{name: "suppressed report", mod: func(b *Bug) { b.Title = suppressedReportTitle }},
		{name: "soft lockup hang", mod: func(b *Bug) { b.Title = "BUG: soft lockup in foo" }},
		{name: "KCSAN data race", mod: func(b *Bug) { b.Title = "KCSAN: data-race in foo / bar" }},
		{name: "KCSAN assert", mod: func(b *Bug) { b.Title = "KCSAN: assert: race in foo" }},
		{
			name: "kernel panic allowed",
			mod:  func(b *Bug) { b.Title = "kernel panic: Fatal exception" },
			want: true,
		},
		{
			name: "INFORMATION prefix allowed",
			mod:  func(b *Bug) { b.Title = "INFORMATION leak in sys_bar" },
			want: true,
		},
		{name: "WARNING prefix allowed", mod: func(b *Bug) { b.Title = "WARNING in sys_bar" }, want: true},
		{name: "recent patch candidate", mod: withPatch(5 * 24 * time.Hour)},
		{name: "old patch candidate allowed", mod: withPatch(31 * 24 * time.Hour), want: true},
		{name: "non-AI namespace", mod: func(b *Bug) { b.Namespace = "test2" }},
		{name: "AI namespace without AutoReproC", mod: func(b *Bug) { b.Namespace = "access-public" }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := base()
			if tc.mod != nil {
				tc.mod(b)
			}
			got := workflowsForBug(c.ctx, b, false)
			require.Equal(t, tc.want, got[ai.WorkflowReproC])
		})
	}

	t.Run("manual overrides all", func(t *testing.T) {
		b := &Bug{
			Namespace: "test2",
			Status:    BugStatusFixed,
			Commits:   []string{"fix"},
			HasCRepro: true,
			HasReport: false,
			LastTime:  now.Add(-31 * 24 * time.Hour),
			Title:     "INFO: task hung in foo",
		}
		withPatch(5 * 24 * time.Hour)(b)
		got := workflowsForBug(c.ctx, b, true)
		require.True(t, got[ai.WorkflowReproC])
	})

	t.Run("fix bisection requires 30 days unless manual", func(t *testing.T) {
		b := base()
		require.True(t, workflowsForBug(c.ctx, b, true)[ai.WorkflowBisectFix])
		require.False(t, workflowsForBug(c.ctx, b, false)[ai.WorkflowBisectFix])
	})
}

func TestWorkflowsForBugBisectCause(t *testing.T) {
	c := NewCtx(t)
	defer c.Close()

	for _, tc := range []struct {
		name string
		mod  func(*Bug)
		want bool
	}{
		{name: "eligible", want: true},
		{name: "no report", mod: func(b *Bug) { b.HasReport = false }},
		{name: "fixed", mod: func(b *Bug) { b.Status = BugStatusFixed }},
		{name: "commits", mod: func(b *Bug) { b.Commits = []string{"fix"} }},
		// The title filter is shared with repro-c, see TestWorkflowsForBugReproC for the other titles.
		{name: "SYZFAIL", mod: func(b *Bug) { b.Title = "SYZFAIL: something failed" }},
		// KCSAN bugs are skipped for bisect-cause as well.
		{name: "KCSAN data race", mod: func(b *Bug) { b.Title = "KCSAN: data-race in foo / bar" }},
		{name: "KCSAN assert", mod: func(b *Bug) { b.Title = "KCSAN: assert: race in foo" }},
		{name: "KCSAN unknown", mod: func(b *Bug) { b.Title = "KCSAN: unknown race in foo" }},
		// These are skipped for repro-c only.
		{name: "INFO", mod: func(b *Bug) { b.Title = "INFO: task hung in foo" }, want: true},
		{name: "hang", mod: func(b *Bug) { b.Title = "BUG: soft lockup in foo" }, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Bug{
				Namespace: "ains",
				Title:     "KASAN: slab-use-after-free in foo",
				Status:    BugStatusOpen,
				HasReport: true,
			}
			if tc.mod != nil {
				tc.mod(b)
			}
			assert.Equal(t, tc.want, workflowsForBug(c.ctx, b, false)[ai.WorkflowBisectCause])
		})
	}
	t.Run("manual overrides all", func(t *testing.T) {
		b := &Bug{Namespace: "test2", Status: BugStatusFixed}
		assert.True(t, workflowsForBug(c.ctx, b, true)[ai.WorkflowBisectCause])
		kcsanBug := &Bug{
			Namespace: "ains",
			Title:     "KCSAN: data-race in foo / bar",
			Status:    BugStatusOpen,
			HasReport: true,
		}
		assert.True(t, workflowsForBug(c.ctx, kcsanBug, true)[ai.WorkflowBisectCause])
	})
}

func TestAutoCreateReproCJob(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	crash.Title = "kernel BUG at mm/page_alloc.c"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailBug()

	// Initially (< 18h), pollAIWorkflow should not create a repro-c job.
	resp := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.Empty(t, resp.ID)

	// Advance time past 18 hours (and the daily AIJobCheck date) so the bug becomes eligible.
	c.advanceTime(25 * time.Hour)

	// Attempt 1: job is created and assigned.
	resp1 := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, resp1.ID)
	require.Equal(t, string(ai.WorkflowReproC), resp1.Workflow)
	require.Equal(t, crash.Title, resp1.Args["BugTitle"])

	// Another poll should return nothing because the job is running.
	resp2 := c.pollAIJob(t, "agent-2", dashapi.AIWorkflow{Type: ai.WorkflowReproC, Name: string(ai.WorkflowReproC)})
	require.Empty(t, resp2.ID)

	// Job 1 fails with an error.
	err := c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    resp1.ID,
		Error: "kernel build failed",
	})
	require.NoError(t, err)

	// Immediately after failure (within backoff), no new job should be created.
	resp = c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.Empty(t, resp.ID)

	// Advance time past 1st retry backoff (24 hours).
	c.advanceTime(25 * time.Hour)

	// Attempt 2: job is created again.
	respRetry := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, respRetry.ID)
	require.NotEqual(t, resp1.ID, respRetry.ID)

	// Job 2 also fails with an error.
	err = c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID:    respRetry.ID,
		Error: "kernel build failed again",
	})
	require.NoError(t, err)

	// Advance time past 2nd retry backoff (48 hours).
	c.advanceTime(49 * time.Hour)

	// Attempt 3: maxAutoReproCAttempts (2) reached, so no new job is created automatically.
	resp3 := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.Empty(t, resp3.ID)

	// Manual job creation should still succeed.
	bugs, _, err := loadAllBugs(c.ctx, nil)
	require.NoError(t, err)
	require.Len(t, bugs, 1)

	jobCreateURL := fmt.Sprintf("/bug?id=%v", bugs[0].keyHash(c.ctx))
	values := url.Values{}
	values.Set("ai-job-create", string(ai.WorkflowReproC))
	_, err = c.AuthPOSTForm(AccessUser, jobCreateURL, values)
	require.NoError(t, err)

	manualResp := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.NotEmpty(t, manualResp.ID)
}

func TestPendingWorkflowsForBugAbortedJob(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	crash.Title = "kernel BUG at mm/page_alloc.c"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailBug()

	c.advanceTime(49 * time.Hour)

	bugs, _, err := loadAllBugs(c.ctx, nil)
	require.NoError(t, err)
	require.Len(t, bugs, 1)
	bug := bugs[0]
	bugKey := bug.key(c.ctx)

	// Before any jobs, repro-c should be pending.
	pending, err := pendingWorkflowsForBug(c.ctx, bug, bugKey)
	require.NoError(t, err)
	require.Contains(t, pending, string(ai.WorkflowReproC))

	// Create a job that was aborted before ever being started (Started is NULL).
	_, err = aidb.CreateJob(c.ctx, &aidb.Job{
		Type:      ai.WorkflowReproC,
		Workflow:  string(ai.WorkflowReproC),
		Namespace: "ains",
		BugID:     spanner.NullString{StringVal: bug.keyHash(c.ctx), Valid: true},
		Finished:  spanner.NullTime{Time: timeNow(c.ctx), Valid: true},
		Error:     "Aborted: timeout before start",
		Aborted:   true,
	})
	require.NoError(t, err)

	// Since job was created at timeNow, exponential backoff (24h) must apply
	// based on job.Created (even though job.Started is NULL), so repro-c is suppressed.
	pending, err = pendingWorkflowsForBug(c.ctx, bug, bugKey)
	require.NoError(t, err)
	require.NotContains(t, pending, string(ai.WorkflowReproC))

	// Advance past the 24h backoff window.
	c.advanceTime(25 * time.Hour)

	// Now it should be retried automatically (attempt 2).
	pending, err = pendingWorkflowsForBug(c.ctx, bug, bugKey)
	require.NoError(t, err)
	require.Contains(t, pending, string(ai.WorkflowReproC))

	// A non-aborted failure brings total attempts to 2 (48h backoff),
	// but only 1 non-aborted failure, so it must not exhaust maxAutoReproCAttempts (2).
	createFailedJob := func(errMsg string) {
		_, err = aidb.CreateJob(c.ctx, &aidb.Job{
			Type:      ai.WorkflowReproC,
			Workflow:  string(ai.WorkflowReproC),
			Namespace: "ains",
			BugID:     spanner.NullString{StringVal: bug.keyHash(c.ctx), Valid: true},
			Started:   spanner.NullTime{Time: timeNow(c.ctx), Valid: true},
			Finished:  spanner.NullTime{Time: timeNow(c.ctx), Valid: true},
			Error:     errMsg,
		})
		require.NoError(t, err)
	}
	createFailedJob("repro failed")
	c.advanceTime(25 * time.Hour)
	pending, err = pendingWorkflowsForBug(c.ctx, bug, bugKey)
	require.NoError(t, err)
	require.NotContains(t, pending, string(ai.WorkflowReproC))

	c.advanceTime(24 * time.Hour)
	pending, err = pendingWorkflowsForBug(c.ctx, bug, bugKey)
	require.NoError(t, err)
	require.Contains(t, pending, string(ai.WorkflowReproC))

	// A 2nd non-aborted failure reaches maxAutoReproCAttempts (2) and caps retries permanently.
	createFailedJob("repro failed again")
	c.advanceTime(100 * time.Hour)
	pending, err = pendingWorkflowsForBug(c.ctx, bug, bugKey)
	require.NoError(t, err)
	require.NotContains(t, pending, string(ai.WorkflowReproC))
}

func TestAutoCreateReproCLimit(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))

	const totalBugs = maxAutoReproCJobs + 2
	for i := range totalBugs {
		crash := testCrash(build, 1)
		crash.Title = fmt.Sprintf("kernel BUG at mm/page_alloc_%d.c", i)
		_, err := c.aiClient.ReportCrash(crash)
		require.NoError(t, err)
		c.aiClient.pollEmailBug()
	}

	// Advance time past 48 hours so all bugs become eligible.
	c.advanceTime(49 * time.Hour)

	reproCFlow := dashapi.AIWorkflow{Type: ai.WorkflowReproC, Name: string(ai.WorkflowReproC)}

	// Poll maxAutoReproCJobs with distinct agent names. All should be auto-created and assigned.
	var jobIDs []string
	for i := range maxAutoReproCJobs {
		resp := c.pollAIJob(t, fmt.Sprintf("agent-%d", i), reproCFlow)
		require.NotEmpty(t, resp.ID)
		require.Equal(t, string(ai.WorkflowReproC), resp.Workflow)
		jobIDs = append(jobIDs, resp.ID)
	}

	counts, err := aidb.CountUnfinishedJobs(c.ctx, "ains")
	require.NoError(t, err)
	require.Equal(t, int64(maxAutoReproCJobs), counts[ai.WorkflowReproC])

	// With maxAutoReproCJobs unfinished jobs in progress, no new repro-c job should be auto-created,
	// while other limited workflows (like bisect-cause) still have independent quota.
	bisectFlow := dashapi.AIWorkflow{Type: ai.WorkflowBisectCause, Name: string(ai.WorkflowBisectCause)}
	resp := c.pollAIJob(t, fmt.Sprintf("agent-%d", maxAutoReproCJobs), reproCFlow)
	require.Empty(t, resp.ID)
	resp = c.pollAIJob(t, fmt.Sprintf("agent-%d-bisect", maxAutoReproCJobs), reproCFlow, bisectFlow)
	require.NotEmpty(t, resp.ID)
	require.Equal(t, string(ai.WorkflowBisectCause), resp.Workflow)

	counts, err = aidb.CountUnfinishedJobs(c.ctx, "ains")
	require.NoError(t, err)
	require.Equal(t, int64(maxAutoReproCJobs), counts[ai.WorkflowReproC])
	require.Equal(t, int64(1), counts[ai.WorkflowBisectCause])

	// Finishing one job frees a slot for the next eligible bug.
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: jobIDs[0], Error: "failed"}))
	resp = c.pollAIJob(t, fmt.Sprintf("agent-%d", maxAutoReproCJobs+1), reproCFlow)
	require.NotEmpty(t, resp.ID)
	require.Equal(t, string(ai.WorkflowReproC), resp.Workflow)

	// Back at the limit again.
	resp = c.pollAIJob(t, fmt.Sprintf("agent-%d", maxAutoReproCJobs+2), reproCFlow)
	require.Empty(t, resp.ID)
}

func TestAutoCreateAIJobUnsupportedArch(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	s390xBuild := testBuild(1)
	s390xBuild.Arch = targets.S390x
	s390xBuild.VMArch = targets.S390x
	c.aiClient.UploadBuild(s390xBuild)

	crash := testCrash(s390xBuild, 1)
	crash.Title = "KASAN: slab-use-after-free Write in dev_config"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailBug()

	c.advanceTime(49 * time.Hour)

	// Neither repro-c nor assessment-security should be auto-created for s390x.
	resp := c.pollAIWorkflow(t, ai.WorkflowReproC)
	require.Empty(t, resp.ID)
	resp = c.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity)
	require.Empty(t, resp.ID)
}

func TestAutoCreateAIJobRiscV64(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	riscvBuild := testBuild(1)
	riscvBuild.Arch = targets.RiscV64
	riscvBuild.VMArch = targets.RiscV64
	c.aiClient.UploadBuild(riscvBuild)

	crash := testCrash(riscvBuild, 1)
	crash.Title = "KASAN: slab-use-after-free Write in dev_config"
	c.aiClient.ReportCrash(crash)
	c.aiClient.pollEmailBug()

	resp := c.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity)
	require.NotEmpty(t, resp.ID)
	assert.Equal(t, targets.RiscV64, resp.Args["TargetArch"])
	assert.Equal(t, targets.RiscV64, resp.Args["TargetVMArch"])
}

func TestAIAssessmentSecurityRootCause(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	// Use a known repo, so that source references are linkified.
	build.KernelRepo = "https://github.com/google/syzkaller"
	c.aiClient.UploadBuild(build)

	crash := testCrash(build, 1)
	crash.Title = "KASAN: slab-use-after-free Write in dev_config"
	c.aiClient.ReportCrash(crash)
	initialMsg := c.aiClient.pollEmailBug()
	require.NotContains(t, initialMsg.Body, "AI-generated root cause summary:")
	_, extID, err := email.RemoveAddrContext(initialMsg.Sender)
	require.NoError(t, err)

	resp := c.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity)
	require.NotEmpty(t, resp.ID)
	require.Equal(t, string(ai.WorkflowAssessmentSecurity), resp.Workflow)

	summary := "A use-after-free occurs in dev_config() because dev_release() frees " +
		"the device while config_write() holds an uncounted pointer."
	analysis := `Detailed analysis:
1. Thread A opens the device and calls write().
2. Thread B unregisters the device, freeing struct my_dev (drivers/foo/dev.c:123).
3. Thread A dereferences the freed struct my_dev in dev_config().`
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: resp.ID,
		Results: map[string]any{
			"Exploitable":       true,
			"RootCauseSummary":  summary,
			"RootCauseAnalysis": analysis,
		},
	}))

	// Report a reproducer so syzbot sends a second email report and verify the AI root cause snippet is included.
	crashWithRepro := testCrashWithRepro(build, 1)
	crashWithRepro.Title = crash.Title
	c.aiClient.ReportCrash(crashWithRepro)
	reproMsg := c.aiClient.pollEmailBug()
	bug, dbCrash, dbBuild := c.loadBug(extID)
	require.Equal(t, BugAIRootCause{
		Summary:      summary,
		KernelRepo:   build.KernelRepo,
		KernelCommit: build.KernelCommit,
		Text:         bug.AIRootCause.Text,
	}, bug.AIRootCause)
	require.NotZero(t, bug.AIRootCause.Text)
	rootCauseLink := aiRootCauseLink(c.ctx, extID)
	require.Equal(t, fmt.Sprintf("%v/x/ai_root_cause?x=%v", appURL(c.ctx), extID), rootCauseLink)
	// The short link redirects to the bug page.
	_, err = c.GET(rootCauseLink)
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	require.Equal(t, http.StatusFound, httpErr.Code)
	bugPageLink := httpErr.Headers.Get("Location")
	require.Equal(t, fmt.Sprintf("/bug?extid=%v&ai_root_cause=1#ai-root-cause", extID), bugPageLink)

	// External reportings get the full analysis text.
	rep := new(dashapi.BugReport)
	require.NoError(t, fillBugReport(c.ctx, rep, bug, &bug.Reporting[0], dbBuild))
	require.Equal(t, &dashapi.AIRootCause{
		Summary:      summary,
		Analysis:     analysis,
		Link:         rootCauseLink,
		KernelRepo:   build.KernelRepo,
		KernelCommit: build.KernelCommit,
	}, rep.AIRootCause)

	// The bug page shows the summary and the full analysis with file:line references linkified.
	// The full analysis is expanded only when the page is opened via the AI root cause link.
	aiBlock := func(link string) (string, string) {
		page, err := c.GET(link)
		require.NoError(t, err)
		_, block, found := strings.Cut(html.UnescapeString(string(page)), `id="ai-root-cause"`)
		require.True(t, found)
		head, _, _ := strings.Cut(block, "Full AI root cause analysis")
		return head, block
	}
	checkAnalysis := func(block string) {
		require.Contains(t, block, summary)
		require.Contains(t, block, fmt.Sprintf("<a href=\"%v\">%v</a>",
			vcs.CommitLink(build.KernelRepo, build.KernelCommit), build.KernelCommit[:12]))
		require.Contains(t, block, fmt.Sprintf(`(<a href="%v">drivers/foo/dev.c:123</a>)`,
			vcs.FileLink(build.KernelRepo, build.KernelCommit, "drivers/foo/dev.c", 123)))
	}
	head, block := aiBlock("/bug?extid=" + extID)
	require.Contains(t, head, "collapsible-hide")
	checkAnalysis(block)
	head, block = aiBlock(bugPageLink)
	require.Contains(t, head, "collapsible-show")
	checkAnalysis(block)

	crashLogLink := externalLink(c.ctx, textCrashLog, dbCrash.Log)
	kernelConfigLink := externalLink(c.ctx, textKernelConfig, dbBuild.KernelConfig)
	reproSyzLink := externalLink(c.ctx, textReproSyz, dbCrash.ReproSyz)
	reproCLink := externalLink(c.ctx, textReproC, dbCrash.ReproC)
	creditEmail, err := email.AddAddrContext(ownEmail(c.ctx), extID)
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf(`syzbot has found a reproducer for the following issue on:

HEAD commit:    111111111111 kernel_commit_title1
git tree:       https://github.com/google/syzkaller branch1
console output: %[2]v
kernel config:  %[3]v
dashboard link: %[4]v/bug?extid=%[1]v
compiler:       compiler1
syz repro:      %[5]v
C reproducer:   %[6]v

AI-generated root cause summary:
A use-after-free occurs in dev_config() because dev_release() frees the device
while config_write() holds an uncounted pointer.

full analysis:  %[7]v

IMPORTANT: if you fix the issue, please add the following tag to the commit:
Reported-by: %[8]v

report1

---
If you want syzbot to run the reproducer, reply with:
#syz test: git://repo/address.git branch-or-commit-hash
If you attach or paste a git patch, syzbot will apply it before testing.
`, extID, crashLogLink, kernelConfigLink, appURL(c.ctx), reproSyzLink, reproCLink, rootCauseLink, creditEmail),
		reproMsg.Body)

	// Marking the job as correct keeps everything as is.
	jobURL := fmt.Sprintf("/ai_job?id=%v", resp.ID)
	values := url.Values{"action": {"set_correctness"}, "correct": {aiCorrectnessCorrect}}
	_, err = c.POSTForm(jobURL, values)
	require.NoError(t, err)
	_, block = aiBlock(bugPageLink)
	checkAnalysis(block)

	// Marking the job as incorrect drops the root cause from the bug,
	// and the already published link says that it's no longer available.
	c.advanceTime(time.Second)
	values.Set("correct", aiCorrectnessIncorrect)
	_, err = c.POSTForm(jobURL, values)
	require.NoError(t, err)
	_, block = aiBlock(bugPageLink)
	require.Contains(t, block, "no longer available")
	require.NotContains(t, block, summary)
	// The text entity is never deleted.
	_, _, err = getText(c.ctx, textAIRootCause, bug.AIRootCause.Text)
	require.NoError(t, err)
}

func TestAIRootCauseSubsystems(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	c.setSubsystems("ains", []*subsystem.Subsystem{
		{
			Name:      "mm",
			PathRules: []subsystem.PathRule{{IncludeRegexp: `^mm/`}},
			Lists:     []string{"mm@list.com"},
		},
		{
			Name:      "foo",
			PathRules: []subsystem.PathRule{{IncludeRegexp: `^drivers/foo/`}},
			Lists:     []string{"foo@list.com"},
		},
		{
			Name:      "bar",
			PathRules: []subsystem.PathRule{{IncludeRegexp: `^drivers/bar/`}},
			Lists:     []string{"bar@list.com"},
		},
	}, 1)

	build := testBuild(1)
	build.KernelRepo = "https://github.com/google/syzkaller"
	c.aiClient.UploadBuild(build)

	reportBug := func(id int, guiltyFile string) (sender, extID string) {
		crash := testCrash(build, id)
		crash.Title = fmt.Sprintf("KASAN: slab-use-after-free Write in dev_config%d", id)
		crash.GuiltyFiles = []string{guiltyFile}
		c.aiClient.ReportCrash(crash)
		msg := c.aiClient.pollEmailBug()
		_, extID, err := email.RemoveAddrContext(msg.Sender)
		require.NoError(t, err)
		return msg.Sender, extID
	}

	finishAssessment := func(files ...string) string {
		resp := c.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity)
		require.NotEmpty(t, resp.ID)
		require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
			ID: resp.ID,
			Results: map[string]any{
				"Exploitable":       true,
				"RootCauseSummary":  "UAF summary.",
				"RootCauseAnalysis": "Detailed analysis.",
				"RootCauseFiles":    files,
			},
		}))
		return resp.ID
	}

	// Crash manifests in mm/slub.c, but AI root cause identifies drivers/foo/dev.c.
	_, extID := reportBug(1, "mm/slub.c")
	expectLabels(t, c.aiClient, extID, "subsystems:mm")

	jobID := finishAssessment("drivers/foo/dev.c")
	expectLabels(t, c.aiClient, extID, "subsystems:foo")

	bug, _, dbBuild := c.loadBug(extID)
	assert.Equal(t, []string{"drivers/foo/dev.c"}, bug.AIRootCause.Files)
	rep := new(dashapi.BugReport)
	require.NoError(t, fillBugReport(c.transformContext(c.ctx), rep, bug, &bug.Reporting[0], dbBuild))
	assert.Contains(t, rep.Maintainers, "foo@list.com")
	assert.NotContains(t, rep.Maintainers, "mm@list.com")

	// Subsequent reproducers and periodic refreshes preserve the AI-inferred subsystem.
	crashWithRepro := testCrashWithRepro(build, 1)
	crashWithRepro.Title = bug.Title
	crashWithRepro.GuiltyFiles = []string{"mm/slub.c"}
	c.aiClient.ReportCrash(crashWithRepro)
	c.aiClient.pollEmailBug()
	expectLabels(t, c.aiClient, extID, "subsystems:foo")

	c.advanceTime(openBugsUpdateTime + time.Hour)
	_, err := c.AuthGET(AccessAdmin, "/cron/refresh_subsystems")
	require.NoError(t, err)
	expectLabels(t, c.aiClient, extID, "subsystems:foo")

	// Marking the job as incorrect reverts to crash-inferred subsystems.
	_, err = c.POSTForm("/ai_job?id="+jobID, url.Values{
		"action":  {"set_correctness"},
		"correct": {aiCorrectnessIncorrect},
	})
	require.NoError(t, err)
	expectLabels(t, c.aiClient, extID, "subsystems:mm")

	// Manually set subsystems are not overwritten by AI root cause files.
	sender2, extID2 := reportBug(2, "mm/slub.c")
	c.incomingEmail(sender2, "#syz set subsystems: bar", EmailOptFrom("user@kernel.org"))
	finishAssessment("drivers/foo/dev.c")
	expectLabels(t, c.aiClient, extID2, "subsystems:bar")

	// Unmatched RootCauseFiles fall back to crash-inferred subsystems.
	_, extID3 := reportBug(3, "mm/slub.c")
	finishAssessment("unknown/file.c")
	expectLabels(t, c.aiClient, extID3, "subsystems:mm")
}

func TestAIPriorResultsPassedToJobs(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	c.aiClient.UploadBuild(build)
	crash := testCrashWithRepro(build, 1)
	crash.Title = "KASAN: slab-use-after-free Write in dev_config"
	c.aiClient.ReportCrash(crash)
	extID := c.aiClient.pollEmailExtID()

	createAndPoll := func(typ ai.WorkflowType) *dashapi.AIJobPollResp {
		wf := dashapi.AIWorkflow{Type: typ, Name: string(typ)}
		jobID := c.createAIJob(extID, string(typ), "")
		resp := c.pollAIJob(t, string(typ)+"-agent", wf)
		require.Equal(t, jobID, resp.ID)
		return resp
	}
	stopJob := func(id string) {
		require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: id, Error: "stopped"}))
	}

	// Register the bisect-cause, patching, and repro-c workflows on separate agents so that their jobs
	// can be created manually (polls replace the set of workflows registered for the polling agent).
	// The bisect poll also creates a bisect-cause job for the new bug, before any prior results exist.
	bisectWf := dashapi.AIWorkflow{Type: ai.WorkflowBisectCause, Name: string(ai.WorkflowBisectCause)}
	resp := c.pollAIJob(t, string(ai.WorkflowBisectCause)+"-agent", bisectWf)
	require.NotEmpty(t, resp.ID)
	assert.NotContains(t, resp.Args, "RootCauseAnalysis")
	stopJob(resp.ID)

	for _, typ := range []ai.WorkflowType{ai.WorkflowPatching, ai.WorkflowReproC} {
		wf := dashapi.AIWorkflow{Type: typ, Name: string(typ)}
		require.Empty(t, c.pollAIJob(t, string(typ)+"-agent", wf).ID)
		resp := createAndPoll(typ)
		assert.NotContains(t, resp.Args, "RootCauseAnalysis")
		assert.NotContains(t, resp.Args, "RootCauseCommit")
		assert.NotContains(t, resp.Args, "BisectCauseCommits")
		stopJob(resp.ID)
	}

	secResp := c.pollAIWorkflow(t, ai.WorkflowAssessmentSecurity)
	require.NotEmpty(t, secResp.ID)
	assert.NotContains(t, secResp.Args, "RootCauseAnalysis")
	assert.NotContains(t, secResp.Args, "RootCauseCommit")

	analysis := "Detailed root cause analysis of UAF in dev_config."
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: secResp.ID,
		Results: map[string]any{
			"Exploitable":       true,
			"RootCauseSummary":  "Short summary.",
			"RootCauseAnalysis": analysis,
		},
	}))

	// Bisection jobs receive the saved root cause analysis and the commit it was done on.
	resp = createAndPoll(ai.WorkflowBisectCause)
	assert.Equal(t, analysis, resp.Args["RootCauseAnalysis"])
	assert.Equal(t, build.KernelCommit, resp.Args["RootCauseCommit"])
	assert.NotContains(t, resp.Args, "RootCauseAnalysisID")
	jobPage, err := c.AuthGET(AccessAdmin, fmt.Sprintf("/ai_job?id=%v", resp.ID))
	require.NoError(t, err)
	assert.Contains(t, string(jobPage), analysis)
	assert.NotContains(t, string(jobPage), "RootCauseAnalysisID")

	bisectCommit := ai.Commit{
		Hash:        "1111111111111111111111111111111111111111",
		Title:       "dev: introduce buggy config handling",
		AuthorName:  "Alice Dev",
		AuthorEmail: "alice@example.com",
		Date:        time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	c.finishAIJob(resp.ID, ai.BisectCauseOutputs{BisectOutputs: ai.BisectOutputs{
		KernelCommit:    resp.Args["KernelCommit"].(string),
		Commits:         []ai.Commit{bisectCommit},
		BisectReasoning: "Bisection reasoning.",
	}})

	// Patching jobs receive both the root cause analysis and the AI cause bisection commits.
	patchResp := createAndPoll(ai.WorkflowPatching)
	assert.Equal(t, analysis, patchResp.Args["RootCauseAnalysis"])
	assert.Equal(t, build.KernelCommit, patchResp.Args["RootCauseCommit"])
	assert.NotContains(t, patchResp.Args, "RootCauseAnalysisID")
	data, err := json.Marshal(patchResp.Args["BisectCauseCommits"])
	require.NoError(t, err)
	var gotCommits []ai.Commit
	require.NoError(t, json.Unmarshal(data, &gotCommits))
	assert.Equal(t, []ai.Commit{bisectCommit}, gotCommits)
	stopJob(patchResp.ID)

	// C-repro jobs receive the root cause analysis (but not RootCauseCommit or AI cause bisection commits).
	reproCResp := createAndPoll(ai.WorkflowReproC)
	assert.Equal(t, analysis, reproCResp.Args["RootCauseAnalysis"])
	assert.NotContains(t, reproCResp.Args, "RootCauseCommit")
	assert.NotContains(t, reproCResp.Args, "RootCauseAnalysisID")
	assert.NotContains(t, reproCResp.Args, "BisectCauseCommits")
	stopJob(reproCResp.ID)

	// Marking prior jobs as incorrect stops passing their results to new jobs.
	values := url.Values{"action": {"set_correctness"}, "correct": {aiCorrectnessIncorrect}}
	for _, id := range []string{secResp.ID, resp.ID} {
		_, err = c.POSTForm(fmt.Sprintf("/ai_job?id=%v", id), values)
		require.NoError(t, err)
	}
	for _, typ := range []ai.WorkflowType{ai.WorkflowBisectCause, ai.WorkflowPatching, ai.WorkflowReproC} {
		resp := createAndPoll(typ)
		assert.NotContains(t, resp.Args, "RootCauseAnalysis")
		assert.NotContains(t, resp.Args, "RootCauseCommit")
		assert.NotContains(t, resp.Args, "BisectCauseCommits")
	}
}

func enableAIMailMaintainers(c *Ctx) {
	c.transformContext = func(ctx context.Context) context.Context {
		return contextWithConfig(ctx, replaceReporting(ctx, "ains", "ai-email-reporting",
			func(r Reporting) Reporting {
				cfg := *r.Config.(*EmailConfig)
				cfg.MailMaintainers = true
				cfg.DefaultMaintainers = []string{"default@maintainers.com"}
				r.Config = &cfg
				return r
			}))
	}
}

func TestAIBisectCause(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()
	enableAIMailMaintainers(c)

	build, extID := c.reportBugWithCIBisect()
	bug, _, _ := c.loadBug(extID)
	bugID := bug.keyHash(c.ctx)
	bugPageURL := fmt.Sprintf("/bug?extid=%v", extID)

	// A single commit is a conclusive result. It overrides the syz-ci bisection on the bug list,
	// on the bug page and in bug reports; the syz-ci bisection is still listed among the attempts.
	const (
		commitHash  = "9999999999999999999999999999999999999999"
		commitTitle = "kernel: break everything"
	)
	botEmail := ownEmail(c.ctx)
	jobLink := c.runAIBisectCause(extID, ai.Commit{
		Hash:        commitHash,
		Title:       commitTitle,
		AuthorEmail: "ai-author@kernel.org",
		AuthorName:  "AI Author",
		Date:        time.Date(2000, 2, 2, 4, 5, 6, 0, time.UTC),
		Recipients: []ai.Recipient{
			{Email: "ai-reviewer@kernel.org"},
			{Email: botEmail},
		},
	})
	c.expectNoEmail() // AI bisection results are not reported separately
	page, err := c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), "<b>✨ AI cause bisection: introduced by</b>")
	assert.Contains(t, string(page), commitHash)
	assert.Contains(t, string(page), commitTitle)
	assert.Contains(t, string(page), `<a href="`+jobLink+`">AI job</a>`)
	assert.Contains(t, string(page), "Cause bisection attempts (1)")
	c.checkBisectStatus(bug.Namespace, "done", "")

	rep, err := c.aiClient.LoadBug(bugID)
	require.NoError(t, err)
	require.NotNil(t, rep.BisectCause)
	assert.True(t, rep.BisectCause.AI)
	assert.Equal(t, commitHash, rep.BisectCause.Commit.Hash)
	assert.Equal(t, commitTitle, rep.BisectCause.Commit.Title)
	assert.Equal(t, appURL(c.ctx)+jobLink, rep.BisectCause.LogLink)
	// The author and CCs of the AI commit are CC'ed; those of the overridden syz-ci commit are not.
	assert.Contains(t, rep.Maintainers, "ai-author@kernel.org")
	assert.Contains(t, rep.Maintainers, "ai-reviewer@kernel.org")
	assert.NotContains(t, rep.Maintainers, botEmail)
	assert.NotContains(t, rep.Maintainers, "ci-author@kernel.org")

	// The public JSON API also exports the AI cause commit rather than the overridden syz-ci one.
	bugJSON, err := c.GET(bugPageURL + "&json=1")
	require.NoError(t, err)
	assert.Contains(t, string(bugJSON), commitHash)
	assert.NotContains(t, string(bugJSON), ciBisectCommitHash)

	// Reporting a C reproducer sends a bug report email containing the AI bisection.
	_, err = c.aiClient.ReportCrash(testCrashWithRepro(build, 1))
	require.NoError(t, err)
	msg := c.pollEmailBug()
	assert.Contains(t, msg.Body, "The issue was bisected by AI to:\n\ncommit "+commitHash)
	assert.Contains(t, msg.Body, "reasoning:      "+appURL(c.ctx)+jobLink)
	assert.Contains(t, msg.Body, "The bisection result may be wrong.\n")
	assert.Contains(t, msg.Body, fmt.Sprintf("\nFixes: %v (%q)\n", commitHash[:12], commitTitle))
	assert.Contains(t, msg.To, "ai-author@kernel.org")
	assert.Contains(t, msg.To, "ai-reviewer@kernel.org")
	assert.NotContains(t, msg.To, botEmail)
	assert.NotContains(t, msg.To, "ci-author@kernel.org")

	// Marking the AI job as incorrect reverts the bug to the syz-ci bisection.
	_, err = c.POSTForm(jobLink, url.Values{"action": {"set_correctness"}, "correct": {aiCorrectnessIncorrect}})
	require.NoError(t, err)
	page, err = c.GET(bugPageURL)
	require.NoError(t, err)
	assert.NotContains(t, string(page), "✨ AI cause bisection")
	assert.Contains(t, string(page), "<b>Cause bisection: introduced by</b>")
	c.checkBisectStatus(bug.Namespace, "done", "")
	rep, err = c.aiClient.LoadBug(bugID)
	require.NoError(t, err)
	require.NotNil(t, rep.BisectCause)
	assert.False(t, rep.BisectCause.AI)
	assert.Equal(t, ciBisectCommitHash, rep.BisectCause.Commit.Hash)

	// A job whose result can't be parsed (here: outputs of another workflow) still finishes successfully,
	// but nothing is stored on the bug.
	resp := c.startAIBisect(extID, ai.WorkflowBisectCause)
	c.finishAIJob(resp.ID, ai.BisectFixOutputs{BugStillPresent: true})
	page, err = c.GET(bugPageURL)
	require.NoError(t, err)
	assert.NotContains(t, string(page), "✨ AI cause bisection")
	assert.NotContains(t, string(page), "✨ AI fix bisection")
}

func TestAIBisectCauseInconclusive(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	_, extID := c.reportBugWithCIBisect()
	bug, _, _ := c.loadBug(extID)
	bugID := bug.keyHash(c.ctx)
	bugPageURL := fmt.Sprintf("/bug?extid=%v", extID)

	// A job that did not determine anything is shown as inconclusive on the bug list and on the bug page
	// (it overrides the syz-ci bisection there as well). Bug reports then have no bisection at all.
	jobLink := c.runAIBisectCause(extID)
	page, err := c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), "<b>✨ AI cause bisection: inconclusive</b>")
	assert.Contains(t, string(page), jobLink)
	assert.Contains(t, string(page), "Cause bisection attempts (1)")
	c.checkBisectStatus(bug.Namespace, "inconclusive", "")
	rep, err := c.aiClient.LoadBug(bugID)
	require.NoError(t, err)
	assert.Nil(t, rep.BisectCause)

	// A job whose primary commit is a release is also inconclusive (and not reported/CC'd),
	// while keeping the commit visible on the AI job page.
	releaseCommit := ai.Commit{
		Hash:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Title:       "Linux 6.12",
		AuthorEmail: "release-author@kernel.org",
	}
	resp := c.startAIBisect(extID, ai.WorkflowBisectCause)
	c.finishAIJob(resp.ID, ai.BisectCauseOutputs{BisectOutputs: ai.BisectOutputs{
		KernelCommit: resp.Args["KernelCommit"].(string),
		Commits:      []ai.Commit{releaseCommit},
		IsRelease:    true,
	}})
	releaseJobLink := fmt.Sprintf("/ai_job?id=%v", resp.ID)
	jobPage, err := c.AuthGET(AccessAdmin, releaseJobLink)
	require.NoError(t, err)
	assert.Contains(t, string(jobPage), "IsRelease")
	assert.Contains(t, string(jobPage), releaseCommit.Hash)
	page, err = c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), "<b>✨ AI cause bisection: inconclusive</b>")
	assert.Contains(t, string(page), releaseJobLink)
	assert.NotContains(t, string(page), releaseCommit.Title)
	c.checkBisectStatus(bug.Namespace, "inconclusive", "")
	rep, err = c.aiClient.LoadBug(bugID)
	require.NoError(t, err)
	assert.Nil(t, rep.BisectCause)
	assert.NotContains(t, rep.Maintainers, releaseCommit.AuthorEmail)
}

func TestAIBisectCauseMultipleCommits(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()
	enableAIMailMaintainers(c)

	build, extID := c.reportBugWithCIBisect()
	bug, _, _ := c.loadBug(extID)
	bugID := bug.keyHash(c.ctx)
	bugPageURL := fmt.Sprintf("/bug?extid=%v", extID)

	// Several candidate commits are marked as conclusive ("done") on the bug list and all shown on the
	// bug page, the most relevant one first. Authors of candidate commits are CC'd, while commit CCs are not.
	jobLink := c.runAIBisectCause(extID,
		ai.Commit{
			Hash:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Title:       "kernel: first candidate",
			AuthorEmail: "candidate1@kernel.org",
			Recipients:  []ai.Recipient{{Email: "candidate-cc@kernel.org"}},
		},
		ai.Commit{
			Hash:        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			Title:       "kernel: second candidate",
			AuthorEmail: "candidate2@kernel.org",
		},
	)
	const candidates = "<b>✨ AI cause bisection: candidate commits (most relevant first)</b>"
	page, err := c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), candidates)
	assert.Regexp(t,
		`(?s)commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.*`+
			`candidate1@kernel\.org.*kernel: first candidate.*`+
			`commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.*`+
			`candidate2@kernel\.org.*kernel: second candidate`,
		string(page))
	assert.Contains(t, string(page), jobLink)
	c.checkBisectStatus(bug.Namespace, "done", "")
	rep, err := c.aiClient.LoadBug(bugID)
	require.NoError(t, err)
	require.NotNil(t, rep.BisectCause)
	assert.True(t, rep.BisectCause.AI)
	assert.Nil(t, rep.BisectCause.Commit)
	require.Len(t, rep.BisectCause.Commits, 2)
	assert.Equal(t, "kernel: first candidate", rep.BisectCause.Commits[0].Title)
	assert.Equal(t, "kernel: second candidate", rep.BisectCause.Commits[1].Title)
	assert.Contains(t, rep.Maintainers, "candidate1@kernel.org")
	assert.Contains(t, rep.Maintainers, "candidate2@kernel.org")
	assert.NotContains(t, rep.Maintainers, "candidate-cc@kernel.org")
	assert.NotContains(t, rep.Maintainers, "ci-author@kernel.org")

	// Reporting a C reproducer sends a bug report email CCing the candidate commit authors.
	_, err = c.aiClient.ReportCrash(testCrashWithRepro(build, 1))
	require.NoError(t, err)
	msg := c.pollEmailBug()
	assert.Contains(t, msg.Body, "The issue was bisected by AI to candidate commits (most relevant first):")
	assert.Contains(t, msg.To, "candidate1@kernel.org")
	assert.Contains(t, msg.To, "candidate2@kernel.org")
	assert.NotContains(t, msg.To, "candidate-cc@kernel.org")
	assert.NotContains(t, msg.To, "ci-author@kernel.org")

	// A later job that did not determine anything does not replace that result.
	c.runAIBisectCause(extID)
	page, err = c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), candidates)
	assert.Contains(t, string(page), jobLink)
	c.checkBisectStatus(bug.Namespace, "done", "")
}

func TestAIBisectFix(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build1 := testBuild(1)
	build1.KernelRepo = "https://github.com/torvalds/linux"
	require.NoError(t, c.aiClient.UploadBuild(build1))
	crash := testCrashWithRepro(build1, 1)
	crash.Report = []byte("BUG: bad access in fs/foo.c:123\n")
	_, err := c.aiClient.ReportCrash(crash)
	require.NoError(t, err)
	extID := c.aiClient.pollEmailExtID()
	bug, _, _ := c.loadBug(extID)
	bugPageURL := fmt.Sprintf("/bug?extid=%v", extID)

	// The fix is searched for between the crash commit and the latest build of the manager.
	build2 := testBuild(2)
	build2.Manager = build1.Manager
	require.NoError(t, c.aiClient.UploadBuild(build2))
	resp := c.startAIBisect(extID, ai.WorkflowBisectFix)
	jobLink := fmt.Sprintf("/ai_job?id=%v", resp.ID)
	assert.Equal(t, build1.KernelCommit, resp.Args["CrashCommit"])
	assert.Equal(t, build2.KernelCommit, resp.Args["KernelCommit"])
	assert.NotContains(t, resp.Args, "KernelRebased")
	// The crash report on the job page links to the sources of the crashed kernel, not of the newer one.
	jobPage, err := c.AuthGET(AccessAdmin, jobLink)
	require.NoError(t, err)
	assert.Contains(t, string(jobPage), build1.KernelRepo+"/blob/"+build1.KernelCommit+"/fs/foo.c#L123")

	// Several candidate fix commits are shown and marked as conclusive ("done") on the bug list.
	c.finishAIJob(resp.ID, ai.BisectFixOutputs{BisectOutputs: ai.BisectOutputs{
		KernelCommit: build2.KernelCommit,
		Commits: []ai.Commit{
			{Hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Title: "kernel: first fix candidate"},
			{Hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Title: "kernel: second fix candidate"},
		},
		BisectReasoning: "Fixed by candidate commits.",
	}})
	page, err := c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), "<b>✨ AI fix bisection: candidate commits (most relevant first)</b>")
	assert.Regexp(t, `(?s)kernel: first fix candidate.*kernel: second fix candidate`, string(page))
	assert.Contains(t, string(page), jobLink)
	c.checkBisectStatus(bug.Namespace+"/fixed", "", "done")

	// A later job has verified that the bug is still present, this replaces the result.
	resp2 := c.startAIBisect(extID, ai.WorkflowBisectFix)
	c.finishAIJob(resp2.ID, ai.BisectFixOutputs{
		BisectOutputs: ai.BisectOutputs{
			KernelCommit:    build2.KernelCommit,
			BisectReasoning: "The bug is still present.",
		},
		BugStillPresent: true,
	})
	jobLink2 := fmt.Sprintf("/ai_job?id=%v", resp2.ID)
	page, err = c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), "<b>✨ AI fix bisection: the issue is still present on the analyzed commit</b>")
	assert.Contains(t, string(page), jobLink2)
	assert.NotContains(t, string(page), "kernel: first fix candidate")
	c.checkBisectStatus(bug.Namespace, "", "")

	// A single fixing commit is shown (it also marks the bug as fixed, see TestAIBisectFixAutoClose).
	const (
		fixHash  = "8888888888888888888888888888888888888888"
		fixTitle = "kernel: fix everything"
	)
	resp3 := c.startAIBisect(extID, ai.WorkflowBisectFix)
	c.finishAIJob(resp3.ID, ai.BisectFixOutputs{BisectOutputs: ai.BisectOutputs{
		KernelCommit: build2.KernelCommit,
		Commits: []ai.Commit{{
			Hash:        fixHash,
			Title:       fixTitle,
			AuthorEmail: "fix-author@kernel.org",
			AuthorName:  "Fix Author",
			Date:        time.Date(2000, 2, 3, 4, 5, 6, 0, time.UTC),
		}},
		BisectReasoning: "Fixed by commit 888888888888.",
	}})
	jobLink3 := fmt.Sprintf("/ai_job?id=%v", resp3.ID)
	page, err = c.GET(bugPageURL)
	require.NoError(t, err)
	assert.Contains(t, string(page), "<b>✨ AI fix bisection: fixed by</b>")
	assert.Contains(t, string(page), fixHash)
	assert.Contains(t, string(page), fixTitle)
	assert.Contains(t, string(page), jobLink3)

	// Marking the job as incorrect clears the AI fix bisection.
	_, err = c.POSTForm(jobLink3, url.Values{"action": {"set_correctness"}, "correct": {aiCorrectnessIncorrect}})
	require.NoError(t, err)
	page, err = c.GET(bugPageURL)
	require.NoError(t, err)
	assert.NotContains(t, string(page), "✨ AI fix bisection")
}

func TestAIBisectFixRebasedTree(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.KernelRepo, build.KernelBranch = "git://syzkaller.org/linux-next.git", "master"
	require.NoError(t, c.aiClient.UploadBuild(build))
	_, err := c.aiClient.ReportCrash(testCrash(build, 1))
	require.NoError(t, err)
	resp := c.startAIBisect(c.aiClient.pollEmailExtID(), ai.WorkflowBisectFix)
	assert.Equal(t, true, resp.Args["KernelRebased"])
}

// The config and the builds uploaded before/after managers were switched from git:// to https://
// refer to the same kernel.org tree by different addresses.
func TestAIBisectFixRepoSchemes(t *testing.T) {
	const (
		gitRepo   = "git://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git"
		httpsRepo = "https://git.kernel.org/pub/scm/linux/kernel/git/next/linux-next.git"
	)
	tests := []struct {
		name       string
		configRepo string
		crashRepo  string
		headRepo   string
	}{
		{name: "old-crash", configRepo: gitRepo, crashRepo: gitRepo, headRepo: httpsRepo},
		{name: "new-crash", configRepo: gitRepo, crashRepo: httpsRepo, headRepo: httpsRepo},
		{name: "new-config", configRepo: httpsRepo, crashRepo: gitRepo, headRepo: httpsRepo},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := NewSpannerCtx(t)
			defer c.Close()

			c.setKernelRepos("ains", []KernelRepo{{
				URL:     test.configRepo,
				Branch:  "master",
				Alias:   "linux-next",
				Rebased: true,
			}})
			build := testBuild(1)
			build.KernelRepo, build.KernelBranch = test.crashRepo, "master"
			require.NoError(t, c.aiClient.UploadBuild(build))
			_, err := c.aiClient.ReportCrash(testCrash(build, 1))
			require.NoError(t, err)
			c.aiClient.pollEmailExtID()
			head := testBuild(2)
			head.Manager, head.KernelRepo, head.KernelBranch = build.Manager, test.headRepo, "master"
			require.NoError(t, c.aiClient.UploadBuild(head))
			c.advanceTime(31 * 24 * time.Hour)

			resp := c.pollAIWorkflow(t, ai.WorkflowBisectFix)
			require.NotEmpty(t, resp.ID)
			assert.Equal(t, head.KernelCommit, resp.Args["KernelCommit"])
			assert.Equal(t, true, resp.Args["KernelRebased"])
		})
	}
}

func TestAIBisectFixObsoleting(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	reportCrash := func(num int) string {
		_, err := c.aiClient.ReportCrash(testCrash(build, num))
		require.NoError(t, err)
		return c.aiClient.pollEmailExtID()
	}
	extID1 := reportCrash(1)
	extID2 := reportCrash(2)

	// After 60 days, AI fix bisection verifies that both bugs are still present.
	c.advanceTime(60 * 24 * time.Hour)
	runStillPresent := func(extID string) string {
		resp := c.startAIBisect(extID, ai.WorkflowBisectFix)
		c.finishAIJob(resp.ID, ai.BisectFixOutputs{
			BisectOutputs:   ai.BisectOutputs{KernelCommit: build.KernelCommit, BisectReasoning: "Still present."},
			BugStillPresent: true,
		})
		return fmt.Sprintf("/ai_job?id=%v", resp.ID)
	}
	jobLink1 := runStillPresent(extID1)
	runStillPresent(extID2)

	// LastTime itself is not altered, only AIBisectFix records the check.
	bug1, _, _ := c.loadBug(extID1)
	assert.Equal(t, bug1.FirstTime, bug1.LastTime)
	assert.True(t, bug1.AIBisectFix.StillPresent)

	// 120d since LastTime (> MaxPeriod of 100d), but only 60d since AI fix bisection: neither bug is obsoleted.
	c.advanceTime(60 * 24 * time.Hour)
	c.expectNoEmail()

	// Marking the first bug's AI job as incorrect removes the result, so it is obsoleted right away.
	_, err := c.POSTForm(jobLink1, url.Values{"action": {"set_correctness"}, "correct": {aiCorrectnessIncorrect}})
	require.NoError(t, err)
	notif := c.pollEmailBug()
	assert.Equal(t, "[syzbot] title1", notif.Subject)
	assert.Contains(t, notif.Body, "Auto-closing this bug as obsolete")
	c.expectNoEmail()

	// Once MaxPeriod elapses after the AI fix bisection (110d > 100d), the second bug is obsoleted too.
	c.advanceTime(50 * 24 * time.Hour)
	notif = c.pollEmailBug()
	assert.Equal(t, "[syzbot] title2", notif.Subject)
	assert.Contains(t, notif.Body, "Auto-closing this bug as obsolete")
}

func TestFullBugInfoAIBisect(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.KernelRepo = "https://github.com/torvalds/linux"
	require.NoError(t, c.aiClient.UploadBuild(build))
	_, err := c.aiClient.ReportCrash(testCrashWithRepro(build, 1))
	require.NoError(t, err)
	extID := c.aiClient.pollEmailExtID()

	// Complete a legacy syz-ci cause bisection first to verify AI takes priority over it.
	pollResp := c.globalClient.pollSpecificJobs(build.Manager, dashapi.ManagerJobs{BisectCause: true})
	require.Equal(t, dashapi.JobBisectCause, pollResp.Type)
	require.NoError(t, c.globalClient.JobDone(&dashapi.JobDoneReq{
		ID:    pollResp.ID,
		Build: *build,
		Commits: []dashapi.Commit{{
			Hash:  "1111111111111111111111111111111111111111",
			Title: "legacy cause commit",
		}},
	}))
	c.pollEmailBug()

	info, err := c.globalClient.LoadFullBug(&dashapi.LoadFullBugReq{BugID: extID})
	require.NoError(t, err)
	require.NotNil(t, info.BisectCause)
	require.NotNil(t, info.BisectCause.BisectCause)
	assert.False(t, info.BisectCause.BisectCause.AI)
	assert.Equal(t, "legacy cause commit", info.BisectCause.BisectCause.Commit.Title)
	assert.Nil(t, info.BisectFix)

	// Inconclusive AI cause bisection overrides the legacy cause bisection.
	causeResp := c.startAIBisect(extID, ai.WorkflowBisectCause)
	c.finishAIJob(causeResp.ID, ai.BisectCauseOutputs{BisectOutputs: ai.BisectOutputs{
		KernelCommit: build.KernelCommit,
	}})
	info, err = c.globalClient.LoadFullBug(&dashapi.LoadFullBugReq{BugID: extID})
	require.NoError(t, err)
	assert.Nil(t, info.BisectCause)

	// Conclusive AI cause and fix bisections appear in FullBugInfo.
	causeJobLink := c.runAIBisectCause(extID, ai.Commit{
		Hash:        "2222222222222222222222222222222222222222",
		Title:       "ai cause commit",
		AuthorName:  "Cause Author",
		AuthorEmail: "cause@kernel.org",
	})
	fixResp := c.startAIBisect(extID, ai.WorkflowBisectFix)
	c.finishAIJob(fixResp.ID, ai.BisectFixOutputs{BisectOutputs: ai.BisectOutputs{
		KernelCommit: build.KernelCommit,
		Commits: []ai.Commit{{
			Hash:        "3333333333333333333333333333333333333333",
			Title:       "ai fix commit",
			AuthorName:  "Fix Author",
			AuthorEmail: "fix@kernel.org",
		}},
	}})

	info, err = c.globalClient.LoadFullBug(&dashapi.LoadFullBugReq{BugID: extID})
	require.NoError(t, err)
	require.NotNil(t, info.BisectCause)
	assert.Equal(t, dashapi.ReportBisectCause, info.BisectCause.Type)
	assert.Equal(t, build.KernelRepo, info.BisectCause.KernelRepo)
	require.NotNil(t, info.BisectCause.BisectCause)
	assert.True(t, info.BisectCause.BisectCause.AI)
	assert.False(t, info.BisectCause.BisectCause.Fix)
	assert.Equal(t, appURL(c.ctx)+causeJobLink, info.BisectCause.BisectCause.LogLink)
	require.NotNil(t, info.BisectCause.BisectCause.Commit)
	assert.Equal(t, "ai cause commit", info.BisectCause.BisectCause.Commit.Title)

	require.NotNil(t, info.BisectFix)
	assert.Equal(t, dashapi.ReportBisectFix, info.BisectFix.Type)
	assert.Equal(t, build.KernelRepo, info.BisectFix.KernelRepo)
	require.NotNil(t, info.BisectFix.BisectFix)
	assert.True(t, info.BisectFix.BisectFix.AI)
	assert.True(t, info.BisectFix.BisectFix.Fix)
	assert.Equal(t, fmt.Sprintf("%v/ai_job?id=%v", appURL(c.ctx), fixResp.ID), info.BisectFix.BisectFix.LogLink)
	require.NotNil(t, info.BisectFix.BisectFix.Commit)
	assert.Equal(t, "ai fix commit", info.BisectFix.BisectFix.Commit.Title)

	// StillPresent clears the fix commit from FullBugInfo.BisectFix.
	fixResp2 := c.startAIBisect(extID, ai.WorkflowBisectFix)
	c.finishAIJob(fixResp2.ID, ai.BisectFixOutputs{
		BisectOutputs:   ai.BisectOutputs{KernelCommit: build.KernelCommit},
		BugStillPresent: true,
	})
	info, err = c.globalClient.LoadFullBug(&dashapi.LoadFullBugReq{BugID: extID})
	require.NoError(t, err)
	assert.Nil(t, info.BisectFix)
}

func TestFullBugInfoAIBisectCrash(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build1 := testBuild(1)
	build1.KernelRepo = "https://github.com/torvalds/linux"
	require.NoError(t, c.aiClient.UploadBuild(build1))
	build2 := testBuild(2)
	build2.KernelRepo = "https://github.com/other/linux"
	require.NoError(t, c.aiClient.UploadBuild(build2))

	// Fix bisection runs on the only crash of the bug.
	_, err := c.aiClient.ReportCrash(testCrashWithRepro(build1, 1))
	require.NoError(t, err)
	extID := c.aiClient.pollEmailExtID()
	resp := c.startAIBisect(extID, ai.WorkflowBisectFix)
	require.Equal(t, build1.KernelRepo, resp.Args["KernelRepo"])

	// Then the bug happens in another repo, and that crash is the one reported for the bug now.
	c.advanceTime(time.Hour)
	_, err = c.aiClient.ReportCrash(testCrashWithRepro(build2, 1))
	require.NoError(t, err)
	_, crash, _ := c.loadBug(extID)
	require.Equal(t, build2.ID, crash.BuildID)
	c.finishAIJob(resp.ID, ai.BisectFixOutputs{BisectOutputs: ai.BisectOutputs{
		KernelCommit: build1.KernelCommit,
		Commits:      []ai.Commit{{Hash: "8888888888888888888888888888888888888888", Title: "kernel: fix"}},
	}})

	// FullBugInfo still describes the crash the job ran on.
	info, err := c.globalClient.LoadFullBug(&dashapi.LoadFullBugReq{BugID: extID})
	require.NoError(t, err)
	require.NotNil(t, info.BisectFix)
	assert.Equal(t, build1.ID, info.BisectFix.BuildID)
	assert.Equal(t, build1.KernelRepo, info.BisectFix.KernelRepo)
	assert.Equal(t, build1.KernelBranch, info.BisectFix.KernelBranch)
	assert.Equal(t, build1.KernelCommit, info.BisectFix.KernelCommit)
	assert.Equal(t, build1.CompilerID, info.BisectFix.CompilerID)
}

func TestAIBisectFixAutoClose(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	reportCrash := func(num int) string {
		_, err := c.aiClient.ReportCrash(testCrash(build, num))
		require.NoError(t, err)
		return c.aiClient.pollEmailExtID()
	}
	runFixBisect := func(extID string, commits ...ai.Commit) string {
		resp := c.startAIBisect(extID, ai.WorkflowBisectFix)
		c.finishAIJob(resp.ID, ai.BisectFixOutputs{
			BisectOutputs:   ai.BisectOutputs{KernelCommit: resp.Args["KernelCommit"].(string), Commits: commits},
			BugStillPresent: len(commits) == 0,
		})
		return resp.ID
	}
	setIncorrect := func(jobID string) {
		_, err := c.POSTForm(fmt.Sprintf("/ai_job?id=%v", jobID),
			url.Values{"action": {"set_correctness"}, "correct": {aiCorrectnessIncorrect}})
		require.NoError(t, err)
	}

	// Single fixing commit marks the open public bug as fixed.
	extID1 := reportCrash(1)
	runFixBisect(extID1, ai.Commit{Hash: "8888888888888888888888888888888888888888", Title: "kernel: fix bug 1"})
	bug1, _, _ := c.loadBug(extID1)
	assert.Equal(t, []string{"kernel: fix bug 1"}, bug1.Commits)
	assert.True(t, bug1.NeedCommitInfo)
	assert.False(t, bug1.FixTime.IsZero())

	// A newer AI fix bisection with a different single commit updates the bug's fix commit.
	jobID := runFixBisect(extID1, ai.Commit{
		Hash:  "9999999999999999999999999999999999999999",
		Title: "kernel: fix bug 1 v2",
	})
	bug1, _, _ = c.loadBug(extID1)
	assert.Equal(t, []string{"kernel: fix bug 1 v2"}, bug1.Commits)
	assert.True(t, bug1.NeedCommitInfo)

	// Marking the job as incorrect removes the commit and resets NeedCommitInfo and FixTime.
	setIncorrect(jobID)
	bug1, _, _ = c.loadBug(extID1)
	assert.Empty(t, bug1.Commits)
	assert.False(t, bug1.NeedCommitInfo)
	assert.True(t, bug1.FixTime.IsZero())

	// A newer AI fix bisection finding StillPresent clears the previous AI-set fix commit.
	runFixBisect(extID1, ai.Commit{Hash: "7777777777777777777777777777777777777777", Title: "kernel: fix bug 1 v3"})
	runFixBisect(extID1)
	bug1, _, _ = c.loadBug(extID1)
	assert.Empty(t, bug1.Commits)
	assert.False(t, bug1.NeedCommitInfo)
	assert.True(t, bug1.FixTime.IsZero())

	// Multiple candidate commits also auto-close the bug.
	extID2 := reportCrash(2)
	runFixBisect(extID2,
		ai.Commit{Hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Title: "kernel: candidate 1"},
		ai.Commit{Hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Title: "kernel: candidate 2"},
	)
	bug2, _, _ := c.loadBug(extID2)
	assert.Equal(t, []string{"kernel: candidate 1", "kernel: candidate 2"}, bug2.Commits)
	assert.True(t, bug2.NeedCommitInfo)
	assert.False(t, bug2.FixTime.IsZero())

	// StillPresent does not auto-close the bug.
	extID3 := reportCrash(3)
	runFixBisect(extID3)
	bug3, _, _ := c.loadBug(extID3)
	assert.Empty(t, bug3.Commits)

	// Invalid (already closed) bugs are not auto-closed.
	extID4 := reportCrash(4)
	c.globalClient.updateBug(extID4, dashapi.BugStatusInvalid, "")
	runFixBisect(extID4, ai.Commit{Hash: "cccccccccccccccccccccccccccccccccccccccc", Title: "kernel: fix bug 4"})
	bug4, _, _ := c.loadBug(extID4)
	assert.Empty(t, bug4.Commits)

	// If the fix commits of the bug were changed externally after the auto-close,
	// neither a newer AI fix bisection nor marking the job as incorrect changes them.
	extID5 := reportCrash(5)
	runFixBisect(extID5, ai.Commit{Hash: "dddddddddddddddddddddddddddddddddddddddd", Title: "kernel: fix bug 5"})
	reply, err := c.globalClient.ReportingUpdate(&dashapi.BugUpdate{
		ID:         extID5,
		Status:     dashapi.BugStatusOpen,
		FixCommits: []string{"kernel: another fix"},
	})
	require.NoError(t, err)
	require.True(t, reply.OK)
	jobID = runFixBisect(extID5, ai.Commit{
		Hash:  "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		Title: "kernel: fix bug 5 v2",
	})
	bug5, _, _ := c.loadBug(extID5)
	assert.Equal(t, []string{"kernel: another fix"}, bug5.Commits)
	setIncorrect(jobID)
	bug5, _, _ = c.loadBug(extID5)
	assert.Equal(t, []string{"kernel: another fix"}, bug5.Commits)

	// Non-public bugs (at an earlier non-public reporting stage) are not auto-closed,
	// because setting fix commits would make them publicly visible.
	pubClient := c.makeClient(clientPublic, keyPublic, true)
	pubBuild := testBuild(1)
	require.NoError(t, pubClient.UploadBuild(pubBuild))
	_, err = pubClient.ReportCrash(testCrash(pubBuild, 1))
	require.NoError(t, err)
	repPriv := c.globalClient.pollBug()
	runFixBisect(repPriv.ID, ai.Commit{
		Hash:  "1111111111111111111111111111111111111111",
		Title: "kernel: fix private bug",
	})
	bugPriv, _, _ := c.loadBug(repPriv.ID)
	assert.Empty(t, bugPriv.Commits)
	assert.Equal(t, AccessUser, bugPriv.reportingAccessLevel(c.ctx))

	// Once that same bug reaches a public reporting stage, a subsequent fix bisection auto-closes it
	// even though an earlier fix bisection already populated AIBisectFix while the bug was private.
	c.globalClient.updateBug(repPriv.ID, dashapi.BugStatusUpstream, "")
	repPub := c.globalClient.pollBug()
	runFixBisect(repPub.ID, ai.Commit{
		Hash:  "2222222222222222222222222222222222222222",
		Title: "kernel: fix public bug",
	})
	bugPub, _, _ := c.loadBug(repPub.ID)
	assert.Equal(t, []string{"kernel: fix public bug"}, bugPub.Commits)
}

func TestAIBisectResult(t *testing.T) {
	commit := ai.Commit{
		Hash:        "9999999999999999999999999999999999999999",
		Title:       "kernel: break everything",
		AuthorName:  "AI Author",
		AuthorEmail: "ai-author@kernel.org",
		Date:        time.Date(2000, 2, 2, 4, 5, 6, 0, time.UTC),
		Recipients: []ai.Recipient{
			{Email: "reviewer@kernel.org"},
			{Email: "ai-author@kernel.org"},
		},
	}
	stored := Commit{
		Hash:       commit.Hash,
		Title:      commit.Title,
		Author:     commit.AuthorEmail,
		AuthorName: commit.AuthorName,
		CC:         "ai-author@kernel.org|reviewer@kernel.org",
		Date:       commit.Date,
	}
	cause := func(commits ...ai.Commit) any {
		return ai.BisectCauseOutputs{BisectOutputs: ai.BisectOutputs{Commits: commits}}
	}
	fix := func(stillPresent bool, commits ...ai.Commit) any {
		return ai.BisectFixOutputs{BisectOutputs: ai.BisectOutputs{Commits: commits}, BugStillPresent: stillPresent}
	}
	tests := []struct {
		name    string
		typ     ai.WorkflowType
		outputs any
		want    BugAIBisect
		wantErr string
	}{
		{
			name:    "cause: one commit",
			typ:     ai.WorkflowBisectCause,
			outputs: cause(commit),
			want:    BugAIBisect{Commits: []Commit{stored}},
		},
		{
			name:    "cause: several commits",
			typ:     ai.WorkflowBisectCause,
			outputs: cause(commit, commit),
			want:    BugAIBisect{Commits: []Commit{stored, stored}},
		},
		{
			name:    "cause: nothing determined",
			typ:     ai.WorkflowBisectCause,
			outputs: cause(),
		},
		{
			name: "cause: release primary commit",
			typ:  ai.WorkflowBisectCause,
			outputs: ai.BisectCauseOutputs{BisectOutputs: ai.BisectOutputs{
				Commits:   []ai.Commit{commit, commit},
				IsRelease: true,
			}},
		},
		{
			name:    "fix: one commit",
			typ:     ai.WorkflowBisectFix,
			outputs: fix(false, commit),
			want:    BugAIBisect{Commits: []Commit{stored}},
		},
		{
			name:    "fix: several commits",
			typ:     ai.WorkflowBisectFix,
			outputs: fix(false, commit, commit),
			want:    BugAIBisect{Commits: []Commit{stored, stored}},
		},
		{
			name:    "fix: bug is still present",
			typ:     ai.WorkflowBisectFix,
			outputs: fix(true),
			want:    BugAIBisect{StillPresent: true},
		},
		{
			name:    "fix: nothing determined",
			typ:     ai.WorkflowBisectFix,
			outputs: fix(false),
		},
		{
			name: "fix: release primary commit",
			typ:  ai.WorkflowBisectFix,
			outputs: ai.BisectFixOutputs{BisectOutputs: ai.BisectOutputs{
				Commits:   []ai.Commit{commit},
				IsRelease: true,
			}},
		},
		{
			name:    "outputs of another workflow",
			typ:     ai.WorkflowBisectCause,
			outputs: fix(false, commit),
			wantErr: "unknown field",
		},
		{
			name:    "not a bisection job",
			typ:     ai.WorkflowRepro,
			outputs: cause(commit),
			wantErr: "not a bisection job",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			finished := time.Date(2000, 2, 4, 4, 5, 6, 0, time.UTC)
			job := &aidb.Job{
				ID:       "job-id",
				Type:     test.typ,
				Finished: spanner.NullTime{Time: finished, Valid: true},
				Args:     spanner.NullJSON{Valid: true, Value: map[string]any{"KernelRepo": "repo1"}},
				Results:  spanner.NullJSON{Valid: true, Value: aiJobResults(test.outputs)},
			}
			got, err := aiBisectResult(job)
			if test.wantErr != "" {
				require.ErrorContains(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			test.want.JobID = "job-id"
			test.want.Finished = finished
			test.want.KernelRepo = "repo1"
			assert.Equal(t, test.want, got)
		})
	}
}

func TestAutoCreateKCSANReproC(t *testing.T) {
	tests := []struct {
		name         string
		benign       bool
		detectableBy string
		explanation  string
		extraMgr     string
		extraConfig  string
		wantMgr      string
		wantConfig   string
		wantContains []string
	}{
		{
			name:        "benign skipped",
			benign:      true,
			explanation: "safe plain counter update",
			extraMgr:    "kasan-mgr",
			extraConfig: "CONFIG_KASAN=y",
		},
		{
			name:         "harmful kasan",
			detectableBy: ai.KCSANFailureDetectableByKASAN,
			explanation:  "race leads to use-after-free in net_rx",
			extraMgr:     "kasan-mgr",
			extraConfig:  "CONFIG_KASAN=y",
			wantMgr:      "kasan-mgr",
			wantConfig:   "CONFIG_KASAN=y",
			wantContains: []string{"kernel without KCSAN", "memory corruption (KASAN) report"},
		},
		{
			name:         "harmful kmsan",
			detectableBy: ai.KCSANFailureDetectableByKMSAN,
			explanation:  "missing release/acquire publishes uninitialized struct",
			extraMgr:     "kmsan-mgr",
			extraConfig:  "CONFIG_KMSAN=y",
			wantMgr:      "kmsan-mgr",
			wantConfig:   "CONFIG_KMSAN=y",
			wantContains: []string{"kernel without KCSAN", "uninitialized memory (KMSAN) report"},
		},
		{
			name:         "harmful any",
			detectableBy: ai.KCSANFailureDetectableByAny,
			explanation:  "race hits BUG_ON in state_check",
			extraMgr:     "kasan-mgr",
			extraConfig:  "CONFIG_KASAN=y",
			wantMgr:      "kasan-mgr",
			wantConfig:   "CONFIG_KASAN=y",
			wantContains: []string{"kernel without KCSAN", "kernel crash (BUG, WARNING"},
		},
		{
			// The KCSAN manager must never be selected.
			name:         "harmful any without non-KCSAN manager",
			detectableBy: ai.KCSANFailureDetectableByAny,
			explanation:  "race hits BUG_ON in state_check",
		},
		{
			name:         "harmful user skipped",
			detectableBy: ai.KCSANFailureDetectableByUser,
			explanation:  "corrupts CLD_TRAPPED si_status to 0",
			extraMgr:     "kasan-mgr",
			extraConfig:  "CONFIG_KASAN=y",
		},
		{
			name:         "harmful none",
			detectableBy: ai.KCSANFailureDetectableByNone,
			explanation:  "internal counter drift not observable via crash or ABI",
			extraMgr:     "kasan-mgr",
			extraConfig:  "CONFIG_KASAN=y",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := NewSpannerCtx(t)
			defer c.Close()

			kcsanBuild := testBuild(1)
			kcsanBuild.Manager = "kcsan-mgr"
			kcsanBuild.KernelRepo = "git://syzkaller.org"
			kcsanBuild.KernelConfig = []byte("CONFIG_KCSAN=y")
			require.NoError(t, c.aiClient.UploadBuild(kcsanBuild))

			// Cross-arch managers must never match even if alphabetically first.
			armKasanBuild := testBuild(2)
			armKasanBuild.Manager = "aarch-kasan-mgr"
			armKasanBuild.Arch = targets.ARM64
			armKasanBuild.VMArch = targets.ARM64
			armKasanBuild.KernelRepo = "git://syzkaller.org"
			armKasanBuild.KernelConfig = []byte("CONFIG_KASAN=y")
			require.NoError(t, c.aiClient.UploadBuild(armKasanBuild))

			if tc.extraMgr != "" {
				extraBuild := testBuild(3)
				extraBuild.Manager = tc.extraMgr
				extraBuild.KernelRepo = "git://syzkaller.org"
				extraBuild.KernelConfig = []byte(tc.extraConfig)
				require.NoError(t, c.aiClient.UploadBuild(extraBuild))
			}

			crash := testCrash(kcsanBuild, 1)
			crash.Title = "KCSAN: data-race in foo / bar"
			_, err := c.aiClient.ReportCrash(crash)
			require.NoError(t, err)
			c.aiClient.pollEmailBug()

			c.advanceTime(49 * time.Hour)

			// Unassessed KCSAN bug must never auto-create repro-c.
			require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowReproC).ID)

			assessResp := c.pollAIWorkflow(t, ai.WorkflowAssessmentKCSAN)
			require.NotEmpty(t, assessResp.ID)
			require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
				ID: assessResp.ID,
				Results: map[string]any{
					"Benign":              tc.benign,
					"FailureDetectableBy": tc.detectableBy,
					"Explanation":         tc.explanation,
				},
			}))

			reproResp := c.pollAIWorkflow(t, ai.WorkflowReproC)
			if tc.wantMgr == "" {
				assert.Empty(t, reproResp.ID)
				return
			}
			require.NotEmpty(t, reproResp.ID)
			assert.Equal(t, tc.wantMgr, reproResp.Args["KernelConfigManager"])
			assert.Equal(t, tc.wantConfig, reproResp.Args["KernelConfig"])
			desc, ok := reproResp.Args["BugDescription"].(string)
			require.True(t, ok)
			assert.Contains(t, desc, crash.Title)
			assert.Contains(t, desc, "report1")
			assert.Contains(t, desc, tc.explanation)
			for _, want := range tc.wantContains {
				assert.Contains(t, desc, want)
			}
		})
	}
}

func TestUpdateAIBisect(t *testing.T) {
	commits := []Commit{{Hash: "9999999999999999999999999999999999999999"}}
	result := func(jobID string, commits []Commit) *BugAIBisect {
		return &BugAIBisect{JobID: jobID, KernelRepo: "repo1", Commits: commits}
	}
	causeJob := func(id string) *aidb.Job {
		return &aidb.Job{ID: id, Type: ai.WorkflowBisectCause}
	}
	bug := new(Bug)

	// The first result is stored, even if the job did not determine anything.
	bug.updateAIBisect(causeJob("job1"), result("job1", nil))
	assert.Equal(t, *result("job1", nil), bug.AIBisectCause)

	// The job that finished last wins.
	bug.updateAIBisect(causeJob("job2"), result("job2", commits))
	assert.Equal(t, *result("job2", commits), bug.AIBisectCause)

	// But a job that did not determine anything does not replace a result of another job.
	bug.updateAIBisect(causeJob("job3"), result("job3", nil))
	assert.Equal(t, *result("job2", commits), bug.AIBisectCause)

	// A job marked as incorrect removes only its own result.
	bug.updateAIBisect(causeJob("job3"), nil)
	assert.Equal(t, *result("job2", commits), bug.AIBisectCause)
	bug.updateAIBisect(causeJob("job2"), nil)
	assert.Equal(t, BugAIBisect{}, bug.AIBisectCause)

	// Cause and fix bisection results are independent.
	fixJob := &aidb.Job{ID: "job4", Type: ai.WorkflowBisectFix}
	bug.updateAIBisect(fixJob, &BugAIBisect{JobID: "job4", KernelRepo: "repo1", StillPresent: true})
	assert.Equal(t, BugAIBisect{}, bug.AIBisectCause)
	assert.Equal(t, BugAIBisect{JobID: "job4", KernelRepo: "repo1", StillPresent: true}, bug.AIBisectFix)
}

func TestBugAIBisectStatus(t *testing.T) {
	commit := Commit{Hash: "9999999999999999999999999999999999999999"}
	tests := []struct {
		name  string
		res   BugAIBisect
		syzCI BisectStatus
		want  BisectStatus
	}{
		{
			name:  "not present uses syz-ci status",
			res:   BugAIBisect{},
			syzCI: BisectInconclusive,
			want:  BisectInconclusive,
		},
		{
			name:  "one commit is conclusive",
			res:   BugAIBisect{JobID: "job1", Commits: []Commit{commit}},
			syzCI: BisectInconclusive,
			want:  BisectYes,
		},
		{
			name:  "multiple commits are conclusive",
			res:   BugAIBisect{JobID: "job1", Commits: []Commit{commit, commit}},
			syzCI: BisectInconclusive,
			want:  BisectYes,
		},
		{
			name:  "still present hides status",
			res:   BugAIBisect{JobID: "job1", StillPresent: true},
			syzCI: BisectYes,
			want:  BisectNot,
		},
		{
			name:  "nothing determined is inconclusive",
			res:   BugAIBisect{JobID: "job1"},
			syzCI: BisectYes,
			want:  BisectInconclusive,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, test.res.status(test.syzCI))
		})
	}
}

func TestAIBisectReport(t *testing.T) {
	ctx := contextWithConfig(context.Background(), &GlobalConfig{
		AppURL:          "https://testapp.appspot.com",
		OwnEmailAddress: "syzbot@testapp.appspotmail.com",
	})
	commit1 := Commit{
		Hash:   strings.Repeat("a", 40),
		Title:  "kernel: first candidate",
		Author: "author1@kernel.org",
		CC:     "cc1@kernel.org|syzbot@testapp.appspotmail.com",
	}
	commit2 := Commit{
		Hash:   strings.Repeat("b", 40),
		Title:  "kernel: second candidate",
		Author: "author2@kernel.org",
		CC:     "cc2@kernel.org",
	}
	commit3 := Commit{
		Hash:   strings.Repeat("c", 40),
		Title:  "kernel: third candidate",
		Author: "author1@kernel.org",
	}

	bisect, emails := aiBisectReport(ctx, &BugAIBisect{JobID: "job1", Commits: []Commit{commit1}})
	assert.Equal(t, "https://testapp.appspot.com/ai_job?id=job1", bisect.LogLink)
	require.NotNil(t, bisect.Commit)
	assert.Nil(t, bisect.Commits)
	assert.Equal(t, commit1.Hash, bisect.Commit.Hash)
	assert.Equal(t, []string{"author1@kernel.org", "cc1@kernel.org"}, emails)

	bisect, emails = aiBisectReport(ctx, &BugAIBisect{
		JobID:   "job2",
		Commits: []Commit{commit1, commit2, commit3},
	})
	assert.Equal(t, "https://testapp.appspot.com/ai_job?id=job2", bisect.LogLink)
	assert.Nil(t, bisect.Commit)
	require.Len(t, bisect.Commits, 3)
	assert.Equal(t, commit1.Hash, bisect.Commits[0].Hash)
	assert.Equal(t, commit2.Hash, bisect.Commits[1].Hash)
	assert.Equal(t, commit3.Hash, bisect.Commits[2].Hash)
	assert.Equal(t, []string{"author1@kernel.org", "author2@kernel.org"}, emails)
}

func TestAIBisectMail(t *testing.T) {
	commit := func(hash, title string) *dashapi.Commit {
		return &dashapi.Commit{
			Hash:       strings.Repeat(hash, 40),
			Title:      title,
			Author:     "ai-author@kernel.org",
			AuthorName: "AI Author",
			Date:       time.Date(2000, 2, 2, 4, 5, 6, 0, time.UTC),
		}
	}
	render := func(bisect *dashapi.BisectResult) string {
		bisect.AI = true
		bisect.LogLink = "https://testapp.appspot.com/ai_job?id=11111111-2222-3333-4444-555555555555"
		buf := new(bytes.Buffer)
		require.NoError(t, mailTemplates.ExecuteTemplate(buf, "mail_bug.txt", &dashapi.BugReport{
			First:       true,
			CreditEmail: "syzbot+abcdef@testapp.appspotmail.com",
			Report:      []byte("the report"),
			BisectCause: bisect,
		}))
		return buf.String()
	}

	body := render(&dashapi.BisectResult{Commit: commit("9", "kernel: break everything")})
	assert.Contains(t, body, `
The issue was bisected by AI to:

commit 9999999999999999999999999999999999999999
Author: AI Author <ai-author@kernel.org>
Date:   Wed Feb 2 04:05:06 2000 +0000

    kernel: break everything

reasoning:      https://testapp.appspot.com/ai_job?id=11111111-2222-3333-4444-555555555555

IMPORTANT: if you fix the issue, please add the following tag to the commit:
Reported-by: syzbot+abcdef@testapp.appspotmail.com

The bisection result may be wrong.
If you agree with it, please also add:
Fixes: 999999999999 ("kernel: break everything")

the report
`)
	assert.Contains(t, body, "\nFor information about bisection process see: https://goo.gl/tpsmEJ#ai-bisection\n")
	assert.NotContains(t, body, "bisection log:")
	assert.NotContains(t, body, "#bisection")

	// No Fixes tag is suggested if AI could not choose between several commits.
	body = render(&dashapi.BisectResult{Commits: []*dashapi.Commit{
		commit("a", "kernel: first candidate"),
		commit("b", "kernel: second candidate"),
	}})
	assert.Contains(t, body, `
The issue was bisected by AI to candidate commits (most relevant first):

commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Author: AI Author <ai-author@kernel.org>
Date:   Wed Feb 2 04:05:06 2000 +0000

    kernel: first candidate

commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
Author: AI Author <ai-author@kernel.org>
Date:   Wed Feb 2 04:05:06 2000 +0000

    kernel: second candidate

reasoning:      https://testapp.appspot.com/ai_job?id=11111111-2222-3333-4444-555555555555

IMPORTANT: if you fix the issue, please add the following tag to the commit:
Reported-by: syzbot+abcdef@testapp.appspotmail.com

the report
`)
	assert.NotContains(t, body, "Fixes:")
}

func TestKCSANReproCUnit(t *testing.T) {
	finished := spanner.NullTime{Time: time.Now(), Valid: true}

	assert.Nil(t, kcsanAssessment(nil, nil))
	assert.Nil(t, kcsanAssessment(nil, []*aidb.Job{{
		Type:     ai.WorkflowAssessmentKCSAN,
		Finished: finished,
		Error:    "failed",
	}}))
	assert.Nil(t, kcsanAssessment(nil, []*aidb.Job{{
		Type:     ai.WorkflowAssessmentKCSAN,
		Finished: finished,
		Correct:  spanner.NullBool{Bool: false, Valid: true},
		Results:  spanner.NullJSON{Valid: true, Value: map[string]any{"Benign": false}},
	}}))
	benignRes := kcsanAssessment(nil, []*aidb.Job{{
		Type:     ai.WorkflowAssessmentKCSAN,
		Finished: finished,
		Results:  spanner.NullJSON{Valid: true, Value: map[string]any{"Benign": true, "Explanation": "benign"}},
	}})
	require.NotNil(t, benignRes)
	assert.True(t, benignRes.Benign)

	harmfulJob := []*aidb.Job{{
		Type:     ai.WorkflowAssessmentKCSAN,
		Finished: finished,
		Results: spanner.NullJSON{
			Valid: true,
			Value: map[string]any{
				"Benign":              false,
				"FailureDetectableBy": ai.KCSANFailureDetectableByKASAN,
				"Explanation":         "use-after-free in foo",
			},
		},
	}}
	harmfulRes := kcsanAssessment(nil, harmfulJob)
	require.NotNil(t, harmfulRes)
	assert.False(t, harmfulRes.Benign)
	assert.Equal(t, ai.KCSANFailureDetectableByKASAN, harmfulRes.FailureDetectableBy)
	assert.Nil(t, kcsanAssessment(&Bug{
		Labels: []BugLabel{{Label: RaceLabel, Value: BenignRace}},
	}, harmfulJob))

	descTests := []struct {
		detectableBy string
		explanation  string
		want         []string
	}{
		{
			detectableBy: ai.KCSANFailureDetectableByKASAN,
			explanation:  "use-after-free in foo",
			want:         []string{"kernel without KCSAN", "setup_delay_bp", "memory corruption (KASAN) report"},
		},
		{
			detectableBy: ai.KCSANFailureDetectableByKMSAN,
			explanation:  "uninit read in bar",
			want:         []string{"kernel without KCSAN", "setup_delay_bp", "uninitialized memory (KMSAN) report"},
		},
		{
			detectableBy: ai.KCSANFailureDetectableByAny,
			explanation:  "BUG_ON in baz",
			want:         []string{"kernel without KCSAN", "setup_delay_bp", "kernel crash (BUG, WARNING"},
		},
	}
	const title = "KCSAN: data-race in foo / bar"
	for _, tc := range descTests {
		desc := formatKCSANReproDescription(title, "crash report", &ai.AssessmentKCSANOutputs{
			FailureDetectableBy: tc.detectableBy,
			Explanation:         tc.explanation,
		})
		assert.Contains(t, desc, title)
		assert.Contains(t, desc, "crash report")
		assert.Contains(t, desc, tc.explanation)
		for _, w := range tc.want {
			assert.Contains(t, desc, w)
		}
	}
}

func TestAIBisectCauseScheduling(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	reportCrash := func(num int) {
		_, err := c.aiClient.ReportCrash(testCrash(build, num))
		require.NoError(t, err)
		c.aiClient.pollEmailExtID()
	}

	// A new bug is bisected right away. A finished bisection is not repeated,
	// even if it did not identify any commit.
	reportCrash(1)
	resp := c.pollAIWorkflow(t, ai.WorkflowBisectCause)
	require.NotEmpty(t, resp.ID)
	assert.Equal(t, "title1", resp.Args["BugTitle"])
	c.finishAIJob(resp.ID, ai.BisectCauseOutputs{})
	c.advanceTime(25 * time.Hour)
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowBisectCause).ID)

	// A failed job is retried after a day, but there are at most maxAutoBisectCauseAttempts (2) attempts.
	reportCrash(2)
	resp = c.pollAIWorkflow(t, ai.WorkflowBisectCause)
	require.NotEmpty(t, resp.ID)
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: resp.ID, Error: "build failed 1"}))
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowBisectCause).ID)
	c.advanceTime(25 * time.Hour)
	resp = c.pollAIWorkflow(t, ai.WorkflowBisectCause)
	require.NotEmpty(t, resp.ID)
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: resp.ID, Error: "build failed 2"}))
	// A second retry would come 2 days after the second failure, if not for the cap.
	c.advanceTime(49 * time.Hour)
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowBisectCause).ID)

	// KCSAN bugs are not automatically cause-bisected, even if assessed as harmful.
	kcsanCrash := testCrash(build, 3)
	kcsanCrash.Title = "KCSAN: data-race in foo / bar"
	_, err := c.aiClient.ReportCrash(kcsanCrash)
	require.NoError(t, err)
	c.aiClient.pollEmailExtID()
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowBisectCause).ID)

	assessResp := c.pollAIWorkflow(t, ai.WorkflowAssessmentKCSAN)
	require.NotEmpty(t, assessResp.ID)
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{
		ID: assessResp.ID,
		Results: map[string]any{
			"Benign":              false,
			"FailureDetectableBy": ai.KCSANFailureDetectableByAny,
			"Explanation":         "harmful race",
		},
	}))
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowBisectCause).ID)
}

func TestAIBisectCauseLimit(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	reportCrash := func(num int, title string) {
		crash := testCrash(build, num)
		crash.Title = title
		_, err := c.aiClient.ReportCrash(crash)
		require.NoError(t, err)
		c.aiClient.pollEmailExtID()
	}
	// poll returns the workflow and the title of the bug of the job it gets, if any.
	// Each poll comes from a new agent: an agent that polls again while it has an unfinished job
	// is considered restarted, and gets its job again.
	agents := 0
	var jobs []string // IDs of the returned jobs
	poll := func(workflows ...ai.WorkflowType) string {
		t.Helper()
		var req []dashapi.AIWorkflow
		for _, typ := range workflows {
			req = append(req, dashapi.AIWorkflow{Type: typ, Name: string(typ)})
		}
		agents++
		resp := c.pollAIJob(t, fmt.Sprintf("agent%v", agents), req...)
		if resp.ID == "" {
			return ""
		}
		jobs = append(jobs, resp.ID)
		return fmt.Sprintf("%v: %v", resp.Workflow, resp.Args["BugTitle"])
	}
	const oldBugs = maxAutoBisectJobs + 2
	for i := range oldBugs {
		c.advanceTime(time.Minute)
		reportCrash(i, fmt.Sprintf("KASAN: slab-use-after-free in old%v", i))
	}

	// At most maxAutoBisectJobs unfinished cause bisection jobs are allowed,
	// prioritizing the newest bugs first.
	for i := range maxAutoBisectJobs {
		require.Equal(t, fmt.Sprintf("bisect-cause: KASAN: slab-use-after-free in old%v", oldBugs-1-i),
			poll(ai.WorkflowBisectCause))
	}
	require.Empty(t, poll(ai.WorkflowBisectCause))

	// A new bug is also subject to the same cap while the cause bisection jobs are unfinished.
	c.advanceTime(time.Minute)
	reportCrash(oldBugs, "KASAN: slab-use-after-free in new")
	require.Empty(t, poll(ai.WorkflowBisectCause))

	// Other workflows (like assessment-security) are unaffected by the bisect-cause limit,
	// and evaluating the new bug keeps bisect-cause pending on it.
	for range oldBugs + 1 {
		require.Contains(t, poll(ai.WorkflowAssessmentSecurity, ai.WorkflowBisectCause),
			"assessment-security: KASAN")
	}
	require.Empty(t, poll(ai.WorkflowAssessmentSecurity, ai.WorkflowBisectCause))

	// Once a cause bisection job finishes, the freed slot goes to the newest pending bug first.
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: jobs[0], Error: "failed"}))
	require.Equal(t, "bisect-cause: KASAN: slab-use-after-free in new",
		poll(ai.WorkflowAssessmentSecurity, ai.WorkflowBisectCause))
	require.Empty(t, poll(ai.WorkflowBisectCause))

	// Finishing another job frees a slot for the newest remaining old bug.
	require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: jobs[1], Error: "failed"}))
	require.Equal(t, "bisect-cause: KASAN: slab-use-after-free in old1", poll(ai.WorkflowBisectCause))
	require.Empty(t, poll(ai.WorkflowBisectCause))
}

func TestAIBisectFixDisabled(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	build.Manager = noFixBisectionManager
	require.NoError(t, c.aiClient.UploadBuild(build))
	_, err := c.aiClient.ReportCrash(testCrash(build, 1))
	require.NoError(t, err)
	c.aiClient.pollEmailExtID()
	newBuild := testBuild(2)
	newBuild.Manager, newBuild.KernelRepo, newBuild.KernelBranch = build.Manager, build.KernelRepo, build.KernelBranch
	require.NoError(t, c.aiClient.UploadBuild(newBuild))
	c.advanceTime(31 * 24 * time.Hour)
	require.Empty(t, c.pollAIWorkflow(t, ai.WorkflowBisectFix).ID)
}

func TestAIBisectFixScheduling(t *testing.T) {
	c := NewSpannerCtx(t)
	defer c.Close()

	build := testBuild(1)
	require.NoError(t, c.aiClient.UploadBuild(build))
	const bugs = maxAutoBisectJobs
	for i := 1; i <= bugs; i++ {
		_, err := c.aiClient.ReportCrash(testCrash(build, i))
		require.NoError(t, err)
		c.aiClient.pollEmailExtID()
		c.advanceTime(time.Hour)
	}
	// Each poll comes from a new agent, see TestAIBisectCauseLimit.
	agents := 0
	poll := func(typ ai.WorkflowType) *dashapi.AIJobPollResp {
		t.Helper()
		agents++
		return c.pollAIJob(t, fmt.Sprintf("agent%v", agents), dashapi.AIWorkflow{Type: typ, Name: string(typ)})
	}
	// uploadBuild uploads a newer build of the manager the crashes happened on.
	uploadBuild := func(id int, repo string) *dashapi.Build {
		newBuild := testBuild(id)
		newBuild.Manager, newBuild.KernelRepo, newBuild.KernelBranch = build.Manager, repo, build.KernelBranch
		require.NoError(t, c.aiClient.UploadBuild(newBuild))
		return newBuild
	}
	// bisect expects a fix bisection job for the bug with the title (no job, if the title is empty),
	// and finishes the job with the outputs (fails it, if the outputs are nil).
	bisect := func(title string, outputs *ai.BisectFixOutputs) {
		t.Helper()
		resp := poll(ai.WorkflowBisectFix)
		if title == "" {
			require.Empty(t, resp.ID)
			return
		}
		require.Equal(t, title, resp.Args["BugTitle"])
		if outputs == nil {
			require.NoError(t, c.agentClient.AIJobDone(&dashapi.AIJobDoneReq{ID: resp.ID, Error: "failed"}))
			return
		}
		c.finishAIJob(resp.ID, *outputs)
	}
	const day = 24 * time.Hour
	stillPresent := &ai.BisectFixOutputs{BugStillPresent: true}
	inconclusive := &ai.BisectFixOutputs{}
	fixed := &ai.BisectFixOutputs{BisectOutputs: ai.BisectOutputs{
		Commits: []ai.Commit{{Hash: "8888888888888888888888888888888888888888", Title: "fix"}},
	}}

	// No jobs until 30 days after the last crash.
	c.advanceTime(29 * day)
	bisect("", nil)
	c.advanceTime(2 * day)
	// No jobs until the manager builds a newer kernel from the same tree.
	bisect("", nil)
	uploadBuild(2, "other-repo")
	c.advanceTime(day)
	bisect("", nil)
	head := uploadBuild(3, build.KernelRepo)
	c.advanceTime(day)
	// At most maxAutoBisectJobs cause and fix bisection jobs are in progress in total.
	require.NotEmpty(t, poll(ai.WorkflowBisectCause).ID)
	var jobs []*dashapi.AIJobPollResp
	for range bugs - 1 {
		resp := poll(ai.WorkflowBisectFix)
		require.NotEmpty(t, resp.ID)
		require.Equal(t, build.KernelCommit, resp.Args["CrashCommit"])
		require.Equal(t, head.KernelCommit, resp.Args["KernelCommit"])
		jobs = append(jobs, resp)
	}
	bisect("", nil)
	// The fix is found for all bugs but one.
	unfixed := fmt.Sprint(jobs[0].Args["BugTitle"])
	c.finishAIJob(jobs[0].ID, *inconclusive)
	for _, job := range jobs[1:] {
		c.finishAIJob(job.ID, *fixed)
	}
	resp := poll(ai.WorkflowBisectFix)
	require.NotEmpty(t, resp.ID)
	c.finishAIJob(resp.ID, *fixed)

	// A bug without a found fix is checked again in 30 days, the fixed ones are not.
	c.advanceTime(29 * day)
	bisect("", nil)
	c.advanceTime(2 * day)
	// And only once the manager builds a kernel newer than the already bisected one.
	bisect("", nil)
	uploadBuild(4, build.KernelRepo)
	c.advanceTime(day)
	// A failed job is retried in a day.
	bisect(unfixed, nil)
	c.advanceTime(25 * time.Hour)
	bisect(unfixed, stillPresent)
	// The next job comes 30 days after the last successful one.
	uploadBuild(5, build.KernelRepo)
	c.advanceTime(29 * day)
	bisect("", nil)
	c.advanceTime(2 * day)
	// Failed jobs before the last successful one don't count towards maxAutoBisectFixAttempts.
	bisect(unfixed, nil)
	c.advanceTime(25 * time.Hour)
	bisect(unfixed, nil)
	c.advanceTime(49 * time.Hour)
	bisect("", nil)
}
