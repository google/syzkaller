// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package db

import (
	"testing"
	"time"

	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSeriesRepositoryGet(t *testing.T) {
	client, ctx := NewTransientDB(t)
	repo := NewSeriesRepository(client)
	series := &Series{
		ExtID:       "ext-id",
		AuthorName:  "Name1 Name2",
		AuthorEmail: "some@email.com",
		Title:       "something",
		Version:     2,
		PublishedAt: time.Date(2020, time.January, 1, 3, 0, 0, 0, time.UTC),
		Cc:          []string{"email"},
	}
	patches := []*Patch{
		{
			Title:   "first patch",
			Seq:     1,
			Link:    "first link",
			BodyURI: "gcs://patch1",
		},
		{
			Title:   "second patch",
			Seq:     2,
			Link:    "second link",
			BodyURI: "gcs://patch2",
		},
	}
	err := repo.Insert(ctx, series, patches)
	assert.NoError(t, err)
	// Check that we obtain the exact object from the DB.
	series2, err := repo.GetByID(ctx, series.ID)
	assert.NoError(t, err)
	assert.EqualValues(t, series, series2)
	// Compare the patches.
	patches2, err := repo.ListPatches(ctx, series)
	assert.NoError(t, err)
	assert.EqualValues(t, patches, patches2)
}

func TestSeriesRepositoryList(t *testing.T) {
	client, ctx := NewTransientDB(t)
	repo := NewSeriesRepository(client)
	for _, series := range []*Series{
		{
			ExtID:       "series-3",
			Title:       "Series 3",
			PublishedAt: time.Date(2020, time.January, 1, 3, 0, 0, 0, time.UTC),
			Cc:          []string{"a"},
		},
		{
			ExtID:       "series-1",
			Title:       "Series 1",
			PublishedAt: time.Date(2020, time.January, 1, 1, 0, 0, 0, time.UTC),
			Cc:          []string{"a", "b"},
		},
		{
			ExtID:       "series-2",
			Title:       "Series 2",
			PublishedAt: time.Date(2020, time.January, 1, 2, 0, 0, 0, time.UTC),
			Cc:          []string{"c"},
		},
	} {
		err := repo.Insert(ctx, series, nil)
		assert.NoError(t, err)
	}

	t.Run("count", func(t *testing.T) {
		count, err := repo.Count(ctx)
		assert.NoError(t, err)
		assert.Equal(t, 3, count)
	})

	t.Run("all", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 3)
	})

	t.Run("with_limit", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{
			Limit: 2,
		}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 2)
		assert.Equal(t, "Series 3", list[0].Series.Title)
		assert.Equal(t, "Series 2", list[1].Series.Title)
	})

	t.Run("with_offset", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{
			Limit:  1,
			Offset: 1,
		}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
		assert.Equal(t, "Series 2", list[0].Series.Title)
	})

	t.Run("with_from", func(t *testing.T) {
		// Skips the latest series.
		list, err := repo.ListLatest(ctx, SeriesFilter{}, time.Date(2020, time.January, 1, 3, 0, 0, 0, time.UTC))
		assert.NoError(t, err)
		assert.Len(t, list, 2)
		assert.Equal(t, "Series 2", list[0].Series.Title)
		assert.Equal(t, "Series 1", list[1].Series.Title)
	})

	t.Run("filter_by_cc", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Cc: "a"}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 2)
	})

	// Start one session to test filtering by status.
	series2, err := repo.GetByExtID(ctx, "series-2")
	assert.NoError(t, err)

	dtd := &dummyTestData{t, ctx, client}
	session := dtd.dummySession(series2)
	dtd.addSessionTest(session, "test")
	t.Run("filter_status_waiting", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Status: SessionStatusWaiting}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
	})

	dtd.startSession(session)
	t.Run("filter_status_in_progress", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Status: SessionStatusInProgress}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
	})

	dtd.addSessionTest(session, "test")
	finding := dtd.addFinding(session, "title", "test")
	dtd.finishSession(session)
	t.Run("query_finding_count", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Status: SessionStatusFinished}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
		assert.Equal(t, 1, list[0].Findings, "there must be just one finding")
	})

	t.Run("query_with_findings", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{WithFindings: true}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
		assert.Equal(t, "Series 2", list[0].Series.Title)
	})

	dtd.invalidateFinding(finding)
	t.Run("invalidated_findings", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{WithFindings: true}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 0)
		// When not filtered, ensure invalidated findings are not counted in.
		list, err = repo.ListLatest(ctx, SeriesFilter{Status: SessionStatusFinished}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
		assert.Equal(t, 0, list[0].Findings)
	})

	t.Run("steps_failed", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Status: SessionStatusStepsFailed}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 0)
		err = NewSessionTestRepository(client).InsertOrUpdate(ctx, &SessionTest{
			SessionID: session.ID,
			TestName:  "test",
			Result:    api.TestFailed,
			UpdatedAt: time.Now(),
		}, nil)
		assert.NoError(t, err)
		list, err = repo.ListLatest(ctx, SeriesFilter{Status: SessionStatusStepsFailed}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
	})
}

// nolint: dupl
func TestSeriesRepositorySearch(t *testing.T) {
	client, ctx := NewTransientDB(t)
	repo := NewSeriesRepository(client)

	series1 := &Series{
		ExtID:       "series-search-1",
		Title:       "Kernel Series for ARM64",
		PublishedAt: time.Date(2020, time.January, 1, 1, 0, 0, 0, time.UTC),
	}
	patches1 := []*Patch{
		{
			Title: "arm64: patch for CPU",
			Seq:   1,
		},
		{
			Title: "arm64: another patch for memory",
			Seq:   2,
		},
	}
	err := repo.Insert(ctx, series1, patches1)
	assert.NoError(t, err)

	series2 := &Series{
		ExtID:       "series-search-2",
		Title:       "X86 Specific Patch Series",
		PublishedAt: time.Date(2020, time.January, 1, 2, 0, 0, 0, time.UTC),
	}
	patches2 := []*Patch{
		{
			Title: "x86: new feature",
			Seq:   1,
		},
	}
	err = repo.Insert(ctx, series2, patches2)
	assert.NoError(t, err)

	series3 := &Series{
		ExtID:       "series-search-3",
		Title:       "Generic Bug Fixes",
		PublishedAt: time.Date(2020, time.January, 1, 3, 0, 0, 0, time.UTC),
	}
	patches3 := []*Patch{
		{
			Title: "net: fix double free",
			Seq:   1,
		},
	}
	err = repo.Insert(ctx, series3, patches3)
	assert.NoError(t, err)

	t.Run("by_series_name", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Name: "Kernel Series"}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
		assert.Equal(t, series1.Title, list[0].Series.Title)
	})
	t.Run("by_patch_name", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Name: "double free"}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 1)
		assert.Equal(t, series3.Title, list[0].Series.Title)
	})
	t.Run("no_match", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Name: "nonexistent"}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 0)
	})
	t.Run("empty_search_string", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Name: ""}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 3) // All series should be returned if search strings are empty.
	})
	t.Run("search_across_series_and_patch", func(t *testing.T) {
		list, err := repo.ListLatest(ctx, SeriesFilter{Name: "patch"}, time.Time{})
		assert.NoError(t, err)
		assert.Len(t, list, 2)
		assert.Equal(t, series2.Title, list[0].Series.Title)
		assert.Equal(t, series1.Title, list[1].Series.Title)
	})
}

func TestSeriesRepositoryUpdate(t *testing.T) {
	client, ctx := NewTransientDB(t)
	repo := NewSeriesRepository(client)
	series := &Series{
		ExtID:       "ext-id",
		AuthorName:  "Name1 Name2",
		AuthorEmail: "some@email.com",
		Title:       "something",
		Version:     2,
		PublishedAt: time.Date(2020, time.January, 1, 3, 0, 0, 0, time.UTC),
		Cc:          []string{"email"},
	}
	err := repo.Insert(ctx, series, nil)
	assert.NoError(t, err)
	// Update the object.
	err = repo.Update(ctx, series.ID, func(series *Series) error {
		series.Title = "updated title"
		return nil
	})
	assert.NoError(t, err)
	// Check that the entity has been updated.
	series2, err := repo.GetByID(ctx, series.ID)
	assert.NoError(t, err)
	assert.Equal(t, "updated title", series2.Title)
}

func TestSeriesRepositoryListPreviousVersions(t *testing.T) {
	client, ctx := NewTransientDB(t)
	repo := NewSeriesRepository(client)

	baseTime := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	v1 := &Series{ExtID: "series-v1", Title: "My Series", Version: 1, PublishedAt: baseTime}
	v2 := &Series{ExtID: "series-v2", Title: "My Series", Version: 2, PublishedAt: baseTime.Add(time.Hour)}
	v3 := &Series{ExtID: "series-v3", Title: "My Series", Version: 3, PublishedAt: baseTime.Add(2 * time.Hour)}
	other := &Series{ExtID: "series-other", Title: "Other Series", Version: 1, PublishedAt: baseTime.Add(3 * time.Hour)}

	for _, series := range []*Series{v1, v2, v3, other} {
		err := repo.Insert(ctx, series, nil)
		assert.NoError(t, err)
	}

	list, err := repo.ListPreviousVersions(ctx, v3)
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, "series-v1", list[0].ExtID)
	assert.Equal(t, "series-v2", list[1].ExtID)

	list, err = repo.ListPreviousVersions(ctx, v2)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "series-v1", list[0].ExtID)

	list, err = repo.ListPreviousVersions(ctx, v1)
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestSeriesRepositoryListAllVersions(t *testing.T) {
	client, ctx := NewTransientDB(t)
	repo := NewSeriesRepository(client)

	baseTime := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	makeSeries := func(extID, title string, ver int64, offset time.Duration) *Series {
		return &Series{
			ExtID:       extID,
			Title:       title,
			Version:     ver,
			PublishedAt: baseTime.Add(offset),
		}
	}
	v1 := makeSeries("series-v1", "My Series", 1, 0)
	v3Resend := makeSeries("series-v3-resend", "My Series", 3, 3*time.Hour)
	v3 := makeSeries("series-v3", "My Series", 3, 2*time.Hour)
	v2 := makeSeries("series-v2", "My Series", 2, time.Hour)
	other := makeSeries("series-other", "Other Series", 1, 4*time.Hour)

	for _, s := range []*Series{v3Resend, v1, v3, v2, other} {
		require.NoError(t, repo.Insert(ctx, s, nil))
	}

	t.Run("ordered_same_title", func(t *testing.T) {
		list, err := repo.ListAllVersions(ctx, "My Series")
		require.NoError(t, err)
		require.Len(t, list, 4)
		want := []*Series{v1, v2, v3, v3Resend}
		for i, w := range want {
			assert.Equal(t, w.ID, list[i].ID)
			assert.Equal(t, w.ExtID, list[i].ExtID)
			assert.Equal(t, w.Version, list[i].Version)
			assert.True(t, list[i].PublishedAt.Equal(w.PublishedAt))
		}
	})

	t.Run("unrelated_title", func(t *testing.T) {
		list, err := repo.ListAllVersions(ctx, "Other Series")
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, other.ID, list[0].ID)
		assert.Equal(t, other.Version, list[0].Version)
		assert.True(t, list[0].PublishedAt.Equal(other.PublishedAt))
	})

	t.Run("nonexistent_title", func(t *testing.T) {
		list, err := repo.ListAllVersions(ctx, "Nonexistent")
		require.NoError(t, err)
		assert.Empty(t, list)
	})
}

func TestSeriesRepositoryListNewerVersions(t *testing.T) {
	client, ctx := NewTransientDB(t)
	repo := NewSeriesRepository(client)

	baseTime := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	makeSeries := func(extID, title string, ver int64, offset time.Duration) *Series {
		return &Series{
			ExtID:       extID,
			Title:       title,
			Version:     ver,
			PublishedAt: baseTime.Add(offset),
		}
	}
	oldV5 := makeSeries("old-v5", "My Series", 5, -time.Hour)
	v1 := makeSeries("v1", "My Series", 1, 0)
	v2 := makeSeries("v2", "My Series", 2, time.Hour)
	v3 := makeSeries("v3", "My Series", 3, 2*time.Hour)
	v3Resend := makeSeries("v3-resend", "My Series", 3, 3*time.Hour)
	other := makeSeries("other-v9", "Other Series", 9, 4*time.Hour)
	eqV1 := makeSeries("eq-v1", "Equal Time", 1, 0)
	eqV2 := makeSeries("eq-v2", "Equal Time", 2, 0)
	emptyV1 := makeSeries("empty-v1", "", 1, 0)
	emptyV2 := makeSeries("empty-v2", "", 2, time.Hour)

	for _, s := range []*Series{oldV5, v1, v2, v3, v3Resend, other, eqV1, eqV2, emptyV1, emptyV2} {
		require.NoError(t, repo.Insert(ctx, s, nil))
	}

	tests := []struct {
		name    string
		cur     *Series
		wantIDs []string
	}{
		{name: "v1_finds_newer_in_order_ignoring_older_high_ver", cur: v1, wantIDs: []string{v2.ID, v3.ID, v3Resend.ID}},
		{name: "v2_finds_v3_and_resend", cur: v2, wantIDs: []string{v3.ID, v3Resend.ID}},
		{name: "v3_ignores_same_version_resend", cur: v3},
		{name: "old_high_version_ignores_lower", cur: oldV5},
		{name: "equal_published_at_matches", cur: eqV1, wantIDs: []string{eqV2.ID}},
		{name: "empty_title_returns_empty", cur: emptyV1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			list, err := repo.ListNewerVersions(ctx, tc.cur)
			require.NoError(t, err)
			var gotIDs []string
			for _, s := range list {
				gotIDs = append(gotIDs, s.ID)
			}
			assert.Equal(t, tc.wantIDs, gotIDs)
		})
	}
}
