// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package db

// TODO: split off some SeriesPatchesRepository.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/spanner"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/uuid"
	"google.golang.org/api/iterator"
)

type SeriesRepository struct {
	client *spanner.Client
	*genericEntityOps[Series, string]
}

func NewSeriesRepository(client *spanner.Client) *SeriesRepository {
	return &SeriesRepository{
		client: client,
		genericEntityOps: &genericEntityOps[Series, string]{
			client:   client,
			keyField: "ID",
			table:    "Series",
		},
	}
}

// PatchByID returns a patch by its ID.
// TODO: move to SeriesPatchesRepository?
func (repo *SeriesRepository) PatchByID(ctx context.Context, id string) (*Patch, error) {
	return readEntity[Patch](ctx, repo.client.Single(), spanner.Statement{
		SQL:    "SELECT * FROM Patches WHERE ID=@id",
		Params: map[string]any{"id": id},
	})
}

func (repo *SeriesRepository) GetByExtID(ctx context.Context, extID string) (*Series, error) {
	return readEntity[Series](ctx, repo.client.Single(), spanner.Statement{
		SQL:    "SELECT * FROM Series WHERE ExtID=@extID",
		Params: map[string]any{"extID": extID},
	})
}

var ErrSeriesExists = errors.New("the series already exists")

// Insert saves the series together with its patches.
// It returns ErrSeriesExists if a series with the same ExtID already exists.
// Insert fills in series.ID (if it's empty) and the ID/SeriesID fields of the patches.
func (repo *SeriesRepository) Insert(ctx context.Context, series *Series, patches []*Patch) error {
	if series.ID == "" {
		series.ID = uuid.NewString()
	}
	_, err := repo.client.ReadWriteTransaction(ctx,
		func(ctx context.Context, txn *spanner.ReadWriteTransaction) error {
			// Check if the series already exists.
			stmt := spanner.Statement{
				SQL:    "SELECT 1 from `Series` WHERE `ExtID`=@extID",
				Params: map[string]any{"ExtID": series.ExtID},
			}
			iter := txn.Query(ctx, stmt)
			defer iter.Stop()

			_, iterErr := iter.Next()
			if iterErr == nil {
				return ErrSeriesExists
			} else if iterErr != iterator.Done {
				return iterErr
			}
			// Save the objects.
			var stmts []*spanner.Mutation
			seriesStmt, err := spanner.InsertStruct("Series", series)
			if err != nil {
				return err
			}
			stmts = append(stmts, seriesStmt)
			for _, patch := range patches {
				patch.ID = uuid.NewString()
				patch.SeriesID = series.ID
				stmt, err := spanner.InsertStruct("Patches", patch)
				if err != nil {
					return err
				}
				stmts = append(stmts, stmt)
			}
			return txn.BufferWrite(stmts)
		})
	return err
}

func (repo *SeriesRepository) Count(ctx context.Context) (int, error) {
	stmt := spanner.Statement{SQL: "SELECT COUNT(*) FROM `Series`"}
	var count int64
	err := repo.client.Single().Query(ctx, stmt).Do(func(row *spanner.Row) error {
		return row.Column(0, &count)
	})
	return int(count), err
}

type SeriesWithSession struct {
	Series   *Series
	Session  *Session
	Findings int
}

type SeriesFilter struct {
	Cc            string
	Status        SessionStatus
	WithFindings  bool
	PreventedBugs bool
	Limit         int
	Offset        int
	Name          string
}

// ListLatest returns the list of series ordered by the decreasing PublishedAt value.
func (repo *SeriesRepository) ListLatest(ctx context.Context, filter SeriesFilter,
	maxPublishedAt time.Time) ([]*SeriesWithSession, error) {
	ro := repo.client.ReadOnlyTransaction()
	defer ro.Close()

	stmt := spanner.Statement{
		SQL:    "SELECT Series.* FROM Series",
		Params: map[string]any{},
	}
	var conds []string

	if !maxPublishedAt.IsZero() {
		conds = append(conds, "PublishedAt < @toTime")
		stmt.Params["toTime"] = maxPublishedAt
	}
	if filter.Cc != "" {
		conds = append(conds, "@cc IN UNNEST(Cc)")
		stmt.Params["cc"] = filter.Cc
	}
	if filter.Name != "" {
		conds = append(conds, `ID IN(
SELECT ID FROM SERIES 
WHERE SEARCH(Series.TitleTokens, @name)
UNION DISTINCT
SELECT SeriesID FROM Patches
WHERE SEARCH(Patches.TitleTokens, @name)
)`)
		stmt.Params["name"] = filter.Name
	}
	if filter.Status != SessionStatusAny {
		// It could have been an INNER JOIN in the main query, but let's favor the simpler code
		// in this function.
		// The optimizer should transform the query to a JOIN anyway.
		if filter.Status == SessionStatusStepsFailed {
			// Ideally we should have also considered all Sessions related to each Series,
			// but for the current use cases this extra complication is not worth it, so
			// let's just look at the session steps of the latest session.
			conds = append(conds, "Series.LatestSessionID IS NOT NULL")
			conds = append(conds, "EXISTS("+
				"SELECT 1 FROM SessionTests WHERE "+
				"SessionTests.SessionID = Series.LatestSessionID AND SessionTests.Result = @testResult)")
			stmt.Params["testResult"] = api.TestFailed
		} else {
			var statusCond = "EXISTS(SELECT 1 FROM Sessions WHERE"
			switch filter.Status {
			case SessionStatusWaiting:
				statusCond += " Sessions.SeriesID = Series.ID AND Sessions.StartedAt IS NULL"
			case SessionStatusInProgress:
				statusCond += " Sessions.ID = Series.LatestSessionID AND Sessions.FinishedAt IS NULL"
			case SessionStatusFinished:
				statusCond += " Sessions.ID = Series.LatestSessionID AND Sessions.FinishedAt IS NOT NULL" +
					" AND Sessions.SkipReason IS NULL"
			case SessionStatusSkipped:
				statusCond += " Sessions.ID = Series.LatestSessionID AND Sessions.SkipReason IS NOT NULL"
			default:
				return nil, fmt.Errorf("unknown status value: %q", filter.Status)
			}
			statusCond += ")"
			conds = append(conds, statusCond)
		}
	}
	if filter.WithFindings {
		conds = append(conds, "Series.LatestSessionID IS NOT NULL AND EXISTS("+
			"SELECT 1 FROM Findings WHERE "+
			"Findings.SessionID = Series.LatestSessionID AND Findings.InvalidatedAt IS NULL)")
	}
	if filter.PreventedBugs {
		conds = append(conds, "EXISTS("+
			"SELECT 1 FROM SeriesStats WHERE SeriesStats.ID = Series.ID AND SeriesStats.PreventedBugs > 0)")
	}
	if len(conds) != 0 {
		stmt.SQL += " WHERE " + strings.Join(conds, " AND ")
	}
	stmt.SQL += " ORDER BY PublishedAt DESC, ID"
	if filter.Limit > 0 {
		stmt.SQL += " LIMIT @limit"
		stmt.Params["limit"] = filter.Limit
	}
	if filter.Offset > 0 {
		stmt.SQL += " OFFSET @offset"
		stmt.Params["offset"] = filter.Offset
	}
	seriesList, err := readEntities[Series](ctx, ro, stmt)
	if err != nil {
		return nil, err
	}

	// Now query Sessions.
	var ret []*SeriesWithSession
	for _, series := range seriesList {
		obj := &SeriesWithSession{Series: series}
		ret = append(ret, obj)
	}

	// And the rest of the data.
	err = repo.querySessions(ctx, ro, ret)
	if err != nil {
		return nil, fmt.Errorf("failed to query sessions: %w", err)
	}
	err = repo.queryFindingCounts(ctx, ro, ret)
	if err != nil {
		return nil, fmt.Errorf("failed to query finding counts: %w", err)
	}
	return ret, nil
}

func (repo *SeriesRepository) ListAllVersions(ctx context.Context, title string) ([]*Series, error) {
	if title == "" {
		return nil, nil
	}
	ro := repo.client.ReadOnlyTransaction()
	defer ro.Close()
	return readEntities[Series](ctx, ro, spanner.Statement{
		SQL: "SELECT * FROM Series WHERE Title = @title ORDER BY Version, PublishedAt",
		Params: map[string]any{
			"title": title,
		},
	})
}

// ListPreviousVersions returns the lower versions of the series that were published no later than it.
// nolint: dupl
func (repo *SeriesRepository) ListPreviousVersions(ctx context.Context, series *Series) ([]*Series, error) {
	return repo.listVersions(ctx, series.Title, func(v *Series) bool {
		return v.Version < series.Version && !v.PublishedAt.After(series.PublishedAt)
	})
}

// ListNewerVersions returns the higher versions of the series that were published no earlier than it.
// nolint: dupl
func (repo *SeriesRepository) ListNewerVersions(ctx context.Context, series *Series) ([]*Series, error) {
	return repo.listVersions(ctx, series.Title, func(v *Series) bool {
		return v.Version > series.Version && !v.PublishedAt.Before(series.PublishedAt)
	})
}

func (repo *SeriesRepository) listVersions(ctx context.Context, title string,
	keep func(*Series) bool) ([]*Series, error) {
	all, err := repo.ListAllVersions(ctx, title)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(v *Series) bool { return !keep(v) }), nil
}

func (repo *SeriesRepository) querySessions(ctx context.Context, ro *spanner.ReadOnlyTransaction,
	seriesList []*SeriesWithSession) error {
	idToSeries := map[string]*SeriesWithSession{}
	var keys []string
	for _, item := range seriesList {
		series := item.Series
		idToSeries[series.ID] = item
		if !series.LatestSessionID.IsNull() {
			keys = append(keys, series.LatestSessionID.String())
		}
	}
	if len(keys) == 0 {
		return nil
	}
	sessions, err := readEntities[Session](ctx, ro, spanner.Statement{
		SQL: "SELECT * FROM Sessions WHERE ID IN UNNEST(@ids)",
		Params: map[string]any{
			"ids": keys,
		},
	})
	if err != nil {
		return err
	}
	for _, session := range sessions {
		obj := idToSeries[session.SeriesID]
		if obj != nil {
			obj.Session = session
		}
	}
	return nil
}

func (repo *SeriesRepository) queryFindingCounts(ctx context.Context, ro *spanner.ReadOnlyTransaction,
	seriesList []*SeriesWithSession) error {
	var keys []string
	sessionToSeries := map[string]*SeriesWithSession{}
	for _, series := range seriesList {
		if series.Session == nil || series.Session.Status() != SessionStatusFinished {
			continue
		}
		keys = append(keys, series.Session.ID)
		sessionToSeries[series.Session.ID] = series
	}
	if len(keys) == 0 {
		return nil
	}

	type findingCount struct {
		SessionID string `spanner:"SessionID"`
		Count     int64  `spanner:"Count"`
	}
	list, err := readEntities[findingCount](ctx, repo.client.Single(), spanner.Statement{
		SQL: "SELECT `SessionID`, COUNT(`ID`) as `Count` FROM `Findings` " +
			"WHERE `SessionID` IN UNNEST(@ids) AND `Findings`.`InvalidatedAt` IS NULL " +
			"GROUP BY `SessionID`",
		Params: map[string]any{
			"ids": keys,
		},
	})
	if err != nil {
		return err
	}
	for _, item := range list {
		sessionToSeries[item.SessionID].Findings = int(item.Count)
	}
	return nil
}

// ListPatches returns the list of patches for the given series.
// golint sees too much similarity with SessionRepository's ListForSeries, but in reality there's not.
func (repo *SeriesRepository) ListPatches(ctx context.Context, series *Series) ([]*Patch, error) {
	return readEntities[Patch](ctx, repo.client.Single(), spanner.Statement{
		SQL: "SELECT * FROM `Patches` WHERE `SeriesID` = @seriesID ORDER BY `Seq`",
		Params: map[string]any{
			"seriesID": series.ID,
		},
	})
}
