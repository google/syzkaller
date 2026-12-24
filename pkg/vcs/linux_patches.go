// Copyright 2023 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vcs

import (
	"fmt"
)

// BackportCommit describes a fix commit that must be cherry-picked to an older
// kernel revision in order to enable kernel build / boot.
type BackportCommit struct {
	// Backport is only applied if the commit is reachable from HEAD.
	GuiltyHash string `json:"guilty_hash"`
	// The hash of the commit to cherry-pick.
	FixHash string `json:"fix_hash"`
	// The field is only intended to make config files less cryptic.
	Comment string `json:"comment"`
}

// BackportCommits conditionally cherry-picks the given commits into the repository.
// A commit is only cherry-picked if its GuiltyHash is present (if specified)
// and a commit with the same original title is not already present.
func BackportCommits(repo Repo, commits []BackportCommit, remoteRepoURL string) (bool, error) {
	applied := false
	for _, info := range commits {
		if info.GuiltyHash != "" {
			contains, err := repo.Contains(info.GuiltyHash)
			if err != nil {
				return applied, fmt.Errorf("failed to check if %s is present: %w", info.GuiltyHash, err)
			}
			if !contains {
				// There's no reason to backport a fix.
				continue
			}
		}
		if remoteRepoURL != "" {
			err := repo.fetchRemote(remoteRepoURL, info.FixHash)
			if err != nil {
				return applied, fmt.Errorf("failed to fetch fix commit %s: %w", info.FixHash, err)
			}
		}
		fixCommitOrig, err := repo.Commit(info.FixHash)
		if err != nil {
			return applied, fmt.Errorf("fix commit %s not found: %w", info.FixHash, err)
		}
		// The default commit date range limit in GetCommitByTitle may not be enough
		// for old backports, so we set a custom cut-off date.
		fixCommit, err := repo.GetCommitByTitle(fixCommitOrig.Title, fixCommitOrig.CommitDate.AddDate(-1, 0, 0))
		if err != nil {
			return applied, err
		}
		if fixCommit != nil {
			// The fix is already present.
			continue
		}
		err = repo.cherryPick(info.FixHash)
		if err != nil {
			return applied, err
		}
		applied = true
	}
	return applied, nil
}
