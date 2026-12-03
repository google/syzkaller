// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package covermerger

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
)

type FileVersProvider interface {
	GetFileVersions(targetFilePath string, repoCommits ...RepoCommit,
	) (FileVersions, error)
}

type monoRepo struct {
	repoCommits  map[RepoCommit]bool
	baseCommit   RepoCommit
	mu           sync.RWMutex
	repo         vcs.Repo
	objectReader vcs.BatchObjectReader

	readersMu sync.Mutex
	readers   []vcs.ObjectReader
	closed    bool
}

type FileVersions map[RepoCommit]string

func (mr *monoRepo) Close() error {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	mr.closed = true
	return mr.closeReaders()
}

func (mr *monoRepo) acquireReader() (vcs.ObjectReader, error) {
	mr.readersMu.Lock()
	if n := len(mr.readers); n > 0 {
		r := mr.readers[n-1]
		mr.readers[n-1] = nil
		mr.readers = mr.readers[:n-1]
		mr.readersMu.Unlock()
		return r, nil
	}
	mr.readersMu.Unlock()
	return mr.objectReader.NewObjectReader()
}

func (mr *monoRepo) releaseReader(r vcs.ObjectReader) {
	mr.readersMu.Lock()
	mr.readers = append(mr.readers, r)
	mr.readersMu.Unlock()
}

// closeReaders closes all pooled object readers. Must be called with mr.mu.Lock held.
func (mr *monoRepo) closeReaders() error {
	mr.readersMu.Lock()
	readers := mr.readers
	mr.readers = nil
	mr.readersMu.Unlock()
	var errs []error
	for _, r := range readers {
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (mr *monoRepo) GetFileVersions(targetFilePath string, repoCommits ...RepoCommit,
) (FileVersions, error) {
	mr.mu.RLock()
	if !mr.allRepoCommitsPresent(repoCommits) {
		mr.mu.RUnlock()
		if err := mr.cloneCommits(repoCommits); err != nil {
			return nil, err
		}
		mr.mu.RLock()
	}
	defer mr.mu.RUnlock()
	if mr.closed {
		return nil, errors.New("monorepo provider is closed")
	}
	reader, err := mr.acquireReader()
	if err != nil {
		return nil, fmt.Errorf("acquire object reader: %w", err)
	}
	res := make(FileVersions)
	for _, repoCommit := range repoCommits {
		fileBytes, err := reader.Object(targetFilePath, repoCommit.Commit)
		if err != nil {
			// It is ok if some file doesn't exist. It means we have repo FS diff.
			// Or the upstream commit doesn't exist anymore.
			if errors.Is(err, vcs.ErrObjectNotFound) {
				log.Logf(1, "repo.Object(%s, %s) error: %s", targetFilePath, repoCommit.Commit, err.Error())
				continue
			}
			// Do not return a failed reader to the pool.
			_ = reader.Close()
			return nil, fmt.Errorf("repo.Object(%s, %s): %w", targetFilePath, repoCommit.Commit, err)
		}
		res[repoCommit] = string(fileBytes)
	}
	mr.releaseReader(reader)
	return res, nil
}

func (mr *monoRepo) allRepoCommitsPresent(repoCommits []RepoCommit) bool {
	for _, repoCommit := range repoCommits {
		if _, exists := mr.repoCommits[repoCommit]; !exists {
			return false
		}
	}
	return true
}

func (mr *monoRepo) addRepoCommit(repoCommit RepoCommit) error {
	log.Logf(0, "cloning repo: %s, commit %s", repoCommit.Repo, repoCommit.Commit)
	repo, commit := repoCommit.Repo, repoCommit.Commit
	if repo == "" || commit == "" {
		panic("repo and commit are needed")
	}
	if _, err := mr.repo.CheckoutCommit(repo, commit); err != nil {
		log.Logf(0, "failed to CheckoutCommit(repo %s, commit %s): %s", repo, commit, err.Error())
		return err
	}
	return nil
}

func MakeMonoRepo(workdir string) FileVersProvider {
	repoPath := filepath.Join(workdir, "repos", "linux_kernels")
	repo, err := vcs.NewRepo(targets.Linux, "none", repoPath)
	if err != nil {
		panic(fmt.Sprintf("failed to create/open repo at %s: %s", repoPath, err.Error()))
	}
	objectReader, ok := repo.(vcs.BatchObjectReader)
	if !ok {
		panic(fmt.Sprintf("repo at %s does not implement vcs.BatchObjectReader", repoPath))
	}
	return &monoRepo{
		repoCommits:  map[RepoCommit]bool{},
		repo:         repo,
		objectReader: objectReader,
	}
}

func (mr *monoRepo) ensureCommit(repoCommit RepoCommit) error {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	if mr.closed {
		return errors.New("monorepo provider is closed")
	}
	if err := mr.ensureCommitLocked(repoCommit); err != nil {
		return err
	}
	mr.baseCommit = repoCommit
	return nil
}

func (mr *monoRepo) ensureCommitLocked(repoCommit RepoCommit) error {
	if present, exists := mr.repoCommits[repoCommit]; exists && present {
		return nil
	}
	commitExistsInRepo, err := mr.repo.CommitExists(repoCommit.Commit)
	if err != nil {
		log.Logf(0, "can't check CommitExists: %s", err.Error())
	}
	if commitExistsInRepo {
		mr.repoCommits[repoCommit] = true
		return nil
	}
	if err := mr.closeReaders(); err != nil {
		log.Logf(0, "failed to close object readers: %s", err.Error())
	}
	if err := mr.addRepoCommit(repoCommit); err != nil {
		return fmt.Errorf("failed to checkout commit %s from %s: %w", repoCommit.Commit, repoCommit.Repo, err)
	}
	mr.repoCommits[repoCommit] = true
	return nil
}

func (mr *monoRepo) presentProbeCommit() string {
	if mr.baseCommit.Commit != "" && mr.repoCommits[mr.baseCommit] {
		return mr.baseCommit.Commit
	}
	for rc, present := range mr.repoCommits {
		if present {
			return rc.Commit
		}
	}
	return ""
}

func (mr *monoRepo) cloneCommits(repoCommits []RepoCommit) error {
	mr.mu.Lock()
	defer mr.mu.Unlock()
	if mr.closed {
		return errors.New("monorepo provider is closed")
	}
	for attempt := range 2 {
		reinitDetected := false
		for _, repoCommit := range repoCommits {
			reinit, err := mr.cloneCommitLocked(repoCommit)
			if err != nil {
				return err
			}
			if reinit {
				reinitDetected = true
				break
			}
		}
		if !reinitDetected {
			return nil
		}
		if attempt == 1 {
			return errors.New("repository was repeatedly re-initialized while fetching commits")
		}
	}
	return nil
}

func (mr *monoRepo) cloneCommitLocked(repoCommit RepoCommit) (bool, error) {
	if _, exists := mr.repoCommits[repoCommit]; exists {
		return false, nil
	}
	commitExistsInRepo, err := mr.repo.CommitExists(repoCommit.Commit)
	if err != nil {
		log.Logf(0, "can't check CommitExists: %s", err.Error())
	}
	if commitExistsInRepo {
		mr.repoCommits[repoCommit] = true
		return false, nil
	}
	if err := mr.closeReaders(); err != nil {
		log.Logf(0, "failed to close object readers: %s", err.Error())
	}
	probeCommit := mr.presentProbeCommit()
	checkoutErr := mr.addRepoCommit(repoCommit)
	if checkoutErr != nil {
		if mr.baseCommit.Commit != "" && repoCommit == mr.baseCommit {
			return false, fmt.Errorf("failed to checkout base commit %s from %s: %w",
				repoCommit.Commit, repoCommit.Repo, checkoutErr)
		}
		// Verify the local repo itself is still healthy; only cache unreachable
		// historical commits when git confirms the local repo is intact.
		if _, existsErr := mr.repo.CommitExists(repoCommit.Commit); existsErr != nil {
			return false, fmt.Errorf("failed to checkout commit %s from %s: %w (CommitExists: %w)",
				repoCommit.Commit, repoCommit.Repo, checkoutErr, existsErr)
		}
	}
	// CheckoutCommit calls git.repair() which may re-initialize the repo and wipe
	// previously fetched commits; detect that and invalidate stale cache entries.
	if probeCommit != "" {
		probeExists, probeErr := mr.repo.CommitExists(probeCommit)
		if probeErr != nil {
			return false, fmt.Errorf("failed to check commit %s after checkout: %w", probeCommit, probeErr)
		}
		if !probeExists {
			log.Logf(0, "repo was re-initialized while fetching %s; clearing commit cache", repoCommit.Commit)
			clear(mr.repoCommits)
			mr.repoCommits[repoCommit] = checkoutErr == nil
			if mr.baseCommit.Commit != "" {
				if err := mr.ensureCommitLocked(mr.baseCommit); err != nil {
					return false, fmt.Errorf("restore base commit %s after repo re-init: %w", mr.baseCommit.Commit, err)
				}
			}
			return true, nil
		}
	}
	mr.repoCommits[repoCommit] = checkoutErr == nil
	return false, nil
}
