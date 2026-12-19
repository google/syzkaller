// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vcs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/mail"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/hash"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/osutil"
)

type gitRepo struct {
	*Git
}

func newGitRepo(dir string, ignoreCC map[string]bool, opts []RepoOpt) *gitRepo {
	var cfg repoConfig
	for _, opt := range opts {
		opt(&cfg)
	}
	return &gitRepo{
		Git: &Git{
			Dir:          dir,
			Sandbox:      !cfg.dontSandbox,
			ReadOnlyDirs: cfg.readOnlyDirs,
			precious:     cfg.precious,
			ignoreCC:     ignoreCC,
		},
	}
}

const (
	kernelOrgGitPrefix   = "git://git.kernel.org/"
	kernelOrgHTTPSPrefix = "https://git.kernel.org/"
)

// CanonicalRepoURL returns the canonical address of the repository.
// The same repository may be known under several addresses: git://git.kernel.org/ addresses were
// replaced with https://git.kernel.org/ ones, but the old ones are still present in the stored data.
// Use it when a repository address is used as a key, and SameRepo to compare addresses.
func CanonicalRepoURL(repo string) string {
	if rest, ok := strings.CutPrefix(repo, kernelOrgGitPrefix); ok {
		return kernelOrgHTTPSPrefix + rest
	}
	return repo
}

// SameRepo says if the two addresses refer to the same repository.
// Repository addresses must not be compared as strings, see CanonicalRepoURL.
func SameRepo(repo1, repo2 string) bool {
	return CanonicalRepoURL(repo1) == CanonicalRepoURL(repo2)
}

// Prevent repo/submodule configs from executing hooks, fsmonitor, or GPG
// helpers, prevent git from detaching background maintenance processes (which
// can be killed on PID-namespace/container exit and leave stale locks), and
// upgrade cleartext git://git.kernel.org/ URLs (including cached remotes and
// submodules) to HTTPS.
var gitHardeningConfig = [][2]string{
	{"core.hooksPath", "/dev/null"},
	{"core.fsmonitor", "false"},
	{"commit.gpgSign", "false"},
	{"tag.gpgSign", "false"},
	{"push.gpgSign", "false"},
	{"log.showSignature", "false"},
	{"gc.autoDetach", "false"},
	{"maintenance.autoDetach", "false"},
	{"url." + kernelOrgHTTPSPrefix + ".insteadOf", kernelOrgGitPrefix},
}

func gitConfigEnv(entries [][2]string) []string {
	env := make([]string, 0, 1+2*len(entries))
	env = append(env, fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(entries)))
	for i, e := range entries {
		env = append(env,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, e[0]),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, e[1]),
		)
	}
	return env
}

// sandboxedGitEnv restricts allowed transport protocols (e.g. to forbid ext::).
// ssh and sso can't work inside the sandbox (there is no direct network access),
// so they are only allowed for unsandboxed git.
// Setting GIT_PROXY_COMMAND= blocks repo-local core.gitProxy (which uses first-match-wins
// semantics, so -c/GIT_CONFIG_* alone cannot override .git/config); bwrap overrides
// GIT_PROXY_COMMAND with its proxy script when SandboxAllowNet is enabled.
// GIT_ASKPASS= and GIT_TERMINAL_PROMPT=0 disable core.askPass, SSH_ASKPASS, and
// interactive prompts, and credential.helper= clears any repo-local credential
// helpers (sandboxed auth cookies are staged via http.cookiefile).
func sandboxedGitEnv(extra ...string) []string {
	cfg := append(slices.Clone(gitHardeningConfig), [2]string{"credential.helper", ""})
	return slices.Concat(
		extra,
		[]string{
			"GIT_ALLOW_PROTOCOL=file:git:http:https",
			"GIT_PROXY_COMMAND=",
			"GIT_ASKPASS=",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_CONFIG_PARAMETERS=",
		},
		gitConfigEnv(cfg),
	)
}

func unsandboxedGitEnv(extra ...string) []string {
	// We have to filter various git environment variables - if
	// these variables are set (e.g. if a test is being run as
	// part of a rebase) we're going to be acting on some other
	// repository (e.g the syzkaller tree itself) rather than the
	// intended repo.
	env := os.Environ()
	env = slices.DeleteFunc(env, func(e string) bool {
		return strings.HasPrefix(e, "GIT_DIR") ||
			strings.HasPrefix(e, "GIT_WORK_TREE") ||
			strings.HasPrefix(e, "GIT_INDEX_FILE") ||
			strings.HasPrefix(e, "GIT_OBJECT_DIRECTORY") ||
			strings.HasPrefix(e, "GIT_CONFIG_")
	})
	return slices.Concat(
		env,
		extra,
		[]string{
			"GIT_ALLOW_PROTOCOL=file:git:http:https:ssh:sso",
			"GIT_CONFIG_PARAMETERS=",
		},
		gitConfigEnv(gitHardeningConfig),
	)
}

// addLocalRepo makes a local repository used as a remote (in tests and local/self-hosted
// setups) readable inside the sandbox; only directories that look like git repositories
// are mounted.
func (git *gitRepo) addLocalRepo(repo string) {
	p := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(repo), "file://"))
	if !filepath.IsAbs(p) || p == "/" || p == filepath.Clean(git.Dir) ||
		slices.Contains(git.ReadOnlyDirs, p) || !isGitRepo(p) {
		return
	}
	git.ReadOnlyDirs = append(git.ReadOnlyDirs, p)
}

// isGitRepo does an approximate check that dir is a (possibly bare) git repository.
func isGitRepo(dir string) bool {
	return osutil.IsExist(filepath.Join(dir, ".git")) ||
		osutil.IsExist(filepath.Join(dir, "HEAD")) && osutil.IsExist(filepath.Join(dir, "objects"))
}

// GitAlternateDirs returns valid git object directories listed in repoDir's
// .git/objects/info/alternates (created by git clone --shared / --reference) so
// sandboxed commands can read shared objects without callers passing them manually.
func GitAlternateDirs(repoDir string) []string {
	return gitAlternateDirs(gitDirPath(repoDir))
}

func gitAlternateDirs(gitDir string) []string {
	if gitDir == "" {
		return nil
	}
	data, err := osutil.ReadFileInRoot(gitDir, filepath.FromSlash("objects/info/alternates"))
	if err != nil {
		return nil
	}
	var dirs []string
	for line := range strings.SplitSeq(string(data), "\n") {
		alt := strings.TrimRight(line, "\r")
		if alt == "" || strings.HasPrefix(alt, "#") {
			continue
		}
		if !filepath.IsAbs(alt) {
			alt = filepath.Join(gitDir, "objects", alt)
		}
		alt = filepath.Clean(alt)
		if alt != "/" && isDirNoSymlink(alt) &&
			isDirNoSymlink(filepath.Join(alt, "pack")) &&
			isDirNoSymlink(filepath.Join(alt, "info")) &&
			!slices.Contains(dirs, alt) {
			dirs = append(dirs, alt)
		}
	}
	return dirs
}

// GitReadOnlyDirs returns repoDir's .git directory (if present and not a symlink)
// and its shared object directories. Sandboxed non-git commands that get repoDir mounted
// read-write (builds, kernel scripts) should mount these read-only, so that they can't
// tamper with the repository config or alternates, which are later trusted by git commands.
func GitReadOnlyDirs(repoDir string) []string {
	gitDir := gitDirPath(repoDir)
	if gitDir == "" {
		return nil
	}
	return append(gitAlternateDirs(gitDir), gitDir)
}

// TODO: regular .git files ("gitdir: ...") used by git submodules and worktrees are
// skipped for now. Supporting them safely requires bounded root-confined reads and
// validating resolved targets without following symlinks inside writable directories.
func gitDirPath(repoDir string) string {
	if repoDir == "" {
		return ""
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return ""
	}
	gitDir := filepath.Join(absRepo, ".git")
	if !isDirNoSymlink(gitDir) {
		return ""
	}
	return gitDir
}

func isDirNoSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}

func branchRefspec(branch string) string {
	return fmt.Sprintf("+refs/heads/%s:refs/remotes/origin/%s", branch, branch)
}

func (git *gitRepo) Poll(repo, branch string) (*Commit, error) {
	git.addLocalRepo(repo)
	cloned, err := git.syncOriginBranch(repo, branch)
	if err != nil {
		return nil, err
	}
	// Use refs/remotes/origin/<branch> for the case the branch was force-pushed,
	// in such case local <branch> is not the same as origin/<branch> and we would
	// be stuck with the local version forever (git checkout won't fail).
	ref := "refs/remotes/origin/" + branch
	if _, err := git.Run("checkout", ref); err != nil {
		if cloned || git.precious {
			return nil, err
		}
		if err := git.clone(repo, branch, err); err != nil {
			return nil, err
		}
		if _, err := git.Run("checkout", ref); err != nil {
			return nil, err
		}
	}
	if _, err := git.runWithNet("submodule", "update", "--init"); err != nil {
		return nil, err
	}
	return git.Commit(HEAD)
}

func (git *gitRepo) syncOriginBranch(repo, branch string) (cloned bool, err error) {
	if !osutil.IsExist(filepath.Join(git.Dir, ".git")) {
		return true, git.clone(repo, branch, nil)
	}
	if err := git.Reset(); err != nil {
		return true, git.clone(repo, branch, err)
	}
	if err := git.setOrigin(repo); err != nil {
		return true, git.clone(repo, branch, err)
	}
	if output, err := git.runWithNet("fetch", "--force", "origin", branchRefspec(branch)); err != nil {
		if isLocalRepoError(output) {
			return true, git.clone(repo, branch, err)
		}
		// Avoid wiping the local repo on network, proxy, or remote errors:
		// re-cloning would fail as well or trigger unnecessary full re-downloads.
		return false, err
	}
	return false, nil
}

func (git *gitRepo) setOrigin(repo string) error {
	origin, err := git.getURL("origin")
	if err != nil {
		_, err = git.Run("remote", "add", "--", "origin", repo)
		return err
	}
	if !SameRepo(strings.TrimSpace(origin), repo) {
		_, err = git.Run("remote", "set-url", "--", "origin", repo)
		return err
	}
	return nil
}

func (git Git) getURL(remote string) (string, error) {
	url, err := git.Run("remote", "get-url", remote)
	if err != nil {
		return "", err
	}
	return string(url), nil
}

// isLocalRepoError reports whether git fetch output indicates local repository
// or ref corruption that can be recovered by wiping and re-cloning, rather than
// a transient network, proxy, or remote error.
func isLocalRepoError(output []byte) bool {
	for line := range bytes.SplitSeq(output, []byte{'\n'}) {
		// Ignore server-sent messages prefixed with "remote:".
		if bytes.HasPrefix(bytes.TrimSpace(line), []byte("remote:")) {
			continue
		}
		for _, pattern := range localRepoErrorPatterns {
			if bytes.Contains(line, pattern) {
				return true
			}
		}
	}
	return false
}

var localRepoErrorPatterns = [][]byte{
	[]byte("fatal: not a git repository"),
	[]byte("fatal: bad config line "),
	[]byte("fatal: bad object "),
	[]byte("fatal: loose object "),
	[]byte("fatal: packed object "),
	[]byte("is far too short to be a packfile"),
	[]byte("is not a GIT packfile"),
	[]byte("does not match index"),
	[]byte("cannot open index for "),
	[]byte("non-monotonic index"),
	[]byte("index file corrupt"),
	[]byte("index file smaller than expected"),
	[]byte("error: object file "),
	[]byte("error: unable to unpack "),
	[]byte("error: cannot lock ref "),
	[]byte("error: some local refs could not be updated"),
	[]byte(".lock': File exists"),
}

func (git *gitRepo) CheckoutBranch(repo, branch string) (*Commit, error) {
	git.addLocalRepo(repo)
	if err := git.repair(); err != nil {
		return nil, err
	}
	repoHash := hash.String([]byte(repo))
	// Because the HEAD is detached, submodules assumes "origin" to be the default
	// remote when initializing.
	// This sets "origin" to be the current remote.
	// Ignore errors as we can double add or remove the same remote and that will fail.
	git.Run("remote", "rm", "origin")
	git.Run("remote", "add", "--", "origin", repo)
	git.Run("remote", "add", "--", repoHash, repo)
	_, err := git.runWithNet("fetch", "--force", "--", repoHash, branch)
	if err != nil {
		return nil, err
	}
	if _, err := git.Run("checkout", "FETCH_HEAD", "--force"); err != nil {
		return nil, err
	}
	if _, err := git.runWithNet("submodule", "update", "--init"); err != nil {
		return nil, err
	}
	// If the branch checkout had to be "forced" the directory may
	// contain remaining untracked files.
	// Clean again to ensure the new branch is in a clean state.
	if err := git.repair(); err != nil {
		return nil, err
	}
	return git.Commit(HEAD)
}

func (git *gitRepo) CheckoutCommit(repo, commit string) (*Commit, error) {
	if err := git.repair(); err != nil {
		return nil, err
	}
	if err := git.fetchRemote(repo, commit); err != nil {
		return nil, err
	}
	return git.SwitchCommit(commit)
}

func (git *gitRepo) FetchTags(repo string) error {
	git.addLocalRepo(repo)
	if err := git.repair(); err != nil {
		return err
	}
	repoHash := hash.String([]byte(repo))
	// Ignore error as we can double add the same remote and that will fail.
	git.Run("remote", "add", "--", repoHash, repo)
	_, err := git.runWithNet("fetch", "--force", "--tags", repoHash)
	return err
}

func (git *gitRepo) fetchRemote(repo, commit string) error {
	git.addLocalRepo(repo)
	if gitFullHashRe.MatchString(commit) {
		// If the commit is already present locally, we don't need to fetch it.
		// This also makes us resilient to cases where the remote has force-pushed
		// and the commit is no longer reachable there (but we still have it).
		if ok, _ := git.CommitExists(commit); ok {
			return nil
		}
	}
	repoHash := hash.String([]byte(repo))
	// Ignore error as we can double add the same remote and that will fail.
	git.Run("remote", "add", "--", repoHash, repo)
	fetchArgs := []string{"fetch", "--force", "--tags", repoHash}
	if gitFullHashRe.MatchString(commit) {
		// This trick only works with full commit hashes.
		fetchArgs = append(fetchArgs, commit)
	}
	_, err := git.runWithNet(fetchArgs...)
	if err != nil {
		if verbose, ok := errors.AsType[*osutil.VerboseError](err); ok &&
			bytes.Contains(verbose.Output, []byte("error: cannot lock ref")) {
			// It can happen that the fetched repo has tags names that conflict
			// with the ones already present in the repository.
			// Try to fetch more, but this time prune tags, it should help.
			// The --prune-tags option will remove all tags that are not present
			// in this remote repo, so don't do it always. Only when necessary.
			_, err = git.runWithNet("fetch", "--force", "--tags", "--prune", "--prune-tags", repoHash)
		}
	}
	return err
}

func (git *gitRepo) SwitchCommit(commit string) (*Commit, error) {
	if strings.HasPrefix(commit, "-") {
		return nil, fmt.Errorf("invalid commit %q", commit)
	}
	if !git.precious {
		git.Run("reset", "--hard")
		git.Run("clean", "-fdx")
	}
	if _, err := git.Run("checkout", commit); err != nil {
		return nil, err
	}
	if _, err := git.runWithNet("submodule", "update", "--init"); err != nil {
		return nil, err
	}
	return git.Commit(HEAD)
}

func (git *gitRepo) clone(repo, branch string, reason error) error {
	git.addLocalRepo(repo)
	if git.precious {
		return fmt.Errorf("won't reinit precious repo")
	}
	if err := git.initRepo(reason); err != nil {
		return err
	}
	if _, err := git.Run("remote", "add", "--", "origin", repo); err != nil {
		return err
	}
	if _, err := git.runWithNet("fetch", "--force", "origin", branchRefspec(branch)); err != nil {
		return err
	}
	return nil
}

func (git *gitRepo) repair() error {
	if err := git.Reset(); err != nil {
		return git.initRepo(err)
	}
	return nil
}

func (git *gitRepo) initRepo(reason error) error {
	if reason != nil {
		log.Logf(1, "git: initializing repo at %v: %v", git.Dir, reason)
	}
	if err := os.RemoveAll(git.Dir); err != nil {
		return fmt.Errorf("failed to remove repo dir: %w", err)
	}
	if err := osutil.MkdirAll(git.Dir); err != nil {
		return fmt.Errorf("failed to create repo dir: %w", err)
	}
	if git.Sandbox {
		if err := osutil.SandboxChown(git.Dir); err != nil {
			return err
		}
	}
	if _, err := git.Run("init"); err != nil {
		return err
	}
	return nil
}

func (git *gitRepo) Contains(commit string) (bool, error) {
	contained, err := git.ContainedIn(HEAD, commit)
	if err == nil {
		return contained, nil
	}
	// A commit that is missing from the repository is not contained in HEAD.
	if exists, existsErr := git.CommitExists(commit); existsErr == nil && !exists {
		return false, nil
	}
	return false, err
}

const gitDateFormat = "Mon Jan 2 15:04:05 2006 -0700"

func gitParseCommit(output, user, domain []byte, ignoreCC map[string]bool) (*Commit, error) {
	lines := bytes.Split(output, []byte{'\n'})
	if len(lines) < 8 || len(lines[0]) != 40 {
		return nil, fmt.Errorf("unexpected git log output: %q", output)
	}
	date, err := time.Parse(gitDateFormat, string(lines[4]))
	if err != nil {
		return nil, fmt.Errorf("failed to parse date in git log output: %w\n%q", err, output)
	}
	commitDate, err := time.Parse(gitDateFormat, string(lines[6]))
	if err != nil {
		return nil, fmt.Errorf("failed to parse date in git log output: %w\n%q", err, output)
	}
	recipients := make(map[string]bool)
	recipients[strings.ToLower(string(lines[2]))] = true
	var tags []string
	// Use summary line + all description lines.
	for _, line := range append([][]byte{lines[1]}, lines[7:]...) {
		if user != nil {
			userPos := bytes.Index(line, user)
			if userPos != -1 {
				domainPos := bytes.Index(line[userPos+len(user)+1:], domain)
				if domainPos != -1 {
					startPos := userPos + len(user)
					endPos := userPos + len(user) + domainPos + 1
					tag := string(line[startPos:endPos])
					present := slices.Contains(tags, tag)
					if !present {
						tags = append(tags, tag)
					}
				}
			}
		}
		for _, re := range ccRes {
			matches := re.FindSubmatchIndex(line)
			if matches == nil {
				continue
			}
			addr, err := mail.ParseAddress(string(line[matches[2]:matches[3]]))
			if err != nil {
				break
			}
			email := strings.ToLower(addr.Address)
			if ignoreCC[email] {
				continue
			}
			recipients[email] = true
			break
		}
	}
	sortedRecipients := make(Recipients, 0, len(recipients))
	for addr := range recipients {
		sortedRecipients = append(sortedRecipients, RecipientInfo{mail.Address{Address: addr}, To})
	}
	sort.Sort(sortedRecipients)
	parents := strings.Split(string(lines[5]), " ")
	com := &Commit{
		Hash:       string(lines[0]),
		Title:      string(lines[1]),
		Author:     string(lines[2]),
		AuthorName: string(lines[3]),
		Parents:    parents,
		Recipients: sortedRecipients,
		Tags:       tags,
		Date:       date,
		CommitDate: commitDate,
	}
	return com, nil
}

func (git *gitRepo) GetCommitByTitle(title string, since time.Time) (*Commit, error) {
	commits, _, err := git.GetCommitsByTitles([]string{title}, since)
	if err != nil || len(commits) == 0 {
		return nil, err
	}
	return commits[0], nil
}

const (
	fetchCommitsMaxAgeInYears = 5
)

func (git *gitRepo) GetCommitsByTitles(titles []string, since time.Time) ([]*Commit, []string, error) {
	var greps []string
	m := make(map[string]string)
	for _, title := range titles {
		canonical := CanonicalizeCommit(title)
		greps = append(greps, canonical)
		m[canonical] = title
	}
	if since.IsZero() {
		since = time.Now().AddDate(-fetchCommitsMaxAgeInYears, 0, 0)
	}
	sinceStr := since.Format("01-02-2006")
	commits, err := git.fetchCommits(sinceStr, HEAD, "", "", greps, true)
	if err != nil {
		return nil, nil, err
	}
	var results []*Commit
	for _, com := range commits {
		canonical := CanonicalizeCommit(com.Title)
		if orig := m[canonical]; orig != "" {
			delete(m, canonical)
			results = append(results, com)
			com.Title = orig
		}
	}
	var missing []string
	for _, orig := range m {
		missing = append(missing, orig)
	}
	return results, missing, nil
}

func (git *gitRepo) LatestCommits(afterCommit string, afterDate time.Time) ([]CommitShort, error) {
	args := []string{"log", "--pretty=format:%h:%cd"}
	if !afterDate.IsZero() {
		args = append(args, "--since", afterDate.Format(time.RFC3339))
	}
	if afterCommit != "" {
		args = append(args, "--end-of-options", afterCommit+"..", "--")
	}
	output, err := git.Run(args...)
	if err != nil {
		return nil, err
	}
	if len(output) == 0 {
		return nil, nil
	}
	var ret []CommitShort
	for line := range strings.SplitSeq(string(output), "\n") {
		hash, date, _ := strings.Cut(line, ":")
		commitDate, err := time.Parse(gitDateFormat, date)
		if err != nil {
			return nil, fmt.Errorf("failed to parse date in %q: %w", line, err)
		}
		ret = append(ret, CommitShort{Hash: hash, CommitDate: commitDate})
	}
	return ret, nil
}

func (git *gitRepo) ExtractFixTagsFromCommits(baseCommit, emailStr string) ([]*Commit, error) {
	user, domain, err := email.Split(emailStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse email %q: %w", emailStr, err)
	}
	grep := user + "+.*" + domain
	since := time.Now().AddDate(-fetchCommitsMaxAgeInYears, 0, 0).Format("01-02-2006")
	return git.fetchCommits(since, baseCommit, user, domain, []string{grep}, false)
}

func (git *gitRepo) Bisect(bad, good string, dt debugtracer.DebugTracer, pred func() (BisectResult,
	error)) ([]*Commit, error) {
	if strings.HasPrefix(bad, "-") || strings.HasPrefix(good, "-") {
		return nil, fmt.Errorf("invalid bisect revisions %q, %q", bad, good)
	}
	git.Reset()
	firstBad, err := git.Commit(bad)
	if err != nil {
		return nil, err
	}
	output, err := git.Run("bisect", "start", bad, good)
	if err != nil {
		return nil, err
	}
	defer git.Reset()
	dt.Logf("# git bisect start %v %v\n%s", bad, good, output)
	current, err := git.Commit(HEAD)
	if err != nil {
		return nil, err
	}
	var bisectTerms = [...]string{
		BisectBad:  "bad",
		BisectGood: "good",
		BisectSkip: "skip",
	}
	for {
		res, err := pred()
		// Linux EnvForCommit may cherry-pick some fixes, reset these before the next step.
		git.Run("reset", "--hard")
		if err != nil {
			return nil, err
		}
		if res == BisectBad {
			firstBad = current
		}
		output, err = git.Run("bisect", bisectTerms[res])
		dt.Logf("# git bisect %v %v\n%s", bisectTerms[res], current.Hash, output)
		if err != nil {
			if bytes.Contains(output, []byte("There are only 'skip'ped commits left to test")) {
				return git.bisectInconclusive(output)
			}
			return nil, err
		}
		next, err := git.Commit(HEAD)
		if err != nil {
			return nil, err
		}
		if current.Hash == next.Hash {
			return []*Commit{firstBad}, nil
		}
		current = next
	}
}

var (
	gitFullHashRe   = regexp.MustCompile("^[a-f0-9]{40}$")
	gitBisectHashRe = regexp.MustCompile("[a-f0-9]{40}")
)

func (git *gitRepo) bisectInconclusive(output []byte) ([]*Commit, error) {
	// For inconclusive bisection git prints the following message:
	//
	//	There are only 'skip'ped commits left to test.
	//	The first bad commit could be any of:
	//	1f43f400a2cbb02f3d34de8fe30075c070254816
	//	4d96e13ee9cd1f7f801e8c7f4b12f09d1da4a5d8
	//	5cd856a5ef9aa189df757c322be34ad735a5b17f
	//	We cannot bisect more!
	//
	// For conclusive bisection:
	//
	//	7c3850adbcccc2c6c9e7ab23a7dcbc4926ee5b96 is the first bad commit
	var commits []*Commit
	for _, hash := range gitBisectHashRe.FindAll(output, -1) {
		com, err := git.Commit(string(hash))
		if err != nil {
			return nil, err
		}
		commits = append(commits, com)
	}
	return commits, nil
}

func (git *gitRepo) ReleaseTag(commit string) (string, error) {
	tags, err := git.previousReleaseTags(commit, true, true, true)
	if err != nil {
		return "", err
	}
	if len(tags) == 0 {
		return "", fmt.Errorf("no release tags found for commit %v", commit)
	}
	return tags[0], nil
}

func (git *gitRepo) commitReleaseTags(commit string, includeRC bool) ([]string, error) {
	output, err := git.Run("tag", "--list", "--points-at="+commit, "--merged="+commit, "v*.*")
	if err != nil {
		return nil, err
	}
	return gitParseReleaseTags(output, includeRC), nil
}

func (git *gitRepo) previousReleaseTags(commit string, self, onlyTop, includeRC bool) ([]string, error) {
	var tags []string
	if self {
		var err error
		tags, err = git.commitReleaseTags(commit, includeRC)
		if err != nil {
			return nil, err
		}
		if onlyTop && len(tags) != 0 {
			return tags, nil
		}
	}
	output, err := git.Run("tag", "--no-contains="+commit, "--merged="+commit, "v*.*")
	if err != nil {
		return nil, err
	}
	tags1 := gitParseReleaseTags(output, includeRC)
	tags = append(tags, tags1...)
	if len(tags) == 0 {
		return nil, fmt.Errorf("no release tags found for commit %v\n%s", commit, output)
	}
	return tags, nil
}

func (git *gitRepo) IsRelease(commit string) (bool, error) {
	tags, err := git.commitReleaseTags(commit, false)
	return len(tags) != 0, err
}

func (git *gitRepo) IsReleaseOrRC(commit string) (bool, error) {
	tags, err := git.commitReleaseTags(commit, true)
	return len(tags) != 0, err
}

func (git *gitRepo) Object(name, commit string) ([]byte, error) {
	return git.Run("show", "--end-of-options", fmt.Sprintf("%s:%s", commit, name))
}

// Compile-time check that *gitRepo satisfies the optional BatchObjectReader interface
// asserted at runtime by callers such as covermerger.
var _ BatchObjectReader = (*gitRepo)(nil)

// gitObjectReader reads file blobs from a git repository using a persistent
// 'git cat-file --batch' subprocess. It is not safe for concurrent use.
type gitObjectReader struct {
	cmd     *exec.Cmd
	cleanup func()
	stdin   io.WriteCloser
	stdout  *bufio.Reader
	stderr  bytes.Buffer
	closed  bool
}

// NewObjectReader starts a persistent 'git cat-file --batch' process for
// reading multiple file blobs without spawning a subprocess per object.
func (git Git) NewObjectReader() (ObjectReader, error) {
	cmd, cleanup, err := git.buildCommand(osutil.Command, true, "cat-file", "--batch")
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	r := &gitObjectReader{
		cmd:     cmd,
		cleanup: cleanup,
		stdin:   stdin,
		stdout:  bufio.NewReader(stdout),
	}
	cmd.Stderr = &r.stderr
	if err := cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		r.runCleanup()
		return nil, err
	}
	return r, nil
}

func validateObjectSpec(name, commit string) (string, error) {
	if commit == "" || name == "" ||
		strings.ContainsAny(commit, ": \t\r\n\x00") ||
		strings.ContainsAny(name, "\r\n\x00") {
		return "", fmt.Errorf("invalid object spec %q:%q", commit, name)
	}
	spec := commit + ":" + name
	// Git resolves "./" and "../" paths after ":" relative to CWD and aborts
	// 'git cat-file --batch' with exit 128 if the path escapes the repository root.
	if strings.HasPrefix(name, "./") || strings.HasPrefix(name, "../") {
		cleaned := path.Clean(name)
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return "", fmt.Errorf("%w: %s", ErrObjectNotFound, spec)
		}
	}
	return spec, nil
}

// Object returns the contents of file name at the specified commit.
// If the commit or file path does not exist (or refers to a non-blob object),
// it returns an error wrapping ErrObjectNotFound while keeping the reader usable.
// Any subprocess or protocol failure closes the reader and returns a non-ErrObjectNotFound error.
func (r *gitObjectReader) Object(name, commit string) ([]byte, error) {
	if r.closed {
		return nil, errors.New("object reader is closed")
	}
	spec, err := validateObjectSpec(name, commit)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(r.stdin, spec+"\n"); err != nil {
		return nil, r.fail(fmt.Errorf("write object spec %q: %w", spec, err), false)
	}
	header, err := r.stdout.ReadString('\n')
	if err != nil {
		return nil, r.fail(fmt.Errorf("read object header for %q: %w", spec, err), !errors.Is(err, io.EOF))
	}
	header = strings.TrimSuffix(header, "\n")
	if header == spec+" missing" {
		return nil, fmt.Errorf("%w: %s", ErrObjectNotFound, spec)
	}
	if header == spec+" ambiguous" {
		return nil, fmt.Errorf("ambiguous git object: %s", spec)
	}
	parts := strings.Split(header, " ")
	if len(parts) == 2 && parts[1] == "submodule" {
		return nil, fmt.Errorf("%w: %s is submodule, not blob", ErrObjectNotFound, spec)
	}
	if len(parts) != 3 {
		return nil, r.fail(fmt.Errorf("unexpected git cat-file header %q for %q", header, spec), true)
	}
	size, err := strconv.Atoi(parts[2])
	if err != nil || size < 0 {
		return nil, r.fail(fmt.Errorf("invalid git cat-file size %q for %q", parts[2], spec), true)
	}
	return r.readObjectBody(spec, parts[1], size)
}

func (r *gitObjectReader) readObjectBody(spec, objType string, size int) ([]byte, error) {
	data := make([]byte, size)
	if _, err := io.ReadFull(r.stdout, data); err != nil {
		kill := !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)
		return nil, r.fail(fmt.Errorf("read object body for %q: %w", spec, err), kill)
	}
	nl, err := r.stdout.ReadByte()
	if err != nil {
		return nil, r.fail(fmt.Errorf("read object trailer for %q: %w", spec, err), !errors.Is(err, io.EOF))
	}
	if nl != '\n' {
		return nil, r.fail(fmt.Errorf("unexpected git cat-file trailer %q for %q", nl, spec), true)
	}
	if objType != "blob" {
		return nil, fmt.Errorf("%w: %s is %s, not blob", ErrObjectNotFound, spec, objType)
	}
	return data, nil
}

func (r *gitObjectReader) runCleanup() {
	if r.cleanup != nil {
		r.cleanup()
		r.cleanup = nil
	}
}

func (r *gitObjectReader) fail(err error, kill bool) error {
	r.closed = true
	r.stdin.Close()
	if kill && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
	}
	waitErr := r.cmd.Wait()
	r.runCleanup()
	stderr := strings.TrimSpace(r.stderr.String())
	if waitErr != nil {
		err = fmt.Errorf("%w (git cat-file: %w)", err, waitErr)
	}
	if stderr != "" {
		return fmt.Errorf("%w: %s", err, stderr)
	}
	return err
}

// Close terminates the underlying git process and waits for it to exit.
func (r *gitObjectReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	closeErr := r.stdin.Close()
	waitErr := r.cmd.Wait()
	r.runCleanup()
	stderr := strings.TrimSpace(r.stderr.String())
	if waitErr != nil {
		if stderr != "" {
			return fmt.Errorf("git cat-file: %w: %s", waitErr, stderr)
		}
		return fmt.Errorf("git cat-file: %w", waitErr)
	}
	return closeErr
}

func (git *gitRepo) MergeBases(firstCommit, secondCommit string) ([]*Commit, error) {
	output, err := git.Run("merge-base", "--", firstCommit, secondCommit)
	if err != nil {
		return nil, err
	}
	ret := []*Commit{}
	for hash := range strings.FieldsSeq(string(output)) {
		commit, err := git.Commit(hash)
		if err != nil {
			return nil, err
		}
		ret = append(ret, commit)
	}
	return ret, nil
}

// CommitExists relies on 'git cat-file -e'.
// If object exists its exit status is 0.
// If object doesn't exist its exit status is 1 (not documented).
// Otherwise, the exit status is 128 (not documented).
func (git Git) CommitExists(commit string) (bool, error) {
	_, err := git.Run("cat-file", "-e", "--", commit)
	if vErr, ok := errors.AsType[*osutil.VerboseError](err); ok && vErr.ExitCode == 1 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (git *gitRepo) CommitExists(commit string) (bool, error) {
	return git.Git.CommitExists(commit)
}

func (git *gitRepo) cherryPick(commit string) error {
	if strings.HasPrefix(commit, "-") {
		return fmt.Errorf("invalid commit %q", commit)
	}
	_, err := git.Run("cherry-pick", "--no-commit", commit)
	return err
}

func (git *gitRepo) PushCommit(repo, commit string) error {
	tagName := "tag-" + commit // assign tag to guarantee remote persistence
	git.Run("tag", tagName)    // ignore errors on re-tagging
	// PushCommit only pushes to the operator-configured git_archive remote.
	// Run git push unsandboxed so external credential helpers (e.g. gcloud.sh in
	// tools/docker/syzbot/Dockerfile) can access host credentials and direct network.
	pushGit := *git.Git
	pushGit.Sandbox = false
	if _, err := pushGit.runWithNet("-c", "safe.directory=*", "-c", "gc.auto=0",
		"push", "--", repo, "tag", tagName); err != nil {
		return fmt.Errorf("git push %s tag %s: %w", repo, tagName, err)
	}
	return nil
}

var (
	fileNameRe = regexp.MustCompile(`^diff.* b\/([^\s]+)$`)
	indexRe    = regexp.MustCompile(`^index (\w+)\.\.(?:\w+)(?:\s\d+)?$`)
)

type ModifiedFile struct {
	Name     string
	LeftHash string
}

// ParseGitDiff extracts the files modified in the git patch.
func ParseGitDiff(patch []byte) []ModifiedFile {
	var ret []ModifiedFile
	scanner := bufio.NewScanner(bytes.NewReader(patch))
	for scanner.Scan() {
		line := scanner.Text()
		indexMatch := indexRe.FindStringSubmatch(line)
		if indexMatch != nil && len(ret) > 0 {
			ret[len(ret)-1].LeftHash = indexMatch[1]
		} else {
			fileNameMatch := fileNameRe.FindStringSubmatch(line)
			if fileNameMatch != nil {
				ret = append(ret, ModifiedFile{Name: fileNameMatch[1]})
			}
		}
	}
	return ret
}

type Git struct {
	Dir          string
	Sandbox      bool
	Env          []string // additional KEY=VALUE environment variables passed to git
	ReadOnlyDirs []string
	precious     bool
	ignoreCC     map[string]bool
}

func SandboxedGit(dir string, readOnlyDirs ...string) Git {
	return Git{
		Dir:          dir,
		Sandbox:      true,
		ReadOnlyDirs: readOnlyDirs,
	}
}

func (git Git) runWithNet(args ...string) ([]byte, error) {
	return git.runTimeout(3*time.Hour, false, args...)
}

func (git Git) Run(args ...string) ([]byte, error) {
	return git.RunTimeout(3*time.Hour, args...)
}

func (git Git) RunTimeout(timeout time.Duration, args ...string) ([]byte, error) {
	return git.runTimeout(timeout, true, args...)
}

func (git Git) runTimeout(timeout time.Duration, isolateNet bool, args ...string) ([]byte, error) {
	cmd, cleanup, err := git.buildCommand(osutil.Command, isolateNet, args...)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return nil, err
	}
	return osutil.Run(timeout, cmd)
}

func gitSubcommandIndex(args []string) int {
	skipNext := false
	for i, arg := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "--" {
			return -1
		}
		if !strings.HasPrefix(arg, "-") {
			return i
		}
		switch arg {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source":
			skipNext = true
		}
	}
	return -1
}

// hardenGitArgs injects flags right after the git subcommand to disable
// repo-local external diff and textconv drivers (which cannot be cleared via
// fixed -c config keys because driver names are arbitrary in .gitattributes).
func hardenGitArgs(args []string) []string {
	idx := gitSubcommandIndex(args)
	if idx < 0 {
		return args
	}
	var extra []string
	switch args[idx] {
	case "diff", "show", "log":
		extra = []string{"--no-ext-diff", "--no-textconv"}
	case "blame":
		extra = []string{"--no-textconv"}
	default:
		return args
	}
	return slices.Concat(args[:idx+1], extra, args[idx+1:])
}

func (git Git) buildCommand(makeCmd func(string, ...string) *exec.Cmd, isolateNet bool,
	args ...string) (*exec.Cmd, func(), error) {
	prefix := make([]string, 0, 2*len(gitHardeningConfig)+2)
	for _, e := range gitHardeningConfig {
		prefix = append(prefix, "-c", e[0]+"="+e[1])
	}
	var extraRO []string
	var cleanup func()
	if git.Sandbox && !isolateNet {
		var cookieFile string
		var err error
		cookieFile, cleanup, err = gitCookieMount()
		if err != nil {
			return nil, nil, err
		}
		if cookieFile != "" {
			prefix = append(prefix, "-c", "http.cookiefile="+cookieFile)
			extraRO = append(extraRO, cookieFile)
		}
	}
	cmd := makeCmd("git", slices.Concat(prefix, hardenGitArgs(args))...)
	cmd.Dir = git.Dir
	if !git.Sandbox {
		if cleanup != nil {
			cleanup()
		}
		cmd.Env = unsandboxedGitEnv(git.Env...)
		return cmd, nil, nil
	}
	opts := []osutil.SandboxOption{
		osutil.SandboxMountRW(git.Dir),
		osutil.SandboxEnv(sandboxedGitEnv(git.Env...)...),
	}
	if !isolateNet {
		opts = append(opts, osutil.SandboxAllowNet())
	}
	roDirs := slices.Concat(git.ReadOnlyDirs, GitAlternateDirs(git.Dir), extraRO)
	if len(roDirs) > 0 {
		opts = append(opts, osutil.SandboxMountRO(roDirs...))
	}
	if err := osutil.Sandbox(cmd, opts...); err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, err
	}
	if len(cmd.Env) > 0 {
		// Sandboxing is disabled; strip outer git variables from the host fallback env.
		cmd.Env = unsandboxedGitEnv(git.Env...)
	}
	return cmd, cleanup, nil
}

// gitCookieMount reads the host's http.cookiefile from global or system git config
// (never from repo-local .git/config), stages an ephemeral 0400 copy owned by the
// sandbox user under /tmp, and returns its read-only mount path and cleanup callback.
// libcurl restricts cookies to matching domains and secure=TRUE.
func gitCookieMount() (string, func(), error) {
	if runtime.GOOS != "linux" {
		return "", nil, nil
	}
	if err := osutil.CheckSandbox(); errors.Is(err, osutil.ErrSandboxDisabled) {
		return "", nil, nil
	} else if err != nil {
		return "", nil, err
	}
	cookieFile := hostGitCookieFile()
	if cookieFile == "" {
		return "", nil, nil
	}
	return stageCookieFile(cookieFile)
}

func stageCookieFile(src string) (string, func(), error) {
	const maxCookieFileSize = 16 << 20
	in, err := os.Open(src)
	if err != nil {
		return "", nil, fmt.Errorf("failed to open cookie file %q: %w", src, err)
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return "", nil, fmt.Errorf("failed to stat cookie file %q: %w", src, err)
	}
	if !fi.Mode().IsRegular() {
		return "", nil, fmt.Errorf("cookie file %q is not a regular file", src)
	}
	// Stage under /tmp so we never inherit a TMPDIR under /var/tmp (forbidden in bwrap)
	// or a 0700 root-owned directory untraversable by the sandbox user.
	tmpDir, err := os.MkdirTemp("/tmp", "syz-git-cookie-*")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create cookie staging dir: %w", err)
	}
	cleanup := func() {
		os.RemoveAll(tmpDir)
	}
	staged := filepath.Join(tmpDir, "cookie")
	out, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to create staged cookie file: %w", err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, maxCookieFileSize+1))
	chmodErr := out.Chmod(0400)
	closeErr := out.Close()
	if copyErr != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to copy cookie file %q: %w", src, copyErr)
	}
	if n > maxCookieFileSize {
		cleanup()
		return "", nil, fmt.Errorf("cookie file %q exceeds max size (%d bytes)", src, maxCookieFileSize)
	}
	if chmodErr != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to chmod staged cookie file: %w", chmodErr)
	}
	if closeErr != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to close staged cookie file: %w", closeErr)
	}
	// Chown the staged file while tmpDir is still 0700 root:root, then hand tmpDir over.
	if err := osutil.SandboxChown(staged); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to chown staged cookie file: %w", err)
	}
	if err := osutil.SandboxChown(tmpDir); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to chown cookie staging dir: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(staged); err == nil {
		staged = resolved
	}
	return staged, cleanup, nil
}

func hostGitCookieFile() string {
	// Avoid pulling a developer's personal ~/.gitconfig cookies into unit tests
	// unless a test explicitly points GIT_CONFIG_GLOBAL at a test config file.
	if testing.Testing() && os.Getenv("GIT_CONFIG_GLOBAL") == "" {
		return ""
	}
	scopes := []string{"--global", "--system"}
	if testing.Testing() {
		scopes = []string{"--global"}
	}
	env := slices.DeleteFunc(os.Environ(), func(e string) bool {
		return strings.HasPrefix(e, "GIT_DIR=") ||
			strings.HasPrefix(e, "GIT_WORK_TREE=") ||
			strings.HasPrefix(e, "GIT_CONFIG_PARAMETERS=") ||
			strings.HasPrefix(e, "GIT_CONFIG_COUNT=") ||
			strings.HasPrefix(e, "GIT_CONFIG_KEY_") ||
			strings.HasPrefix(e, "GIT_CONFIG_VALUE_")
	})
	for _, scope := range scopes {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := osutil.CommandContext(ctx, "git", "config", scope, "--path", "--get", "http.cookiefile")
		cmd.Dir = "/"
		cmd.Env = env
		out, err := cmd.Output()
		cancel()
		if err != nil {
			continue
		}
		p := strings.TrimRight(string(out), "\r\n")
		if !filepath.IsAbs(p) {
			return ""
		}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return ""
		}
		fi, err := os.Stat(resolved)
		if err != nil || !fi.Mode().IsRegular() {
			return ""
		}
		return resolved
	}
	return ""
}

// Apply invokes git apply for a series of git patches.
// It is different from Patch() in that it normally handles raw patch emails.
func (git Git) Apply(patch []byte) error {
	cmd, cleanup, err := git.buildCommand(osutil.Command, true, "apply", "-")
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	go func() {
		stdin.Write(patch)
		stdin.Close()
	}()
	_, err = osutil.Run(time.Minute, cmd)
	return err
}

// Reset resets the git repo to a known clean state.
func (git Git) Reset() error {
	if git.precious {
		return nil
	}
	git.Run("reset", "--hard", "--recurse-submodules")
	git.Run("clean", "-xfdf")
	git.Run("submodule", "foreach", "--recursive", "git", "clean", "-xfdf")
	git.Run("bisect", "reset")
	_, err := git.Run("reset", "--hard", "--recurse-submodules")
	return err
}

// Commit extracts the information about the particular git commit.
func (git Git) Commit(hash string) (*Commit, error) {
	const patchSeparator = "---===syzkaller-patch-separator===---"
	output, err := git.Run("log", "--format=%H%n%s%n%ae%n%an%n%ad%n%P%n%cd%n%b"+patchSeparator,
		"-n", "1", "-p", "-U0", "--end-of-options", hash, "--")
	if err != nil {
		return nil, err
	}
	before, after, ok := bytes.Cut(output, []byte(patchSeparator))
	if !ok {
		return nil, fmt.Errorf("git log output does not contain patch separator")
	}
	commit, err := gitParseCommit(before, nil, nil, git.ignoreCC)
	if err != nil {
		return nil, err
	}
	commit.Patch = after
	for len(commit.Patch) != 0 && commit.Patch[0] == '\n' {
		commit.Patch = commit.Patch[1:]
	}
	return commit, nil
}

func (git Git) fetchCommits(since, base, user, domain string, greps []string, fixedStrings bool) ([]*Commit, error) {
	const commitSeparator = "---===syzkaller-commit-separator===---"
	args := []string{"log", "--since", since, "--format=%H%n%s%n%ae%n%an%n%ad%n%P%n%cd%n%b%n" + commitSeparator}
	if fixedStrings {
		args = append(args, "--fixed-strings")
	}
	for _, grep := range greps {
		args = append(args, "--grep="+grep)
	}
	args = append(args, "--end-of-options", base, "--")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd, cleanup, err := git.buildCommand(func(bin string, a ...string) *exec.Cmd {
		return osutil.CommandContext(ctx, bin, a...)
	}, true, args...)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer cmd.Wait()
	var (
		s           = bufio.NewScanner(stdout)
		buf         = new(bytes.Buffer)
		separator   = []byte(commitSeparator)
		commits     []*Commit
		userBytes   []byte
		domainBytes []byte
	)
	if user != "" {
		userBytes = []byte(user + "+")
		domainBytes = []byte(domain)
	}
	for s.Scan() {
		ln := s.Bytes()
		if !bytes.Equal(ln, separator) {
			buf.Write(ln)
			buf.WriteByte('\n')
			continue
		}
		com, err := gitParseCommit(buf.Bytes(), userBytes, domainBytes, git.ignoreCC)
		if err != nil {
			return nil, err
		}
		if user == "" || len(com.Tags) != 0 {
			commits = append(commits, com)
		}
		buf.Reset()
	}
	return commits, s.Err()
}

type BaseCommit struct {
	*Commit
	Branches []string
}

// BaseForDiff returns a list of commits that could have been the base
// commit for the specified git patch.
// For the purposes of optimization, the function only considers the
// commits that are newer than one year.
// The returned list is minimized to only contain the commits that are
// represented in different subsets of branches.
func (git Git) BaseForDiff(diff []byte, tracer debugtracer.DebugTracer) ([]*BaseCommit, error) {
	// We can't just query git log with --find-object=HASH because that will only return
	// the revisions where the hashed content was introduced or removed, while what we actually
	// want is the latest revision(s) where the content modified in the diff is still in place.

	// So we build a set of potential commits of interest:
	// 1) Tips of the branches.
	// 2) Parents of the commit that in any way mention the modified blob hashes.
	// Then these commits are verified.

	args := []string{
		"log",
		"--all",
		"--no-renames",
		"-m",
		"-n", "500",
		// With -m and -n 500, de facto we have scan all repo commits, which takes
		// significant time on a Linux kernel checkout.
		// If the blob hashes haven't been touched since one year, any reasonably
		// fresh kernel branch will pass, so BaseForDiff is not really needed.
		`--since="1 year ago"`,
		`--format=%H:%P`,
	}
	var fileNames []string
	nameToHash := map[string]string{}
	ignoreFiles := map[string]struct{}{}
	for _, file := range ParseGitDiff(diff) {
		if strings.Trim(file.LeftHash, "0") == "" {
			// Newly created files are not of any help here.
			ignoreFiles[file.Name] = struct{}{}
			continue
		}
		if _, ignore := ignoreFiles[file.Name]; ignore {
			continue
		}
		if _, ok := nameToHash[file.Name]; ok {
			// We only care about the first occurrence of a file in the diff series.
			continue
		}
		if ok, err := git.verifyHash(file.LeftHash); err != nil {
			return nil, fmt.Errorf("hash verification failed: %w", err)
		} else if !ok {
			// The object is not known in this repository, so we won't find the exact base commit.
			tracer.Logf("unknown object %s, stopping base commit search", file.LeftHash)
			return nil, nil
		}
		fileNames = append(fileNames, file.Name)
		nameToHash[file.Name] = file.LeftHash
		args = append(args, "--find-object="+file.LeftHash)
	}
	tracer.Logf("extracted %d left blob hashes", len(nameToHash))
	if len(nameToHash) == 0 {
		return nil, nil
	}
	// Without the pathspec, git has to diff the full trees of every commit against
	// every of its parents, which takes tens of minutes on a Linux kernel checkout.
	// Once git knows the file names, it only needs to descend into the corresponding
	// tree objects, which is orders of magnitude faster.
	args = append(args, "--")
	args = append(args, fileNames...)
	output, err := git.Run(args...)
	if err != nil {
		return nil, err
	}
	commitBranches := map[string]map[string]struct{}{}
	record := func(commit string, branch string) {
		if commitBranches[commit] == nil {
			commitBranches[commit] = map[string]struct{}{}
		}
		commitBranches[commit][branch] = struct{}{}
	}

	// With -m, git prints a merge commit once per parent, so the same commits
	// can be mentioned in the output many times.
	checkedCandidates := map[string]struct{}{}
	s := bufio.NewScanner(bytes.NewReader(output))
	for s.Scan() {
		// TODO: we can further reduce the search space by adding "--raw" to args
		// and only considering the commits that introduce the blobs from the diff.
		commit, parents, _ := strings.Cut(s.Text(), ":")
		candidates := []string{commit}
		if parents != "" {
			candidates = append(candidates, strings.Split(parents, " ")...)
		}
		for _, candidate := range candidates {
			if _, checked := checkedCandidates[candidate]; checked {
				continue
			}
			checkedCandidates[candidate] = struct{}{}
			// Only focus on branches that are still alive.
			const cutOffDays = 60
			list, err := git.BranchesThatContain(candidate, time.Now().Add(-time.Hour*24*cutOffDays))
			if err != nil {
				return nil, fmt.Errorf("failed to query branches: %w", err)
			}
			for _, info := range list {
				record(candidate, info.Branch)
				record(info.Commit, info.Branch)
			}
		}
	}
	var ret []*BaseCommit
	for commit, branches := range commitBranches {
		tracer.Logf("considering %q [%q]", commit, branches)
		fileHashes, err := git.fileHashes(commit, fileNames)
		if err != nil {
			return nil, fmt.Errorf("failed to extract hashes for %s: %w", commit, err)
		}
		var noMatch []string
		for _, name := range fileNames {
			if !strings.HasPrefix(fileHashes[name], nameToHash[name]) {
				noMatch = append(noMatch, name)
			}
		}
		if len(noMatch) != 0 {
			tracer.Logf("hashes don't match for %q", noMatch)
			continue
		}
		branchList := slices.Sorted(maps.Keys(branches))
		info, err := git.Commit(commit)
		if err != nil {
			return nil, fmt.Errorf("failed to extract commit info: %w", err)
		}
		tracer.Logf("hashes match, commit date is %v, branches %v", info.CommitDate, branchList)
		ret = append(ret, &BaseCommit{Commit: info, Branches: branchList})
	}
	return git.minimizeBaseCommits(ret)
}

func (git Git) minimizeBaseCommits(list []*BaseCommit) ([]*BaseCommit, error) {
	// We want to preserve commits that are present in different subsets of branches.
	// Then, we want to sort them topologically and break ties by date.
	lastCommit := map[string]*BaseCommit{}
	for _, item := range list {
		key := strings.Join(item.Branches, ":")
		prev, ok := lastCommit[key]
		if !ok {
			lastCommit[key] = item
			continue
		}
		isNewer, err := git.ContainedIn(item.Hash, prev.Hash)
		if err != nil {
			return nil, fmt.Errorf("topological sort step failed: %w", err)
		}
		if isNewer {
			lastCommit[key] = item
		}
	}
	var filtered []*BaseCommit
	for _, item := range lastCommit {
		filtered = append(filtered, item)
	}
	slices.SortFunc(filtered, func(a, b *BaseCommit) int {
		return b.CommitDate.Compare(a.CommitDate)
	})
	return filtered, nil
}

// fileHashes returns the blob SHA hashes for a particular list of files on a particular commit.
func (git Git) fileHashes(commit string, files []string) (map[string]string, error) {
	output, err := git.Run(append([]string{"ls-tree", commit, "--"}, files...)...)
	if err != nil {
		return nil, err
	}
	ret := map[string]string{}
	s := bufio.NewScanner(bytes.NewReader(output))
	for s.Scan() {
		line := s.Text()
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return nil, fmt.Errorf("invalid output: %q", line)
		}
		ret[fields[3]] = fields[2]
	}
	return ret, nil
}

type branchCommit struct {
	Branch string
	Commit string
}

func (git Git) BranchesThatContain(commit string, since time.Time) ([]branchCommit, error) {
	output, err := git.Run(
		"branch", "-a",
		"--contains="+commit,
		`--format=%(committerdate);%(objectname);%(refname:short)`,
	)
	if err != nil {
		return nil, err
	}
	var ret []branchCommit
	s := bufio.NewScanner(bytes.NewReader(output))
	for s.Scan() {
		dateString, branchInfo, _ := strings.Cut(s.Text(), ";")
		commit, branch, _ := strings.Cut(branchInfo, ";")
		date, err := time.Parse(gitDateFormat, dateString)
		if err != nil {
			return nil, fmt.Errorf("failed to parse git date: %w\n%q", err, dateString)
		}
		if date.Before(since) {
			continue
		}
		ret = append(ret, branchCommit{Branch: branch, Commit: commit})
	}
	return ret, nil
}

func (git Git) verifyHash(hash string) (bool, error) {
	_, err := git.Run("rev-parse", "--quiet", "--verify", hash)
	if err != nil {
		if verboseErr, ok := errors.AsType[*osutil.VerboseError](err); ok && verboseErr.ExitCode == 1 {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// ContainedIn returns true if commit is reachable from parent.
// A commit that is missing from the repository is reported as an error (see CommitExists).
func (git Git) ContainedIn(parent, commit string) (bool, error) {
	// 'git merge-base --is-ancestor' exits with 0 if commit is an ancestor of parent,
	// 1 if it's not, and 128 on errors (e.g. if either revision can't be resolved).
	_, err := git.Run("merge-base", "--is-ancestor", "--", commit, parent)
	if err == nil {
		return true, nil
	}
	if verboseErr, ok := errors.AsType[*osutil.VerboseError](err); ok && verboseErr.ExitCode == 1 {
		return false, nil
	}
	return false, err
}

func (git Git) Diff(commitA, commitB string) ([]byte, error) {
	return git.Run("diff", "--end-of-options", commitA+".."+commitB, "--")
}

// FormatGitAuthor converts an email address into an unquoted Git author format (Name <email>).
// In Git commit metadata and trailers (e.g. "Signed-off-by:", "Reviewed-by:"), display names
// must never be double-quoted even if they contain special characters like commas
// (e.g. "First, Second <user@email.com>").
// Display names that cannot be written in that single-line unquoted form are dropped:
// mail.ParseAddress decodes RFC 2047 encoded words into the display name verbatim, so a name
// taken from an incoming email header or from a mailing list reply may carry CRLF or angle
// brackets that would append extra trailer lines or a second address to the formatted value.
func FormatGitAuthor(addr string) string {
	if parsed, err := mail.ParseAddress(addr); err == nil {
		if parsed.Name != "" && !strings.ContainsFunc(parsed.Name, badGitAuthorNameRune) {
			return fmt.Sprintf("%s <%s>", parsed.Name, parsed.Address)
		}
		return parsed.Address
	}
	return addr
}

// badGitAuthorNameRune reports whether r may not appear in an unquoted Git display name:
// control characters, which would split the single line, and the angle brackets
// that delimit the email address.
func badGitAuthorNameRune(r rune) bool {
	return unicode.IsControl(r) || r == '<' || r == '>'
}
