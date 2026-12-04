// Copyright 2018 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package vcs provides helper functions for working with various repositories (e.g. git).
package vcs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/report/crash"
	"github.com/google/syzkaller/sys/targets"
)

// ErrObjectNotFound is returned when a requested repository object or file path does not exist.
var ErrObjectNotFound = errors.New("object not found")

type Repo interface {
	// Poll checkouts the specified repository/branch.
	// This involves fetching/resetting/cloning as necessary to recover from all possible problems.
	// Returns hash of the HEAD commit in the specified branch.
	Poll(repo, branch string) (*Commit, error)

	// CheckoutBranch checkouts the specified repository/branch.
	CheckoutBranch(repo, branch string) (*Commit, error)

	// CheckoutCommit checkouts the specified repository on the specified commit.
	CheckoutCommit(repo, commit string) (*Commit, error)

	// FetchTags forces the fetching of tags from the specified remote repository.
	FetchTags(repo string) error

	// SwitchCommit checks out the specified commit without fetching it,
	// though it may still fetch submodules if present.
	SwitchCommit(commit string) (*Commit, error)

	// Commit returns info about the specified commit hash.
	// The commit may be the special value HEAD for the current commit.
	Commit(com string) (*Commit, error)

	// GetCommitByTitle finds commit info by the title. If the commit is not found, nil is returned.
	// Remote is not fetched and only commits reachable from the checked out HEAD are searched
	// (e.g. do CheckoutBranch before).
	// The search is limited to commits starting from the 'since' time. If 'since' is the zero
	// value, a default limit of 5 years is used.
	GetCommitByTitle(title string, since time.Time) (*Commit, error)

	// GetCommitsByTitles is a batch version of GetCommitByTitle.
	// Returns list of commits and titles of commits that are not found.
	// The search is limited to commits starting from the 'since' time. If 'since' is the zero
	// value, a default limit of 5 years is used.
	GetCommitsByTitles(titles []string, since time.Time) ([]*Commit, []string, error)

	// ExtractFixTagsFromCommits extracts fixing tags for bugs from git log.
	// Given email = "user@domain.com", it searches for tags of the form "user+tag@domain.com"
	// and returns commits with these tags.
	ExtractFixTagsFromCommits(baseCommit, email string) ([]*Commit, error)

	// ReleaseTag returns the latest release tag that is reachable from the given commit.
	ReleaseTag(commit string) (string, error)

	// Returns true if the current tree contains the specified commit.
	// Remote is not fetched and only commits reachable from the checked out HEAD are searched
	// (e.g. do CheckoutBranch before).
	// A commit that is missing from the repository is reported as not contained,
	// a malformed revision is reported as an error.
	Contains(commit string) (bool, error)

	// LatestCommits lists all latest commit hashes well as their commit dates.
	// If afterCommit is specified, the output only includes the commits from which afterCommit is reachable.
	// If afterDate is specified, the output only includes the newe commits.
	LatestCommits(afterCommit string, afterDate time.Time) ([]CommitShort, error)

	// Object returns the contents of a git repository object at the particular moment in history.
	Object(name, commit string) ([]byte, error)

	// MergeBases returns good common ancestors of the two commits.
	MergeBases(firstCommit, secondCommit string) ([]*Commit, error)

	// CommitExists check for the commit presence in local checkout.
	CommitExists(commit string) (bool, error)

	// PushCommit is used to store commit in remote repo.
	PushCommit(repo, commit string) error

	// cherryPick cherry-picks the given commit without committing it.
	cherryPick(commit string) error

	// fetchRemote fetches the specified commit from the given remote repo.
	fetchRemote(repo, commit string) error
}

// Bisecter may be optionally implemented by Repo.
type Bisecter interface {
	// Can be used for last minute preparations like pulling release tags into the bisected repo, which
	// is required to determin the compiler version to use on linux. Can be an empty function.
	PrepareBisect() error

	// Bisect bisects good..bad commit range against the provided predicate (wrapper around git bisect).
	// The predicate should return an error only if there is no way to proceed
	// (it will abort the process), if possible it should prefer to return BisectSkip.
	// Progress of the process is streamed to the provided trace.
	// Returns the first commit on which the predicate returns BisectBad,
	// or multiple commits if bisection is inconclusive due to BisectSkip.
	Bisect(bad, good string, dt debugtracer.DebugTracer, pred func() (BisectResult, error)) ([]*Commit, error)

	// PreviousReleaseTags returns list of preceding release tags that are reachable from the given commit.
	// If the commit itself has a release tag, this tag is not included.
	PreviousReleaseTags(commit, compilerType string) ([]string, error)

	IsRelease(commit string) (bool, error)
	IsReleaseOrRC(commit string) (bool, error)

	EnvForCommit(defaultCompiler, compilerType, binDir, commit string,
		kernelConfig []byte, backports []BackportCommit) (*BisectEnv, error)
}

type ConfigMinimizer interface {
	Minimize(target *targets.Target, original, baseline []byte, types []crash.Type,
		dt debugtracer.DebugTracer, pred func(test []byte) (BisectResult, error)) ([]byte, error)
}

// ObjectReader reads multiple file objects from a repository.
// Implementations are not required to be safe for concurrent use.
type ObjectReader interface {
	io.Closer

	// Object returns the contents of file name at the specified commit.
	// If the commit or file path does not exist (or refers to a non-file object),
	// it returns an error wrapping ErrObjectNotFound while keeping the reader usable.
	Object(name, commit string) ([]byte, error)
}

// BatchObjectReader may be optionally implemented by Repo to support reading
// multiple file objects via persistent ObjectReader instances.
type BatchObjectReader interface {
	// NewObjectReader starts a persistent reader for fetching multiple file objects.
	// Callers must close the returned ObjectReader when done.
	NewObjectReader() (ObjectReader, error)
}

type Commit struct {
	Hash       string
	Title      string
	Author     string
	AuthorName string
	Recipients Recipients
	Tags       []string
	Parents    []string
	Date       time.Time
	CommitDate time.Time
	Patch      []byte
}

type CommitShort struct {
	Hash       string
	CommitDate time.Time
}

type RecipientType int

const (
	To RecipientType = iota
	Cc
)

func (t RecipientType) String() string {
	return [...]string{"To", "Cc"}[t]
}

type RecipientInfo struct {
	Address mail.Address
	Type    RecipientType
}

type Recipients []RecipientInfo

func (r Recipients) GetEmails(filter RecipientType) []string {
	emails := []string{}
	for _, user := range r {
		if user.Type == filter {
			emails = append(emails, user.Address.Address)
		}
	}
	slices.Sort(emails)
	return emails
}

func NewRecipients(emails []string, t RecipientType) Recipients {
	r := Recipients{}
	for _, e := range emails {
		r = append(r, RecipientInfo{mail.Address{Address: e}, t})
	}
	sort.Sort(r)
	return r
}

func (r Recipients) Len() int           { return len(r) }
func (r Recipients) Less(i, j int) bool { return r[i].Address.Address < r[j].Address.Address }
func (r Recipients) Swap(i, j int)      { r[i], r[j] = r[j], r[i] }

func (r Recipients) ToDash() dashapi.Recipients {
	d := dashapi.Recipients{}
	for _, user := range r {
		d = append(d, dashapi.RecipientInfo{Address: user.Address, Type: dashapi.RecipientType(user.Type)})
	}
	return d
}

type BisectResult int

const (
	BisectBad BisectResult = iota
	BisectGood
	BisectSkip
)

type BisectEnv struct {
	Compiler     string
	KernelConfig []byte
}

type repoConfig struct {
	precious     bool
	dontSandbox  bool
	readOnlyDirs []string
}

type RepoOpt func(*repoConfig)

var (
	// OptPrecious is intended for command-line tools that work with a user-provided repo.
	// Such repo won't be re-created to recover from errors, but rather return errors.
	// If this option is not specified, the repo can be re-created from scratch to recover from any errors.
	OptPrecious = RepoOpt(func(c *repoConfig) { c.precious = true })
	// OptDontSandbox disables sandboxing suitable for pkg/build.
	OptDontSandbox = RepoOpt(func(c *repoConfig) { c.dontSandbox = true })
)

// OptReadOnlyDirs mounts additional host directories read-only inside the git sandbox
// (e.g. a reference repository directory used via git clone --reference).
func OptReadOnlyDirs(dirs ...string) RepoOpt {
	return func(c *repoConfig) {
		c.readOnlyDirs = append(c.readOnlyDirs, dirs...)
	}
}

func NewRepo(os, vmType, dir string, opts ...RepoOpt) (Repo, error) {
	switch os {
	case targets.Linux:
		if vmType == targets.Starnix {
			return newFuchsia(dir, opts), nil
		}
		return newLinux(dir, opts, vmType), nil
	case targets.Fuchsia:
		return newFuchsia(dir, opts), nil
	case targets.OpenBSD:
		return newGitRepo(dir, nil, opts), nil
	case targets.NetBSD:
		return newGitRepo(dir, nil, opts), nil
	case targets.FreeBSD:
		return newGitRepo(dir, nil, opts), nil
	case targets.TestOS:
		return newTestos(dir, opts), nil
	}
	return nil, fmt.Errorf("vcs is unsupported for %v", os)
}

func NewSyzkallerRepo(dir string, opts ...RepoOpt) Repo {
	git := newGitRepo(dir, nil, append(opts, OptDontSandbox))
	return git
}

func NewLKMLRepo(dir string) Repo {
	return newGitRepo(dir, nil, []RepoOpt{OptDontSandbox})
}

func Patch(dir string, patch []byte) error {
	// Mount .git and its alternates read-only as defense-in-depth alongside git apply,
	// so untrusted patches cannot modify config, hooks, or alternates trusted by later git runs.
	roDirs := GitReadOnlyDirs(dir)
	runApply := func(extraArgs ...string) ([]byte, error) {
		args := append([]string{"-c", "core.hooksPath=/dev/null", "apply", "-p1", "--ignore-whitespace"}, extraArgs...)
		args = append(args, "-")
		cmd := osutil.Command("git", args...)
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(patch)
		opts := []osutil.SandboxOption{
			osutil.SandboxMountRW(dir),
			osutil.SandboxEnv(sandboxedGitEnv()...),
		}
		if len(roDirs) > 0 {
			opts = append(opts, osutil.SandboxMountRO(roDirs...))
		}
		if err := osutil.Sandbox(cmd, opts...); err != nil {
			return nil, err
		}
		if len(cmd.Env) > 0 {
			cmd.Env = unsandboxedGitEnv()
		}
		return cmd.CombinedOutput()
	}
	// Do --check first to not mess with partially consistent state.
	if output, err := runApply("--check"); err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); !ok {
			return err
		}
		// If it reverses clean, then it's already applied.
		if _, err := runApply("--reverse", "--check"); err == nil {
			return fmt.Errorf("patch is already applied")
		}
		return fmt.Errorf("failed to apply patch: %w\n%s", err, output)
	}
	// Now apply for real.
	if output, err := runApply(); err != nil {
		return fmt.Errorf("failed to apply patch after dry run: %w\n%s", err, output)
	}
	return nil
}

// CheckRepoAddress does a best-effort approximate check of a git repo address.
func CheckRepoAddress(repo string) bool {
	return gitLocalRepoRe.MatchString(repo) || CheckRemoteRepoAddress(repo)
}

// CheckRemoteRepoAddress checks that repo looks like a remote (non-local) git repo address.
func CheckRemoteRepoAddress(repo string) bool {
	return gitRemoteRepoRe.MatchString(repo) || gitSSHRepoRe.MatchString(repo)
}

// CheckBranch does a best-effort approximate check of a git branch name.
func CheckBranch(branch string) bool {
	return gitBranchRe.MatchString(branch)
}

func CheckCommitHash(hash string) bool {
	return gitHashRe.MatchString(hash)
}

func ParseReleaseTag(tag string) (v1, v2, rc, v3 int) {
	invalid := func() {
		v1, v2, rc, v3 = -1, -1, -1, -1
	}
	invalid()
	matches := releaseTagRe.FindStringSubmatch(tag)
	if matches == nil {
		return
	}
	for ptr, idx := range map[*int]int{
		&v1: 1, &v2: 2, &v3: 3, &rc: 4,
	} {
		if matches[idx] == "" {
			continue
		}
		var err error
		*ptr, err = strconv.Atoi(matches[idx])
		if err != nil {
			invalid()
			return
		}
	}
	return
}

var (
	gitLocalRepoRe = regexp.MustCompile(`^file:///[a-zA-Z0-9-_./~]+(/)?$`)
	// nolint: lll
	gitRemoteRepoRe = regexp.MustCompile(`^(git|ssh|http|https|ftp|ftps|sso)://[a-zA-Z0-9-_.]+(:[0-9]+)?(/[a-zA-Z0-9-_./~]+)?(/)?$`)
	// nolint: lll
	gitSSHRepoRe = regexp.MustCompile(`^(git|ssh|http|https|ftp|ftps|sso)@[a-zA-Z0-9-_.]+(:[a-zA-Z0-9-_]+)?(/[a-zA-Z0-9-_./~]+)?(/)?$`)
	// The first character must not be '-': branch names are passed to git as positional
	// arguments (e.g. the fetch refspec in CheckoutBranch), and a leading '-' would make
	// git interpret an attacker-controlled value as a command-line option. git itself
	// also disallows ref names starting with '-', so no valid branch is rejected.
	gitBranchRe  = regexp.MustCompile("^[a-zA-Z0-9_/.][a-zA-Z0-9-_/.]{1,199}$")
	gitHashRe    = regexp.MustCompile("^[a-f0-9]{8,40}$")
	releaseTagRe = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(?:-rc([0-9]+))?$`)
	// CC: is intentionally not on this list, see #1441.
	ccRes = []*regexp.Regexp{
		regexp.MustCompile(`^Reviewed\-.*: (.*)$`),
		regexp.MustCompile(`^[A-Za-z-]+\-and\-[Rr]eviewed\-.*: (.*)$`),
		regexp.MustCompile(`^Acked\-.*: (.*)$`),
		regexp.MustCompile(`^[A-Za-z-]+\-and\-[Aa]cked\-.*: (.*)$`),
		regexp.MustCompile(`^Tested\-.*: (.*)$`),
		regexp.MustCompile(`^[A-Za-z-]+\-and\-[Tt]ested\-.*: (.*)$`),
		regexp.MustCompile(`^Signed-off-by: (.*)$`),
	}
)

// CanonicalizeCommit returns commit title that can be used when checking
// if a particular commit is present in a git tree.
// Some trees add prefixes to commit titles during backporting,
// so we want e.g. commit "foo bar" match "BACKPORT: foo bar".
func CanonicalizeCommit(title string) string {
	for _, prefix := range commitPrefixes {
		if strings.HasPrefix(title, prefix) {
			title = title[len(prefix):]
			break
		}
	}
	return strings.TrimSpace(title)
}

var commitPrefixes = []string{
	"UPSTREAM:",
	"CHROMIUM:",
	"FROMLIST:",
	"BACKPORT:",
	"FROMGIT:",
	"net-backports:",
}

const SyzkallerRepo = "https://github.com/google/syzkaller"

const HEAD = "HEAD"

func CommitLink(url, hash string) string {
	return link(url, hash, "", 0, 0)
}

func TreeLink(url, hash string) string {
	return link(url, hash, "", 0, 1)
}

func init() {
	// Used externally - do not remove.
	runtime.KeepAlive(TreeLink)
}

func LogLink(url, hash string) string {
	return link(url, hash, "", 0, 2)
}

func FileLink(url, hash, file string, line int) string {
	return link(url, hash, file, line, 3)
}

func link(url, hash, file string, line, typ int) string {
	if url == "" || hash == "" {
		return ""
	}
	if colon := strings.IndexByte(url, ':'); colon != -1 && strings.HasPrefix(url, "git@") {
		url = "https://" + url[4:colon] + "/" + url[colon+1:]
	}
	switch url {
	case "https://fuchsia.googlesource.com":
		// We collect hashes from the fuchsia repo.
		return link(url+"/fuchsia", hash, file, line, typ)
	}
	if strings.HasPrefix(url, "https://github.com/") {
		return linkGithub(url, hash, file, line, typ)
	}
	if strings.HasPrefix(url, "https://git.kernel.org/pub/scm/") ||
		strings.HasPrefix(url, "git://git.kernel.org/pub/scm/") {
		return linkKernelOrg(url, hash, file, line, typ)
	}
	for _, cgitHost := range []string{"git.kernel.dk", "git.breakpoint.cc"} {
		if strings.HasPrefix(url, "https://"+cgitHost) ||
			strings.HasPrefix(url, "git://"+cgitHost) {
			return linkCgit(cgitHost, url, hash, file, line, typ)
		}
	}
	if strings.HasPrefix(url, "https://") && strings.Contains(url, ".googlesource.com") {
		return linkGoogleSource(url, hash, file, line, typ)
	}
	return ""
}

func linkGithub(url, hash, file string, line, typ int) string {
	url = strings.TrimSuffix(url, ".git")
	switch typ {
	case 1:
		return url + "/tree/" + hash
	case 2:
		return url + "/commits/" + hash
	case 3:
		return url + "/blob/" + hash + "/" + file + "#L" + fmt.Sprint(line)
	default:
		return url + "/commit/" + hash
	}
}

func linkKernelOrg(url, hash, file string, line, typ int) string {
	url = strings.TrimPrefix(url, "git")
	url = strings.TrimPrefix(url, "https")
	url = "https" + url
	switch typ {
	case 1:
		return url + "/tree/?id=" + hash
	case 2:
		return url + "/log/?id=" + hash
	case 3:
		return url + "/tree/" + file + "?id=" + hash + "#n" + fmt.Sprint(line)
	default:
		return url + "/commit/?id=" + hash
	}
}

func linkCgit(cgitHost, url, hash, file string, line, typ int) string {
	url = strings.TrimPrefix(strings.TrimPrefix(url, "git://"), "https://")
	url = strings.TrimPrefix(url, cgitHost)
	url = "https://" + cgitHost + "/cgit" + url
	switch typ {
	case 1:
		return url + "/tree/?id=" + hash
	case 2:
		return url + "/log/?id=" + hash
	case 3:
		return url + "/tree/" + file + "?id=" + hash + "#n" + fmt.Sprint(line)
	default:
		return url + "/commit/?id=" + hash
	}
}

func linkGoogleSource(url, hash, file string, line, typ int) string {
	switch typ {
	case 1:
		return url + "/+/" + hash + "/"
	case 2:
		return url + "/+log/" + hash
	case 3:
		return url + "/+/" + hash + "/" + file + "#" + fmt.Sprint(line)
	default:
		return url + "/+/" + hash + "^!"
	}
}
