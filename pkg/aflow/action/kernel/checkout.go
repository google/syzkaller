// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package kernel

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
)

// Checkout action checks out the Linux kernel on the given commit,
// outputs the source directory with the checkout.
var Checkout = aflow.NewFuncAction("kernel-checkouter", checkout)

// CheckoutScratch action checks out the Linux kernel on the given commit
// in a private temp dir that lives only for the duration of the workflow.
// It's supposed to be used for code edits.
var CheckoutScratch = aflow.NewFuncAction("kernel-scratch-checkouter", checkoutScratch)

type checkoutArgs struct {
	KernelRepo   string
	KernelCommit string
}

type checkoutResult struct {
	// Directory with the checked out sources.
	KernelSrc string
}

type checkoutScratchArgs struct {
	KernelSrc string
}

type checkoutScratchResult struct {
	// Temp dir with the checked out sources.
	KernelScratchSrc string
}

var kernelBackports = []vcs.BackportCommit{
	{
		// Required for out-of-tree builds (like building the kernel in a separate obj directory).
		GuiltyHash: `1fb5f6b61535c24bed6f503707efc4358d3b70c3`,
		FixHash:    `75bc03df42db6c52399d71a5d7252a12673fdce3`,
	},
	{
		// Required for out-of-tree builds (like building the kernel in a separate obj directory).
		GuiltyHash: `84a0884a373ec7efbb9d1ea0cd6ed85ed94dddb6`,
		FixHash:    `75bc03df42db6c52399d71a5d7252a12673fdce3`,
	},
	{
		// Required for out-of-tree builds.
		GuiltyHash: `16f5ae33ccf87f072a05222f97ab93a387db2029`,
		FixHash:    `208df2208e3424416968a440b3765c5706d27c87`,
	},
	{
		// Required for out-of-tree builds.
		GuiltyHash: `2fd410ef58452445dc254ddac40976a7b549628a`,
		FixHash:    `6ce3678511bbd0d8b4fd65274c9371fdcd164928`,
	},
}

// checkoutVersion must be bumped whenever we change the way the checkout is created,
// otherwise the already cached checkouts will be reused as is.
const checkoutVersion = 2

// srcCacheDesc identifies the contents of the kernel checkout.
// Anything that depends on the checkout location (e.g. the kernel build, which records
// the source dir in the debug info and in compile_commands.json) must include it in its own key.
func srcCacheDesc(kernelCommit string) string {
	var desc strings.Builder
	fmt.Fprintf(&desc, "v%v-%v", checkoutVersion, kernelCommit)
	for _, bp := range kernelBackports {
		desc.WriteString("-" + bp.FixHash)
	}
	return desc.String()
}

func checkout(ctx *aflow.Context, args checkoutArgs) (checkoutResult, error) {
	var res checkoutResult
	err := UseLinuxRepo(ctx, func(kernelRepoDir string, repo vcs.Repo) error {
		dir, err := ctx.Cache("src", srcCacheDesc(args.KernelCommit), func(dir string) error {
			if _, err := repo.SwitchCommit(args.KernelCommit); err != nil {
				if _, err := repo.CheckoutCommit(args.KernelRepo, args.KernelCommit); err != nil {
					return err
				}
			}
			// The following commit breaks compile_commands.json by adding bogus commands that fail.
			// There is no easy way to filter out these bogus commands, so we revert the commit.
			const (
				// scripts/clang-tools: Handle included .c files in gen_compile_commands
				badCommit = "9362d34acf91a706c543d919ade3e651b9bd2d6f"
				// Revert "scripts/clang-tools: Handle included .c files in gen_compile_commands"
				revertCommit = "07fe35b766a6fcd4ec8214e5066b7b0056b6ec6a"
			)

			if ok, err := repo.Contains(revertCommit); err != nil {
				return err
			} else if !ok {
				if ok, err := repo.Contains(badCommit); err != nil {
					return err
				} else if ok {
					if _, err = vcs.SandboxedGit(kernelRepoDir).RunTimeout(time.Minute,
						"-c", "user.name=aflow", "-c", "user.email=aflow@syzkaller.com",
						"revert", "--no-edit", badCommit); err != nil {
						return err
					}
				}
			}
			applied, err := vcs.BackportCommits(repo, kernelBackports, args.KernelRepo)
			if err != nil {
				return fmt.Errorf("failed to apply backports: %w", err)
			}

			// vcs.BackportCommits cherry-picks commits but leaves them uncommitted in the index/tree.
			// We must commit them so that the subsequent clone picks up the fully prepared tree.
			if applied {
				if _, err := vcs.SandboxedGit(kernelRepoDir).RunTimeout(time.Minute,
					"-c", "user.name=aflow", "-c", "user.email=aflow@syzkaller.com",
					"commit", "-m", "aflow: apply backports"); err != nil {
					return fmt.Errorf("failed to commit backports: %w", err)
				}
			}
			// Pin the checkout to the revision we have just prepared, so that we don't
			// silently depend on whatever the shared master repo's HEAD points at.
			head, err := repo.Commit(vcs.HEAD)
			if err != nil {
				return fmt.Errorf("failed to resolve the prepared commit: %w", err)
			}
			return fullGitClone(dir, kernelRepoDir, head.Hash)
		})
		if err != nil {
			return err
		}
		res.KernelSrc = dir
		return nil
	})
	return res, err
}

func checkoutScratch(ctx *aflow.Context, args checkoutScratchArgs) (checkoutScratchResult, error) {
	dir, err := ctx.TempDir()
	if err != nil {
		return checkoutScratchResult{}, err
	}
	if err := osutil.SandboxChown(dir); err != nil {
		return checkoutScratchResult{}, err
	}
	if err := shallowGitClone(dir, args.KernelSrc); err != nil {
		return checkoutScratchResult{}, err
	}
	return checkoutScratchResult{dir}, nil
}

// fullGitClone checks out the commit with the complete commit history,
// which is required by the git tools we give to LLM agents.
// Cloning from a local repo uses --shared (writing objects/info/alternates instead of copying
// multi-gigabyte packfiles across bwrap bind mounts where link(2) fails with EXDEV).
func fullGitClone(dir, remoteDir, commit string) error {
	if err := osutil.SandboxChown(dir); err != nil {
		return err
	}
	git := vcs.SandboxedGit(dir, remoteDir)
	// Clone without a checkout, otherwise git materializes the remote HEAD first.
	if _, err := git.RunTimeout(time.Hour, "clone", "--shared", "--no-checkout", remoteDir, "."); err != nil {
		return err
	}
	_, err := git.RunTimeout(time.Hour, "checkout", commit)
	return err
}

// shallowGitClone creates a checkout with a single commit.
// It's only suitable for checkouts that are used for code edits and builds.
func shallowGitClone(dir, remoteDir string) error {
	// remoteDir itself may have been cloned with --shared, so mount its alternates too.
	roDirs := append([]string{remoteDir}, vcs.GitAlternateDirs(remoteDir)...)
	git := vcs.SandboxedGit(dir, roDirs...)
	if _, err := git.RunTimeout(time.Hour, "init"); err != nil {
		return err
	}
	if _, err := git.RunTimeout(time.Hour, "remote", "add", "origin", remoteDir); err != nil {
		return err
	}
	if _, err := git.RunTimeout(time.Hour, "pull", "origin", "HEAD", "--depth=1",
		"--allow-unrelated-histories"); err != nil {
		return err
	}
	return nil
}

var repoMu sync.Mutex

func UseLinuxRepo(ctx *aflow.Context, fn func(string, vcs.Repo) error) error {
	repoMu.Lock()
	defer repoMu.Unlock()
	kernelRepoDir := filepath.Join(ctx.Workdir, "repo", targets.Linux)
	repo, err := vcs.NewRepo(targets.Linux, "", kernelRepoDir)
	if err != nil {
		return err
	}
	return fn(kernelRepoDir, repo)
}

// ValidateCommit checks that hash is a valid commit in kernelSrc and is an ancestor of
// headCommit, returning its canonical 40-character hash. Invalid or unreachable hashes
// are returned as aflow.BadCallError so LLM agents can self-correct; repository or system
// failures are returned as regular errors.
func ValidateCommit(kernelSrc, headCommit, hash string) (string, error) {
	if hash == "" {
		return "", aflow.BadCallError("commit hash must not be empty")
	}
	git := vcs.SandboxedGit(kernelSrc)
	out, err := git.RunTimeout(time.Minute, "rev-parse", "--verify", "--quiet",
		"--end-of-options", hash+"^{commit}")
	if err != nil {
		if verr, ok := errors.AsType[*osutil.VerboseError](err); ok && verr.ExitCode == 1 {
			return "", aflow.BadCallError("commit hash %q not found in the repository", hash)
		}
		return "", err
	}
	canonical := strings.TrimSpace(string(out))
	reachable, err := git.ContainedIn(headCommit, canonical)
	if err != nil {
		return "", err
	}
	if !reachable {
		return "", aflow.BadCallError("commit %q is not reachable from the current commit", hash)
	}
	return canonical, nil
}
