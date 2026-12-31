// Copyright 2019 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package vcs

import (
	"io"
	"net/mail"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/syzkaller/pkg/osutil"
)

// RunGetMaintainer executes scripts/get_maintainer.pl inside a read-only sandboxed kernelSrc
// (also mounting the enclosing .git and any shared git object alternates read-only) and parses its output.
func RunGetMaintainer(kernelSrc string, stdin io.Reader, extraRODirs []string, args ...string) (Recipients, error) {
	kernelSrc, err := filepath.Abs(kernelSrc)
	if err != nil {
		return nil, err
	}
	script := filepath.Join(kernelSrc, filepath.FromSlash("scripts/get_maintainer.pl"))
	cmd := osutil.Command(script, args...)
	cmd.Dir = kernelSrc
	cmd.Stdin = stdin
	gitRoot, gitRODirs := enclosingGitReadOnlyDirs(kernelSrc)
	roDirs := slices.Concat(extraRODirs, gitRODirs)
	opts := []osutil.SandboxOption{osutil.SandboxMountRO(roDirs...)}
	if gitRoot != "" && gitRoot != kernelSrc {
		// In bwrap, synthetic parent directories between kernelSrc and gitRoot/.git live on
		// a different mount (tmpfs), so git stops walking upward without this env var.
		opts = append(opts, osutil.SandboxEnv("GIT_DISCOVERY_ACROSS_FILESYSTEM=1"))
	}
	if err := osutil.Sandbox(cmd, opts...); err != nil {
		return nil, err
	}
	output, err := osutil.Run(time.Minute, cmd)
	if err != nil {
		return nil, err
	}
	return ParseMaintainersLinux(output), nil
}

func enclosingGitReadOnlyDirs(dir string) (string, []string) {
	for cur := filepath.Clean(dir); ; cur = filepath.Dir(cur) {
		if dirs := GitReadOnlyDirs(cur); len(dirs) > 0 {
			return cur, dirs
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil
		}
	}
}

// maintainersLineRe splits a get_maintainer.pl output line into its email address
// and optional trailing " (role)" suffix. Long MAINTAINERS section names are
// truncated at 50 characters by get_maintainer.pl, which can leave unbalanced
// parentheses inside the role suffix (e.g. "(maintainer:... (SHMEM/TMPFS/...)").
var maintainersLineRe = regexp.MustCompile(`^(.*?<[^<>\s]+@[^<>\s]+>|[^\s<>]+@[^\s<>]+)(?:\s+\((.+)\))?$`)

func ParseMaintainersLinux(text []byte) Recipients {
	lines := strings.Split(string(text), "\n")
	var mtrs Recipients
	// LMKL is To by default, but it changes to Cc if there's also a subsystem list.
	lkmlType := To
	foundLkml := false
	for _, line := range lines {
		match := maintainersLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		address, role := match[1], match[2]
		addr, err := mail.ParseAddress(address)
		if err != nil {
			continue
		}
		var roleType RecipientType
		if addr.Address == "linux-kernel@vger.kernel.org" {
			foundLkml = true
			continue
		} else if strings.Contains(role, "list") {
			lkmlType = Cc
			roleType = To
		} else if strings.Contains(role, "maintainer") || strings.Contains(role, "supporter") {
			roleType = To
		} else {
			roleType = Cc // Reviewer or other role; default to Cc.
		}
		mtrs = append(mtrs, RecipientInfo{*addr, roleType})
	}
	if foundLkml {
		mtrs = append(mtrs, RecipientInfo{mail.Address{Address: "linux-kernel@vger.kernel.org"}, lkmlType})
	}
	sort.Sort(mtrs)
	return mtrs
}
