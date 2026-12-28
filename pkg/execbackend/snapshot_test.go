// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package execbackend

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The VM backend runs "cd DIR && COMMAND" over ssh, and the session stays open
// for as long as anything holds its output. The guest's login shell is bash,
// which, unlike dash, runs the whole background list in a subshell that stays.
func TestSnapshotExecutorCmdDetaches(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs bash")
	}
	dir := t.TempDir()
	executor := filepath.Join(dir, "executor")
	pidFile := filepath.Join(dir, "pid")
	// The file is renamed into place so that it never exists without the PID.
	script := fmt.Sprintf(`#!/bin/sh
echo $$ >%[1]v.tmp
mv %[1]v.tmp %[1]v
exec sleep 30
`, pidFile)
	require.NoError(t, os.WriteFile(executor, []byte(script), 0700))
	t.Cleanup(func() {
		data, err := os.ReadFile(pidFile)
		if err != nil {
			return
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		require.NoError(t, err)
		process, err := os.FindProcess(pid)
		require.NoError(t, err)
		require.NoError(t, process.Kill())
	})
	// Only the guest's root can write to /dev/kmsg.
	command := strings.ReplaceAll(snapshotExecutorCmd(executor), "/dev/kmsg", "/dev/null")
	cmd := exec.Command("bash", "-c", "cd / && "+command)
	// Stop waiting for the output soon after the shell exits.
	cmd.WaitDelay = 5 * time.Second
	_, err := cmd.CombinedOutput()
	require.NoError(t, err, "the background executor keeps the command's output open")
	// The executor must be left running.
	require.Eventually(t, func() bool {
		_, err := os.Stat(pidFile)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
}
