// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzconfig

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/config"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/google/syzkaller/vm/gce"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var flagWrite = flag.Bool("write", false, "overwrite out.txt files")

func TestSingularFocus(t *testing.T) {
	focusList := []string{
		api.FocusKVM, api.FocusIoUring, api.FocusBPF, api.FocusNet,
		api.FocusBluetooth, api.FocusFS, api.FocusUSB, api.FocusMM,
	}
	for _, focus := range focusList {
		t.Run(focus, func(t *testing.T) {
			cfg := &api.FuzzConfig{Focus: []string{focus}}
			runTest(t, cfg, filepath.Join("testdata", "singular", focus))
		})
	}
}

func TestNoFocus(t *testing.T) {
	runTest(t, &api.FuzzConfig{}, filepath.Join("testdata", "singular", "default"))
}

func TestDefaultFuzzTargetsFocus(t *testing.T) {
	for _, target := range api.DefaultFuzzTargets() {
		for _, campaign := range target.Campaigns {
			for _, focus := range []string{target.Focus, campaign.Focus} {
				if focus != "" {
					assert.Contains(t, setFocus, focus, "unknown focus in the default fuzz targets")
				}
			}
		}
	}
}

func TestMultipleFocus(t *testing.T) {
	runTest(t, &api.FuzzConfig{
		Focus: []string{api.FocusBPF, api.FocusIoUring},
	}, filepath.Join("testdata", "mixed", "bpf_io_uring"))
}

func TestGCEConfigs(t *testing.T) {
	tests := []struct {
		name  string
		focus []string
	}{
		{name: "default"},
		{name: "kvm", focus: []string{api.FocusKVM}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &api.FuzzConfig{
				VMType: api.VMTypeGCE,
				Focus:  tc.focus,
			}
			runTest(t, cfg, filepath.Join("testdata", "gce", tc.name))
			// Also verify vm/gce strictly accepts the generated VM config (no unknown fields)
			// and leaves Name empty so callers must assign a unique GCE instance/image name.
			for _, gen := range []func(*api.FuzzConfig) (*mgrconfig.Config, error){GenerateBase, GeneratePatched} {
				mgrCfg, err := gen(cfg)
				require.NoError(t, err)
				assert.Empty(t, mgrCfg.Name)
				var gceCfg gce.Config
				require.NoError(t, config.LoadData(mgrCfg.VM, &gceCfg))
			}
		})
	}
}

func TestUnsupportedVMType(t *testing.T) {
	_, err := GenerateBase(&api.FuzzConfig{VMType: "unknown"})
	require.Error(t, err)
	_, err = GeneratePatched(&api.FuzzConfig{VMType: "unknown"})
	require.Error(t, err)
}

func runTest(t *testing.T, cfg *api.FuzzConfig, baseName string) {
	base, err := GenerateBase(cfg)
	require.NoError(t, err)
	compareOrSave(t, baseName+".base.cfg", base)

	patched, err := GeneratePatched(cfg)
	require.NoError(t, err)
	compareOrSave(t, baseName+".patched.cfg", patched)
}

func compareOrSave(t *testing.T, fileName string, mgrCfg *mgrconfig.Config) {
	syscalls, err := mgrconfig.ParseEnabledSyscalls(mgrCfg.Target,
		mgrCfg.EnabledSyscalls, mgrCfg.DisabledSyscalls, mgrconfig.ManualDescriptions)
	require.NoError(t, err)
	require.NotEmpty(t, syscalls)
	checkTransitivelyEnabled(t, mgrCfg, syscalls)
	_, err = mgrconfig.ParseNoMutateSyscalls(mgrCfg.Target, mgrCfg.NoMutateSyscalls)
	require.NoError(t, err)

	targetJSON, err := json.MarshalIndent(mgrCfg, "", "\t")
	require.NoError(t, err)
	if *flagWrite {
		err = os.WriteFile(fileName, targetJSON, 0644)
		require.NoError(t, err)
		return
	}

	var raw json.RawMessage
	err = config.LoadFile(fileName, &raw)
	require.NoError(t, err)

	cfg, err := mgrconfig.LoadPartialData(raw)
	require.NoError(t, err)
	require.NotNil(t, cfg)

	resultJSON, err := json.MarshalIndent(cfg, "", "\t")
	require.NoError(t, err)
	assert.Equal(t, targetJSON, resultJSON)
}

func checkTransitivelyEnabled(t *testing.T, mgrCfg *mgrconfig.Config, syscalls []int) {
	if len(mgrCfg.EnabledSyscalls) == 0 {
		return
	}
	enabled := make(map[*prog.Syscall]bool, len(syscalls))
	for _, id := range syscalls {
		enabled[mgrCfg.Target.Syscalls[id]] = true
	}
	trans, disabled := mgrCfg.Target.TransitivelyEnabledCalls(enabled)
	for _, pattern := range mgrCfg.EnabledSyscalls {
		if sc := mgrCfg.Target.SyscallMap[pattern]; sc != nil {
			assert.True(t, trans[sc], "syscall %q is disabled: %s", pattern, disabled[sc])
			continue
		}
		matched := false
		for sc := range trans {
			if mgrconfig.MatchSyscall(sc.Name, pattern) {
				matched = true
				break
			}
		}
		assert.True(t, matched, "pattern %q has 0 transitively enabled syscalls", pattern)
	}
}
