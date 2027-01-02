// Copyright 2017 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package mgrconfig_test

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/syzkaller/pkg/config"
	. "github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/vm/gce"
	"github.com/google/syzkaller/vm/proxyapp"
	"github.com/google/syzkaller/vm/qemu"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanned(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.cfg"))
	if err != nil || len(files) == 0 {
		t.Fatalf("failed to read input files: %v", err)
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			cfg, err := LoadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var vmCfg any
			switch cfg.Type {
			case "qemu":
				vmCfg = new(qemu.Config)
			case "gce":
				vmCfg = new(gce.Config)
			case "proxyapp":
				vmCfg = new(proxyapp.Config)
			default:
				t.Fatalf("unknown VM type: %v", cfg.Type)
			}
			if err := config.LoadData(cfg.VM, vmCfg); err != nil {
				t.Fatalf("failed to load %v config: %v", cfg.Type, err)
			}
		})
	}
}

func TestMatchSyscall(t *testing.T) {
	tests := []struct {
		pattern string
		call    string
		result  bool
	}{
		{"foo", "foo", true},
		{"foo", "bar", false},
		{"foo", "foo$BAR", true},
		{"foo*", "foo", true},
		{"foo*", "foobar", true},
		{"foo*", "foo$BAR", true},
		{"foo$*", "foo", false},
		{"foo$*", "foo$BAR", true},
	}
	for i, test := range tests {
		res := MatchSyscall(test.call, test.pattern)
		if res != test.result {
			t.Errorf("#%v: pattern=%q call=%q want=%v got=%v",
				i, test.pattern, test.call, test.result, res)
		}
	}
}

// If this test fails for a newly added key, hide it in Config.HideKeys.
func TestHideKeys(t *testing.T) {
	const secret = "test-secret"
	cfg := &Config{Name: "test-manager", SSHKey: "/path/to/key"}
	assert.Equal(t, cfg, cfg.HideKeys())

	var keys []int
	val := reflect.ValueOf(cfg).Elem()
	for i := range val.NumField() {
		name, _, _ := strings.Cut(val.Type().Field(i).Tag.Get("json"), ",")
		if strings.HasSuffix(name, "_key") {
			val.Field(i).SetString(secret)
			keys = append(keys, i)
		}
	}
	require.NotEmpty(t, keys)

	hidden := cfg.HideKeys()
	for _, i := range keys {
		name := val.Type().Field(i).Name
		assert.Equal(t, "[hidden]", reflect.ValueOf(hidden).Elem().Field(i).String(), name)
		assert.Equal(t, secret, val.Field(i).String(), "%v is changed in the original config", name)
	}
	assert.Equal(t, cfg.Name, hidden.Name)
	assert.Equal(t, cfg.SSHKey, hidden.SSHKey)
}
