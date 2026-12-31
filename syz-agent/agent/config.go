// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/config"
	"github.com/google/syzkaller/pkg/gcpsecret"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
)

const (
	backendGemini = "gemini"
	backendVertex = "vertex"
	defaultVMType = "qemu"
)

var supportedBackends = []string{backendGemini, backendVertex}

type TargetConfig struct {
	Target       string          `json:"target"`
	KernelConfig string          `json:"kernel_config"`
	Image        string          `json:"image"`
	Type         string          `json:"type"`
	VM           json.RawMessage `json:"vm"`
	StraceBin    string          `json:"strace_bin"`

	TargetOS         string `json:"-"`
	TargetArch       string `json:"-"`
	TargetVMArch     string `json:"-"`
	kernelConfigData string `json:"-"`
}

type Config struct {
	HTTP string `json:"http"`
	// Start MCP server on the HTTP address, and don't connect to dashboard.
	MCP           bool   `json:"mcp"`
	DashboardAddr string `json:"dashboard_addr"`
	// Global non-namespace client.
	DashboardClient string                   `json:"dashboard_client"`
	DashboardKey    string                   `json:"dashboard_key"`
	SyzkallerRepo   string                   `json:"syzkaller_repo"`
	SyzkallerBranch string                   `json:"syzkaller_branch"`
	Targets         map[string]*TargetConfig `json:"targets"`
	CacheSize       uint64                   `json:"cache_size"`
	Model           string                   `json:"model"`
	// Mapping from workflow name to LLM backend (e.g. "gemini", "vertex").
	WorkflowBackends map[string]string `json:"workflow_backends"`
	// The default LLM backend to use if not specified in WorkflowBackends. Defaults to "gemini".
	DefaultBackend string `json:"default_backend"`
	GeminiAPIKey   string `json:"gemini_api_key"`
	CloudProject   string `json:"-"`
	SafetyFilters  bool   `json:"safety_filters"`
}

func loadConfig(configFile string) (*Config, error) {
	cfg := &Config{
		SyzkallerRepo:   "https://github.com/google/syzkaller.git",
		SyzkallerBranch: "master",
		CacheSize:       1 << 40, // 1TB
		GeminiAPIKey:    "env:GOOGLE_API_KEY",
		DefaultBackend:  backendGemini,
		SafetyFilters:   true,
	}
	if err := config.LoadFile(configFile, cfg); err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}

	if len(cfg.Targets) == 0 {
		return nil, fmt.Errorf("at least one target must be specified in config")
	}
	for target, tcfg := range cfg.Targets {
		targetStr := target
		if tcfg.Target != "" {
			targetStr = tcfg.Target
		}
		osVal, vmarch, arch, _, _, err := mgrconfig.SplitTarget(targetStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse agent target %q: %w", targetStr, err)
		}
		tcfg.TargetOS = osVal
		tcfg.TargetArch = arch
		tcfg.TargetVMArch = vmarch

		if len(tcfg.VM) == 0 {
			continue
		}
		var vmCfg map[string]any
		if err := json.Unmarshal(tcfg.VM, &vmCfg); err != nil {
			return nil, fmt.Errorf("failed to unmarshal VM config for target %q: %w", target, err)
		}
		if gcsPath, ok := vmCfg["gcs_path"].(string); ok {
			resolvedPath, err := gcpsecret.Resolve(context.Background(), gcsPath)
			if err != nil {
				return nil, fmt.Errorf("failed to resolve gcs_path for target %q: %w", target, err)
			}
			vmCfg["gcs_path"] = resolvedPath
		}
		tcfg.VM, err = json.Marshal(vmCfg)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal VM config for target %q: %w", target, err)
		}
	}

	resolvedDashKey, err := gcpsecret.Resolve(context.Background(), cfg.DashboardKey)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve DashboardKey: %w", err)
	}
	cfg.DashboardKey = resolvedDashKey

	resolvedDashClient, err := gcpsecret.Resolve(context.Background(), cfg.DashboardClient)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve DashboardClient: %w", err)
	}
	cfg.DashboardClient = resolvedDashClient

	resolvedGeminiKey, err := gcpsecret.Resolve(context.Background(), cfg.GeminiAPIKey)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve GeminiAPIKey: %w", err)
	}
	cfg.GeminiAPIKey = resolvedGeminiKey

	resolvedCloudProject, err := resolveCloudProject(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to resolve CloudProject: %w", err)
	}
	cfg.CloudProject = resolvedCloudProject

	if !slices.Contains(supportedBackends, cfg.DefaultBackend) {
		return nil, fmt.Errorf("default_backend must be one of %v, got %q", supportedBackends, cfg.DefaultBackend)
	}

	for w, b := range cfg.WorkflowBackends {
		if aflow.Flows[w] == nil {
			return nil, fmt.Errorf("workflow %q is not a registered workflow", w)
		}
		if !slices.Contains(supportedBackends, b) {
			return nil, fmt.Errorf("workflow backend %q has invalid backend type %q (must be one of %v)",
				w, b, supportedBackends)
		}
	}

	return cfg, nil
}

func (cfg *Config) targetConfig(args map[string]any) (*TargetConfig, error) {
	targetOS, _ := args["TargetOS"].(string)
	targetArch, _ := args["TargetArch"].(string)
	targetVMArch, _ := args["TargetVMArch"].(string)
	vmType, _ := args["VMType"].(string)
	if vmType == "" {
		vmType = defaultVMType
	}

	var tcfg *TargetConfig
	for _, name := range slices.Sorted(maps.Keys(cfg.Targets)) {
		t := cfg.Targets[name]
		if t.TargetOS != targetOS || t.TargetArch != targetArch {
			continue
		}
		if targetVMArch != "" && t.TargetVMArch != targetVMArch {
			continue
		}
		if t.Type == vmType {
			return t, nil
		}
		if tcfg == nil || t.Type == defaultVMType {
			tcfg = t
		}
	}
	if tcfg == nil {
		return nil, fmt.Errorf("dashboard requested TargetOS %q TargetArch %q TargetVMArch %q,"+
			" but agent does not support it", targetOS, targetArch, targetVMArch)
	}
	return tcfg, nil
}

func (tcfg *TargetConfig) vmConfig(args map[string]any) (json.RawMessage, error) {
	var overrideKey, overrideVal string
	switch tcfg.Type {
	case "gce":
		if machineType, _ := args["MachineType"].(string); machineType != "" {
			overrideKey, overrideVal = "machine_type", machineType
		}
	case "qemu":
		if qemuArgs, _ := args["QemuArgs"].(string); qemuArgs != "" {
			if usableQemuArgs(qemuArgs) {
				overrideKey, overrideVal = "qemu_args", qemuArgs
			} else {
				log.Logf(0, "ignoring BuildEnv QemuArgs %q: references unavailable host paths or templates", qemuArgs)
			}
		}
	}
	if overrideKey == "" {
		return tcfg.VM, nil
	}
	vmCfg := make(map[string]any)
	if len(tcfg.VM) > 0 {
		if err := json.Unmarshal(tcfg.VM, &vmCfg); err != nil {
			return nil, fmt.Errorf("failed to unmarshal VM config: %w", err)
		}
	}
	vmCfg[overrideKey] = overrideVal
	raw, err := json.Marshal(vmCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal VM config: %w", err)
	}
	return raw, nil
}

// usableQemuArgs checks whether manager-supplied qemu_args can run safely in syz-agent,
// rejecting workdir template placeholders and host-specific DTB paths absent locally.
func usableQemuArgs(qemuArgs string) bool {
	if strings.Contains(qemuArgs, "{{TEMPLATE}}") {
		return false
	}
	fields := strings.Fields(qemuArgs)
	for i, field := range fields {
		if field == "-dtb" && (i+1 >= len(fields) || !osutil.IsExist(fields[i+1])) {
			return false
		}
	}
	return true
}

func resolveCloudProject(ctx context.Context) (string, error) {
	if proj, err := gcpsecret.ProjectName(ctx); err == nil {
		return proj, nil
	}
	if proj := os.Getenv("GOOGLE_CLOUD_PROJECT"); proj != "" {
		return proj, nil
	}
	return "", fmt.Errorf("failed to detect GCP project ID " +
		"(not running on GCE, and GOOGLE_CLOUD_PROJECT env var is not set)")
}
