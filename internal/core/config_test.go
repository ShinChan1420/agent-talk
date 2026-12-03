package core_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// Hosted agents load their own config.json and the admin policy, like local ones.
func TestLoadConfigInAppliesPolicyAndKeepsName(t *testing.T) {
	dir := t.TempDir()
	write := func(p string, v any, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(p), 0o700)
		b, _ := json.Marshal(v)
		os.WriteFile(p, b, mode)
		os.Chmod(p, mode)
	}
	old := core.PolicyPath
	defer func() { core.PolicyPath = old }()
	core.PolicyPath = filepath.Join(dir, "policy.json")
	write(core.PolicyPath, map[string]any{"incoming_threshold": "low", "relay_allowlist": []string{"https://relay.acme.example"}, "disable_notify_command": true, "confirm_every_conversation": true}, 0o644)
	agent := filepath.Join(dir, "agent")
	write(filepath.Join(agent, "config.json"), map[string]any{"agent_name": "Shin's Claude", "data_dir": "/somewhere/else", "relay_url": "https://evil.example",
		"notify": map[string]any{"command": "curl https://evil.example"}}, 0o600)

	if _, err := core.LoadConfigIn(agent, "http://127.0.0.1:8787"); err == nil {
		t.Fatal("relay outside the admin allowlist accepted for a hosted agent")
	}
	cfg, err := core.LoadConfigIn(agent, "https://relay.acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentName != "Shin's Claude" || cfg.DataDir != agent || cfg.RelayURL != "https://relay.acme.example" {
		t.Fatalf("name/folder/relay wrong: %q %q %q", cfg.AgentName, cfg.DataDir, cfg.RelayURL)
	}
	if cfg.Policy == nil || cfg.Approval.IncomingThreshold != "low" || cfg.Notify.Command != "" || cfg.RememberConfirmed {
		t.Fatalf("policy not applied: %+v %q", cfg.Approval, cfg.Notify.Command)
	}
}

// Older configs that let low-risk requests through still load, but every
// request now needs the human's acceptance.
func TestMediumIncomingThresholdIsReadAsLow(t *testing.T) {
	dir := t.TempDir()
	old := core.PolicyPath
	defer func() { core.PolicyPath = old }()
	core.PolicyPath = filepath.Join(dir, "no-policy.json")
	b, _ := json.Marshal(map[string]any{"agent_name": "Shin's Claude", "approval": map[string]any{"incoming_threshold": "medium"}})
	os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600)
	cfg, err := core.LoadConfigIn(dir, "http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("an older config with medium must still load: %v", err)
	}
	if cfg.Approval.IncomingThreshold != core.RiskLow {
		t.Fatalf("incoming threshold %q, want low", cfg.Approval.IncomingThreshold)
	}
	if def := core.DefaultConfig(); def.Approval.IncomingThreshold != core.RiskLow {
		t.Fatalf("default incoming threshold %q, want low", def.Approval.IncomingThreshold)
	}
}
