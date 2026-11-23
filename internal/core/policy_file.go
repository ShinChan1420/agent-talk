package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Admin policy: an optional file owned by root (Administrators on Windows)
// that the agent's user account cannot change. It can only make settings
// STRICTER than the user's config, never looser. If the file exists but is
// writable by non-root users, Agent Talk refuses to start (fail closed).

var PolicyPath = defaultPolicyPath()

// policyOwnerCheck is a variable so tests can run without being root.
var policyOwnerCheck = checkPolicyOwnership

// AllowFileIdentityForMigration lets `agent-talk identity move-to-keychain`
// open a file-based identity when the policy demands the keychain.
var AllowFileIdentityForMigration bool

func defaultPolicyPath() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/Agent Talk/policy.json"
	case "windows":
		return `C:\ProgramData\Agent Talk\policy.json`
	}
	return "/etc/agent-talk/policy.json"
}

type Policy struct {
	AllowedModes         []string `json:"allowed_modes,omitempty"`
	TrustedOrgRoots      []string `json:"trusted_org_roots,omitempty"`
	RevokedKeys          []string `json:"revoked_keys,omitempty"`
	IncomingThreshold    string   `json:"incoming_threshold,omitempty"`
	OutgoingThreshold    string   `json:"outgoing_threshold,omitempty"`
	IdentityStorage      string   `json:"identity_storage,omitempty"` // "keychain" forces keychain
	RelayAllowlist       []string `json:"relay_allowlist,omitempty"`
	MaxInviteTTLMinutes  int      `json:"max_invite_ttl_minutes,omitempty"`
	DisableNotifyCommand bool     `json:"disable_notify_command,omitempty"`
	// Make both humans compare safety numbers in every conversation, even
	// with a key they confirmed before.
	ConfirmEveryConversation bool `json:"confirm_every_conversation,omitempty"`
}

// LegacyPolicyPath is where the policy lived before the rename from AgentLink.
var LegacyPolicyPath = map[string]string{
	"darwin":  "/Library/Application Support/AgentLink/policy.json",
	"windows": `C:\ProgramData\AgentLink\policy.json`,
}[runtime.GOOS]

func loadPolicy() (*Policy, error) {
	b, err := os.ReadFile(PolicyPath)
	if errors.Is(err, os.ErrNotExist) {
		legacy := LegacyPolicyPath
		if legacy == "" {
			legacy = "/etc/agentlink/policy.json"
		}
		// Fail closed: silently ignoring an admin's policy would loosen their settings.
		if _, lerr := os.Stat(legacy); lerr == nil {
			return nil, fmt.Errorf("REFUSING TO START: an admin policy exists at the old AgentLink path %s. An administrator must move it to %s", legacy, PolicyPath)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("admin policy %s: %w", PolicyPath, err)
	}
	if err := policyOwnerCheck(PolicyPath); err != nil {
		fix := fmt.Sprintf("sudo chown root %q && sudo chmod 644 %q", PolicyPath, PolicyPath)
		if runtime.GOOS == "windows" {
			d := filepath.Dir(PolicyPath)
			fix = fmt.Sprintf(`(as Administrator) icacls "%s" /setowner Administrators /T && icacls "%s" /inheritance:r /grant:r Administrators:F SYSTEM:F Users:RX /T`, d, d)
		}
		return nil, fmt.Errorf("REFUSING TO START: admin policy %s is not protected: %w. Fix with: %s", PolicyPath, err, fix)
	}
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("admin policy %s: %w", PolicyPath, err)
	}
	return &p, nil
}

func stricter(a, b string) string {
	if b == "" {
		return a
	}
	if riskRank(b) >= 0 && riskRank(b) < riskRank(a) {
		return b
	}
	return a
}

func (c *Config) applyPolicy(p *Policy) {
	if p == nil {
		return
	}
	c.Policy = p
	if len(p.AllowedModes) > 0 {
		var keep []string
		for _, m := range c.AllowedModes {
			for _, pm := range p.AllowedModes {
				if m == pm {
					keep = append(keep, m)
				}
			}
		}
		c.AllowedModes = keep
		if !c.ModeAllowed(c.DefaultMode) && len(keep) > 0 {
			c.DefaultMode = keep[0]
		}
	}
	if len(p.TrustedOrgRoots) > 0 {
		c.Enterprise.TrustedOrgRoots = p.TrustedOrgRoots // users cannot add roots
	}
	c.Identity.RevokedKeys = append(c.Identity.RevokedKeys, p.RevokedKeys...)
	c.Approval.IncomingThreshold = stricter(c.Approval.IncomingThreshold, p.IncomingThreshold)
	c.Approval.OutgoingThreshold = stricter(c.Approval.OutgoingThreshold, p.OutgoingThreshold)
	if p.IdentityStorage == "keychain" {
		c.Identity.Storage = "keychain"
	}
	if p.MaxInviteTTLMinutes > 0 {
		c.InviteTTLMinutes = min(c.InviteTTLMinutes, p.MaxInviteTTLMinutes)
		if c.Public.InviteTTLMinutes > p.MaxInviteTTLMinutes {
			c.Public.InviteTTLMinutes = p.MaxInviteTTLMinutes
		}
	}
	if p.DisableNotifyCommand {
		c.Notify.Command = ""
	}
	if p.ConfirmEveryConversation {
		c.RememberConfirmed, c.ConfirmSafetyNumber = false, true
	}
}

// RelayAllowed reports whether the admin policy permits this relay URL.
func (c *Config) RelayAllowed(url string) bool {
	if c.Policy == nil || len(c.Policy.RelayAllowlist) == 0 {
		return true
	}
	u := strings.TrimRight(strings.TrimSpace(url), "/")
	for _, a := range c.Policy.RelayAllowlist {
		if strings.TrimRight(a, "/") == u {
			return true
		}
	}
	return false
}
