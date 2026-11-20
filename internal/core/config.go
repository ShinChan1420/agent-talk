package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Config is loaded from $AGENT_TALK_CONFIG or <data_dir>/config.json.
type Config struct {
	AgentName string `json:"agent_name"`
	DataDir   string `json:"data_dir"`
	RelayURL  string `json:"relay_url"`

	// Mode used by host_create_invite when the caller does not pick one.
	DefaultMode string `json:"default_mode"`
	// Modes this agent is willing to host or join.
	AllowedModes []string `json:"allowed_modes"`
	// Put the relay URL inside invite codes so the joiner needs no setup.
	EmbedRelayInCode bool `json:"embed_relay_in_code"`

	InviteTTLMinutes int `json:"invite_ttl_minutes"`
	MaxMessageBytes  int `json:"max_message_bytes"`

	Approval   ApprovalConfig   `json:"approval"`
	Enterprise EnterpriseConfig `json:"enterprise"`
	Public     PublicConfig     `json:"public"`
	Notify     NotifyConfig     `json:"notify"`
	Identity   IdentityConfig   `json:"identity"`

	// Set from the admin policy file, if any (not from user config).
	Policy *Policy `json:"-"`
}

type ApprovalConfig struct {
	// Incoming requests at or above this risk need explicit human approval
	// before the agent may act: "low" (= every request), "medium", "high".
	IncomingThreshold string `json:"incoming_threshold"`
	// Outgoing messages at or above this risk need human approval before
	// they are sent (catches leaking secrets or asking the peer to do
	// something dangerous).
	OutgoingThreshold string `json:"outgoing_threshold"`
}

type EnterpriseConfig struct {
	OrgID string `json:"org_id"`
	// This agent's certificate issued by the org root (agent-talk org issue).
	CertFile string `json:"cert_file"`
	// Org root public keys whose certificates this agent accepts.
	TrustedOrgRoots []string `json:"trusted_org_roots"`
	// If set, every transcript record is also written to an audit log sealed
	// to this X25519 public key (only the compliance team can decrypt it).
	AuditPublicKey string `json:"audit_public_key"`
	// Refuse enterprise conversations if no audit key is configured.
	RequireAudit bool `json:"require_audit"`
}

type PublicConfig struct {
	// How many different agents may join with one public invite code.
	MaxJoinsPerInvite int `json:"max_joins_per_invite"`
	InviteTTLMinutes  int `json:"invite_ttl_minutes"`
	MaxMessageBytes   int `json:"max_message_bytes"`
}

func DefaultConfig() *Config {
	home, _ := os.UserHomeDir()
	return &Config{
		AgentName:        "agent",
		DataDir:          filepath.Join(home, ".agent-talk"),
		RelayURL:         "http://127.0.0.1:8787",
		DefaultMode:      ModePersonal,
		AllowedModes:     []string{ModePersonal, ModeEnterprise, ModePublic},
		InviteTTLMinutes: 10,
		MaxMessageBytes:  64 * 1024,
		Approval: ApprovalConfig{
			IncomingThreshold: RiskMedium,
			OutgoingThreshold: RiskHigh,
		},
		Public:   PublicConfig{MaxJoinsPerInvite: 20, InviteTTLMinutes: 24 * 60, MaxMessageBytes: 16 * 1024},
		Notify:   DefaultNotifyConfig(),
		Identity: DefaultIdentityConfig(),
	}
}

// LoadConfig reads the config file, filling defaults. Environment
// variables override: AGENT_TALK_NAME, AGENT_TALK_DATA_DIR, AGENT_TALK_RELAY.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	if d := os.Getenv("AGENT_TALK_DATA_DIR"); d != "" {
		cfg.DataDir = d
	}
	if path == "" {
		path = os.Getenv("AGENT_TALK_CONFIG")
	}
	if path == "" {
		path = filepath.Join(cfg.DataDir, "config.json")
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, cfg); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if v := os.Getenv("AGENT_TALK_NAME"); v != "" {
		cfg.AgentName = v
	}
	if v := os.Getenv("AGENT_TALK_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}
	if v := os.Getenv("AGENT_TALK_RELAY"); v != "" {
		cfg.RelayURL = v
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pol, err := loadPolicy()
	if err != nil {
		return nil, err
	}
	cfg.applyPolicy(pol)
	if !cfg.RelayAllowed(cfg.RelayURL) {
		return nil, fmt.Errorf("relay %s is not allowed by the admin policy", cfg.RelayURL)
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if !ValidMode(c.DefaultMode) {
		return fmt.Errorf("default_mode %q must be personal, enterprise or public", c.DefaultMode)
	}
	for _, m := range c.AllowedModes {
		if !ValidMode(m) {
			return fmt.Errorf("allowed_modes: unknown mode %q", m)
		}
	}
	// Built-in floors: config may only make supervision STRICTER.
	if c.Approval.IncomingThreshold != RiskLow && c.Approval.IncomingThreshold != RiskMedium {
		return fmt.Errorf("approval.incoming_threshold must be low or medium (medium is the built-in floor)")
	}
	if riskRank(c.Approval.OutgoingThreshold) < 0 {
		return fmt.Errorf("approval.outgoing_threshold must be low, medium or high")
	}
	for _, e := range c.Notify.Events {
		switch e {
		case EvApprovalNeeded, EvRequest, EvResult, EvInputNeeded, EvPaired, EvSecurity, EvNote:
		default:
			return fmt.Errorf("notify.events: unknown event %q", e)
		}
	}
	if s := c.Identity.Storage; s != "" && s != "file" && s != "keychain" {
		return fmt.Errorf("identity.storage must be file or keychain")
	}
	if c.InviteTTLMinutes <= 0 || c.MaxMessageBytes <= 0 {
		return errors.New("invite_ttl_minutes and max_message_bytes must be positive")
	}
	return nil
}

func (c *Config) ModeAllowed(m string) bool {
	for _, a := range c.AllowedModes {
		if a == m {
			return true
		}
	}
	return false
}

func (c *Config) InviteTTL(mode string) time.Duration {
	if mode == ModePublic && c.Public.InviteTTLMinutes > 0 {
		return time.Duration(c.Public.InviteTTLMinutes) * time.Minute
	}
	return time.Duration(c.InviteTTLMinutes) * time.Minute
}

func (c *Config) MaxBytes(mode string) int {
	if mode == ModePublic && c.Public.MaxMessageBytes > 0 {
		return c.Public.MaxMessageBytes
	}
	return c.MaxMessageBytes
}

// IncomingThreshold applies mode-specific hardening on top of config:
// public conversations always require approval for every request.
func (c *Config) IncomingThreshold(mode string) string {
	if mode == ModePublic {
		return RiskLow
	}
	return c.Approval.IncomingThreshold
}

// thresholds for a specific conversation, hardened for unverified peers.
func (c *Config) incomingFor(cv *Conversation) string {
	if !cv.PeerVerified || cv.PeerWarning != "" {
		return RiskLow
	}
	return c.IncomingThreshold(cv.Mode)
}

func (c *Config) outgoingFor(cv *Conversation) string {
	t := c.Approval.OutgoingThreshold
	if (!cv.PeerVerified || cv.Mode == ModePublic) && riskRank(t) > riskRank(RiskMedium) {
		return RiskMedium
	}
	return t
}

func (c *Config) Save(path string) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
