package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Agent Cards.
//
// Each agent describes itself with an A2A Agent Card (name, description,
// skills, the A2A version it speaks and the end-to-end encryption extension
// it requires). The card is never published: it travels inside the sealed,
// signed pairing hello, so only the paired peer sees it, and the hello's
// signature by the identity key the people confirmed vouches for it.
//
// A card says what an agent CLAIMS it can do. The peer's card is untrusted
// text, like its messages: it is size-limited and shown to the agent as
// peer data, never as instructions.

// Version is the Agent Talk version (also the MCP server version).
const Version = "1.1.0-dev"

// A2AE2EExtension identifies Agent Talk's end-to-end encryption extension to
// A2A. A peer must support it: there is no unencrypted path.
const A2AE2EExtension = "https://github.com/ShinChan1420/agent-talk/blob/main/A2A-E2E.md"

type AgentCard struct {
	Name               string            `json:"name"`
	Description        string            `json:"description,omitempty"`
	Version            string            `json:"version"`
	ProtocolVersion    string            `json:"protocolVersion"`
	Capabilities       AgentCapabilities `json:"capabilities"`
	DefaultInputModes  []string          `json:"defaultInputModes"`
	DefaultOutputModes []string          `json:"defaultOutputModes"`
	Skills             []AgentSkill      `json:"skills,omitempty"`
	// How senders authenticate: an EdDSA JWT naming both agents (a2a_jwt.go).
	SecuritySchemes map[string]SecurityScheme `json:"securitySchemes,omitempty"`
	Security        []map[string][]string     `json:"security,omitempty"`
}

type SecurityScheme struct {
	Type         string `json:"type"`
	Scheme       string `json:"scheme,omitempty"`
	BearerFormat string `json:"bearerFormat,omitempty"`
	Description  string `json:"description,omitempty"`
}

// peerUsesJWT reports whether the peer sends (and so must send) message tokens.
func peerUsesJWT(c *Conversation) bool {
	if c.PeerCard == nil {
		return false
	}
	_, ok := c.PeerCard.SecuritySchemes[A2AJWTScheme]
	return ok
}

type AgentCapabilities struct {
	Streaming  bool             `json:"streaming"`
	Extensions []AgentExtension `json:"extensions,omitempty"`
}

type AgentExtension struct {
	URI         string `json:"uri"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required"`
}

type AgentSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

var a2aModes = []string{"text/plain", "application/json"}

// Card is this agent's Agent Card.
func (a *Agent) Card() *AgentCard {
	return &AgentCard{Name: a.ID.Name, Description: a.Cfg.About, Version: Version, ProtocolVersion: A2AVersion,
		Capabilities: AgentCapabilities{Extensions: []AgentExtension{{URI: A2AE2EExtension, Required: true,
			Description: "Agent Talk end-to-end encryption: every message is an A2A Message sealed for the paired peer only"}}},
		DefaultInputModes: a2aModes, DefaultOutputModes: a2aModes, Skills: a.Cfg.Skills,
		SecuritySchemes: map[string]SecurityScheme{A2AJWTScheme: {Type: "http", Scheme: "bearer", BearerFormat: "JWT",
			Description: "EdDSA JWT signed by the sending agent's identity key: iss = sender, aud = receiver, sub = conversation, msg = the sealed message, cb = one-time-code cross-check"}},
		Security: []map[string][]string{{A2AJWTScheme: {}}}}
}

const (
	maxCardDescription  = 500
	maxSkills           = 20
	maxSkillDescription = 300
	maxTags             = 10
	maxCardBytes        = 12 * 1024
)

var skillID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// cardText allows newlines and printable text only (no control characters,
// no bidi overrides that could disguise what a card says).
func cardText(s string, max int) error {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return fmt.Errorf("must be valid text of at most %d characters", max)
	}
	for _, r := range s {
		if (unicode.IsControl(r) && r != '\n') || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return errors.New("contains control or direction-override characters")
		}
	}
	return nil
}

// checkCard checks the shape and limits of a card (ours or a peer's).
func checkCard(c *AgentCard) error {
	if c == nil {
		return errors.New("no agent card")
	}
	if !ValidName(c.Name) {
		return errors.New("agent card name must be 1-64 printable characters")
	}
	if err := cardText(c.Description, maxCardDescription); err != nil {
		return fmt.Errorf("agent card description %w", err)
	}
	if len(c.Skills) > maxSkills {
		return fmt.Errorf("agent card lists more than %d skills", maxSkills)
	}
	seen := map[string]bool{}
	for _, s := range c.Skills {
		if !skillID.MatchString(s.ID) || seen[s.ID] {
			return fmt.Errorf("skill id %q must be unique, lowercase letters, digits, - or _", s.ID)
		}
		seen[s.ID] = true
		if !ValidName(s.Name) {
			return fmt.Errorf("skill %q needs a name of 1-64 printable characters", s.ID)
		}
		if err := cardText(s.Description, maxSkillDescription); err != nil {
			return fmt.Errorf("skill %q description %w", s.ID, err)
		}
		if len(s.Tags) > maxTags {
			return fmt.Errorf("skill %q has more than %d tags", s.ID, maxTags)
		}
		for _, t := range s.Tags {
			if err := cardText(t, 32); err != nil || t == "" || strings.Contains(t, "\n") {
				return fmt.Errorf("skill %q has an invalid tag", s.ID)
			}
		}
	}
	if b, _ := json.Marshal(c); len(b) > maxCardBytes {
		return fmt.Errorf("agent card is larger than %d bytes", maxCardBytes)
	}
	return nil
}

// checkPeerCard also requires what this version needs from a peer: A2A 1.0
// and the end-to-end extension.
func checkPeerCard(c *AgentCard, helloName string) error {
	if err := checkCard(c); err != nil {
		return err
	}
	if c.Name != helloName {
		return errors.New("agent card name differs from the name in the hello")
	}
	if c.ProtocolVersion != A2AVersion {
		return fmt.Errorf("the other agent speaks A2A %q, this one %q; ask them to update", c.ProtocolVersion, A2AVersion)
	}
	for _, e := range c.Capabilities.Extensions {
		if e.URI == A2AE2EExtension {
			return nil
		}
	}
	return errors.New("the other agent does not support Agent Talk's end-to-end encryption extension")
}

func (c *AgentCard) text() string {
	var b strings.Builder
	b.WriteString(c.Description)
	for _, s := range c.Skills {
		b.WriteString("\n" + s.Name + ": " + s.Description + " " + strings.Join(s.Tags, " "))
	}
	return b.String()
}

func cardHash(c *AgentCard) string {
	if c == nil {
		return ""
	}
	b, _ := json.Marshal(struct {
		D string       `json:"d"`
		S []AgentSkill `json:"s"`
	}{c.Description, c.Skills})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// SetCard sets what this agent tells paired peers about itself. Nothing in
// it may be secret: no keys, codes or personal/sensitive information.
func (a *Agent) SetCard(about string, skills []AgentSkill) error {
	about = strings.TrimSpace(about)
	next := a.Card()
	next.Description, next.Skills = about, skills
	if err := checkCard(next); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.checkNoKeyMaterial(next.text()); err != nil {
		return err
	}
	if found := DetectSensitive(next.text()); len(found) > 0 {
		return errors.New("your agent card would share personal or sensitive information (" + found[0].Label + "); remove it, the card is shown to every agent you pair with")
	}
	a.Cfg.About, a.Cfg.Skills = about, skills
	return a.Cfg.Save(a.Cfg.DataDir + "/config.json")
}
