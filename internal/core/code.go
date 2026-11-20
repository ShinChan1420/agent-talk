package core

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
)

// Conversation scopes.
const (
	ModePersonal   = "personal"
	ModeEnterprise = "enterprise"
	ModePublic     = "public"
)

func ValidMode(m string) bool {
	return m == ModePersonal || m == ModeEnterprise || m == ModePublic
}

var modeLetter = map[string]string{ModePersonal: "P", ModeEnterprise: "E", ModePublic: "U"}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// InviteCode is what the host hands to the other agent (via its human).
//
//	AL1-<mode>-XXXXX-XXXXX-...[@relay-url]
//
// It contains: an 8-byte invite id (routing), a 16-byte secret (never sent
// to the relay), the host's 10-byte identity fingerprint (so the joiner can
// detect a fake host) and a 2-byte checksum for typos.
type InviteCode struct {
	Mode     string
	InviteID []byte // 8
	Secret   []byte // 16
	HostFP   []byte // 10
	RelayURL string // optional
}

func (c *InviteCode) String() string {
	raw := append(append(append([]byte{}, c.InviteID...), c.Secret...), c.HostFP...)
	sum := sha256.Sum256(raw)
	raw = append(raw, sum[:2]...)
	enc := b32.EncodeToString(raw)
	var groups []string
	for i := 0; i < len(enc); i += 5 {
		end := min(i+5, len(enc))
		groups = append(groups, enc[i:end])
	}
	s := "AL1-" + modeLetter[c.Mode] + "-" + strings.Join(groups, "-")
	if c.RelayURL != "" {
		s += "@" + c.RelayURL
	}
	return s
}

func ParseInviteCode(s string) (*InviteCode, error) {
	s = strings.TrimSpace(s)
	c := &InviteCode{}
	if i := strings.Index(s, "@"); i >= 0 {
		c.RelayURL = s[i+1:]
		s = s[:i]
	}
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	parts := strings.SplitN(s, "-", 3)
	if len(parts) != 3 || parts[0] != "AL1" {
		return nil, errors.New("not an Agent Talk v1 invite code")
	}
	for m, l := range modeLetter {
		if l == parts[1] {
			c.Mode = m
		}
	}
	if c.Mode == "" {
		return nil, fmt.Errorf("unknown conversation mode %q in code", parts[1])
	}
	raw, err := b32.DecodeString(strings.ReplaceAll(parts[2], "-", ""))
	if err != nil || len(raw) != 36 {
		return nil, errors.New("invite code is malformed (check for typos)")
	}
	sum := sha256.Sum256(raw[:34])
	if subtle.ConstantTimeCompare(sum[:2], raw[34:]) != 1 {
		return nil, errors.New("invite code checksum mismatch (check for typos)")
	}
	c.InviteID, c.Secret, c.HostFP = raw[:8], raw[8:24], raw[24:34]
	return c, nil
}

// Keys derived from the invite secret. The relay only ever learns
// JoinTokenHash, so it can gate joins without being able to join itself.
func (c *InviteCode) PairKey() []byte {
	return HKDF(c.Secret, c.InviteID, "agent-talk/pair/v1", 32)
}

func (c *InviteCode) JoinToken() []byte {
	return HKDF(c.Secret, c.InviteID, "agent-talk/join-token/v1", 32)
}

func JoinTokenHash(tok []byte) string {
	h := sha256.Sum256(tok)
	return B64(h[:])
}

func (c *InviteCode) InviteIDString() string { return B64(c.InviteID) }
