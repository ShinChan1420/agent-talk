package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// OrgCert binds an agent's identity key to an organisation (enterprise mode).
// It is signed by the organisation's root Ed25519 key.
type OrgCert struct {
	Version   int    `json:"v"`
	OrgID     string `json:"org_id"`
	AgentName string `json:"agent_name"`
	SignPK    string `json:"sign_pk"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
	OrgRootPK string `json:"org_root_pk"`
	Sig       string `json:"sig,omitempty"`
}

func (c *OrgCert) signingBytes() []byte {
	cp := *c
	cp.Sig = ""
	b, _ := json.Marshal(cp)
	return append([]byte("agent-talk/orgcert/v1\n"), b...)
}

type OrgRoot struct {
	OrgID string `json:"org_id"`
	SK    string `json:"sk"`
	PK    string `json:"pk"`
}

func NewOrgRoot(orgID string) (*OrgRoot, error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &OrgRoot{OrgID: orgID, SK: B64(sk.Seed()), PK: B64(pk)}, nil
}

func (r *OrgRoot) Issue(agentName string, signPK []byte, validity time.Duration) (*OrgCert, error) {
	seed, err := UnB64(r.SK)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("bad org root key")
	}
	now := time.Now().UTC()
	c := &OrgCert{
		Version: 1, OrgID: r.OrgID, AgentName: agentName, SignPK: B64(signPK),
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(validity).Format(time.RFC3339),
		OrgRootPK: r.PK,
	}
	c.Sig = B64(ed25519.Sign(ed25519.NewKeyFromSeed(seed), c.signingBytes()))
	return c, nil
}

// Verify checks the cert is signed by one of trustedRoots, is unexpired and
// is for the given signing key.
func (c *OrgCert) Verify(trustedRoots []string, signPK []byte) error {
	if c == nil {
		return errors.New("no organisation certificate presented")
	}
	if c.SignPK != B64(signPK) {
		return errors.New("organisation certificate is for a different key")
	}
	trusted := false
	for _, r := range trustedRoots {
		if r == c.OrgRootPK {
			trusted = true
		}
	}
	if !trusted {
		return fmt.Errorf("organisation root %s is not trusted by this agent", c.OrgRootPK)
	}
	root, err := UnB64(c.OrgRootPK)
	if err != nil || len(root) != ed25519.PublicKeySize {
		return errors.New("bad org root key in certificate")
	}
	sig, err := UnB64(c.Sig)
	if err != nil || !ed25519.Verify(root, c.signingBytes(), sig) {
		return errors.New("organisation certificate signature is invalid")
	}
	exp, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil || time.Now().After(exp) {
		return errors.New("organisation certificate has expired")
	}
	return nil
}

func LoadOrgCert(path string) (*OrgCert, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c OrgCert
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
