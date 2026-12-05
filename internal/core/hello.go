package core

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Hello struct {
	V               int    `json:"v"`
	Role            string `json:"role"`
	Name            string `json:"name"`
	SignPK          string `json:"sign_pk"`
	DHPK            string `json:"dh_pk"`
	EphPK           string `json:"eph_pk"`
	Mode            string `json:"mode"`
	InviteID        string `json:"invite_id"`
	RoomID          string `json:"room_id"`
	JoinerHelloHash string `json:"joiner_hello_hash,omitempty"`
	// KDF is the session key schedule. 2 = the four DH values plus a key
	// derived from the one-time code's pair key. Required: an older peer
	// would derive different keys and every message would fail.
	KDF  int      `json:"kdf,omitempty"`
	Cert *OrgCert `json:"cert,omitempty"`
	// Card is the agent's A2A Agent Card, covered by the hello signature.
	Card *AgentCard `json:"card,omitempty"`
	Time int64      `json:"time"`
	Sig  string     `json:"sig,omitempty"`
}

func helloSigBytes(h Hello) []byte {
	h.Sig = ""
	b, _ := json.Marshal(h)
	return append([]byte("agent-talk/hello/v1\n"), b...)
}

func helloAAD(invite, room, role string) []byte {
	return []byte("agent-talk/hello/v1|" + invite + "|" + room + "|" + role)
}

func (a *Agent) makeHello(role, mode, invite, room string, eph *ecdh.PrivateKey, joinerHash string, withCert bool) ([]byte, error) {
	h := Hello{V: 1, Role: role, Name: a.ID.Name, SignPK: B64(a.ID.SignPK), DHPK: B64(a.ID.DHPK.Bytes()),
		EphPK: B64(eph.PublicKey().Bytes()), Mode: mode, InviteID: invite, RoomID: room,
		JoinerHelloHash: joinerHash, KDF: SessionKDF, Card: a.Card(), Time: time.Now().Unix()}
	if withCert {
		h.Cert = a.Cert
	}
	h.Sig = B64(ed25519.Sign(a.ID.SignSK, helloSigBytes(h)))
	return json.Marshal(h)
}

func sealHello(key, plain []byte, invite, room, role string) (string, error) {
	nonce, ct, err := Seal(key, plain, helloAAD(invite, room, role))
	if err != nil {
		return "", err
	}
	return B64(nonce) + "." + B64(ct), nil
}

func openHello(key []byte, sealed, invite, room, role string) ([]byte, *Hello, error) {
	n, c, ok := strings.Cut(sealed, ".")
	if !ok {
		return nil, nil, errors.New("malformed hello")
	}
	nonce, err1 := UnB64(n)
	ct, err2 := UnB64(c)
	if errors.Join(err1, err2) != nil {
		return nil, nil, errors.New("malformed hello")
	}
	plain, err := Open(key, nonce, ct, helloAAD(invite, room, role))
	if err != nil {
		return nil, nil, errors.New("hello could not be decrypted with this invite code")
	}
	var h Hello
	if err := json.Unmarshal(plain, &h); err != nil {
		return nil, nil, err
	}
	pk, err := UnB64(h.SignPK)
	sig, err2 := UnB64(h.Sig)
	if errors.Join(err, err2) != nil || len(pk) != ed25519.PublicKeySize || !ed25519.Verify(pk, helloSigBytes(h), sig) {
		return nil, nil, errors.New("hello signature is invalid")
	}
	if h.V != 1 || h.Role != role || h.InviteID != invite || h.RoomID != room {
		return nil, nil, errors.New("hello does not belong to this invite/room")
	}
	// The peer's name ends up in dialogs, notifications and records, so it
	// gets the same rules as our own name.
	if !ValidName(h.Name) {
		return nil, nil, errors.New("hello has an invalid name (must be 1-64 printable characters on one line)")
	}
	if isPlaceholderName(h.Name) {
		return nil, nil, errors.New("the other agent did not say who it is (no name); ask them to set their name and pair again")
	}
	if h.KDF != SessionKDF {
		return nil, nil, errors.New("the other agent runs an older version of Agent Talk that does not bind the conversation to the one-time code; ask them to update, then pair again")
	}
	if h.Card == nil {
		return nil, nil, errors.New("the other agent runs an older version of Agent Talk without A2A Agent Cards; ask them to update, then pair again")
	}
	if err := checkPeerCard(h.Card, h.Name); err != nil {
		return nil, nil, errors.New("the other agent's Agent Card is not acceptable: " + err.Error())
	}
	return plain, &h, nil
}

func parseX(s string) (*ecdh.PublicKey, error) {
	b, err := UnB64(s)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(b)
}

func sha(b ...[]byte) []byte {
	h := sha256.New()
	for _, x := range b {
		h.Write(x)
	}
	return h.Sum(nil)
}

// SessionKDF is the session key schedule this version speaks (see Hello.KDF).
const SessionKDF = 2

// sessionPSK is the pre-shared key both sides mix into the session: derived
// from the pair key, which only the two people who exchanged the one-time
// code can compute. The relay never sees it.
func sessionPSK(pairKey []byte) []byte {
	return HKDF(pairKey, []byte("agent-talk"), "agent-talk/session-psk/v1", 32)
}

// deriveSession computes the chain keys from the four DH values (fed in the
// same host-perspective order on both sides) AND the pair key of the
// one-time code, so reading the conversation takes both the X25519 secrets
// and the code.
func (a *Agent) deriveSession(c *Conversation, eph *ecdh.PrivateKey, peer *Hello, plainJ, plainH, pairKey []byte) error {
	if len(pairKey) != 32 {
		return errors.New("missing pair key: the conversation must be bound to the one-time code")
	}
	peerS, err1 := parseX(peer.DHPK)
	peerE, err2 := parseX(peer.EphPK)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	var parts [4][]byte
	var err error
	dh := func(i int, sk *ecdh.PrivateKey, pk *ecdh.PublicKey) {
		if err == nil {
			parts[i], err = DH(sk, pk)
		}
	}
	if c.Role == "host" {
		dh(0, a.ID.DHSK, peerS)
		dh(1, eph, peerE)
		dh(2, a.ID.DHSK, peerE)
		dh(3, eph, peerS)
	} else {
		dh(0, a.ID.DHSK, peerS)
		dh(1, eph, peerE)
		dh(2, eph, peerS)
		dh(3, a.ID.DHSK, peerE)
	}
	if err != nil {
		return err
	}
	c.CodeKey = B64(codeCheckKey(pairKey))
	psk := sessionPSK(pairKey)
	ikm := append(append(append(append(append([]byte{}, parts[0]...), parts[1]...), parts[2]...), parts[3]...), psk...)
	Wipe(psk)
	th := sha(plainJ, plainH)
	root := HKDF(ikm, th, "agent-talk/root/v2|"+c.RoomID, 32)
	h2j := HKDF(root, th, "agent-talk/chain/h2j", 32)
	j2h := HKDF(root, th, "agent-talk/chain/j2h", 32)
	if c.Role == "host" {
		c.SendCK, c.RecvCK = B64(h2j), B64(j2h)
	} else {
		c.SendCK, c.RecvCK = B64(j2h), B64(h2j)
	}
	for _, p := range parts {
		Wipe(p)
	}
	Wipe(ikm)
	Wipe(root)
	c.PeerName, c.PeerSignPK, c.PeerDHPK = peer.Name, peer.SignPK, peer.DHPK
	c.PeerCert = peer.Cert
	c.PeerCard, c.A2AWire = peer.Card, peer.Card != nil
	pk, _ := UnB64(peer.SignPK)
	c.SafetyNumber = SafetyNumber(a.ID.SignPK, pk)
	c.Status = StatusAwaitingConfirmation // no messages until BOTH humans confirm
	c.PeerVerified = false
	return nil
}

func (a *Agent) checkPeerCert(mode string, h *Hello) error {
	if mode != ModeEnterprise {
		return nil
	}
	pk, _ := UnB64(h.SignPK)
	if err := h.Cert.Verify(a.Cfg.Enterprise.TrustedOrgRoots, pk); err != nil {
		return fmt.Errorf("enterprise identity check failed: %w", err)
	}
	if a.Cfg.Enterprise.OrgID != "" && h.Cert.OrgID != a.Cfg.Enterprise.OrgID {
		return fmt.Errorf("peer belongs to organisation %q, expected %q", h.Cert.OrgID, a.Cfg.Enterprise.OrgID)
	}
	return nil
}

func (a *Agent) checkModeReady(mode string) error {
	if !ValidMode(mode) {
		return fmt.Errorf("mode must be personal, enterprise or public")
	}
	if !a.Cfg.ModeAllowed(mode) {
		return fmt.Errorf("%s conversations are disabled in this agent's config (allowed_modes)", mode)
	}
	if mode == ModeEnterprise {
		if a.Cert == nil {
			return errors.New("enterprise mode needs enterprise.cert_file (issue one with `agent-talk org issue`)")
		}
		if len(a.Cfg.Enterprise.TrustedOrgRoots) == 0 {
			return errors.New("enterprise mode needs enterprise.trusted_org_roots")
		}
		if a.Cfg.Enterprise.RequireAudit && a.auditPK == nil {
			return errors.New("enterprise.require_audit is on but no audit_public_key is configured")
		}
	}
	return nil
}

// SignWith signs a hello (exported for tests and tooling).
func (h *Hello) SignWith(sk ed25519.PrivateKey) {
	h.Sig = B64(ed25519.Sign(sk, helloSigBytes(*h)))
}

func helloTime(plain []byte) int64 {
	var h Hello
	_ = json.Unmarshal(plain, &h)
	return h.Time
}
