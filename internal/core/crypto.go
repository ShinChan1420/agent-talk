// Package core implements Agent Talk's identities, pairing protocol, message
// encryption, supervision policy and local transcripts.
//
// Cryptography (all from the Go standard library and golang.org/x/crypto):
//   - Identity:     Ed25519 signing key + X25519 key-agreement key per agent.
//   - Pairing:      the invite code carries a 128-bit secret and the host's
//     identity fingerprint. Hellos are sealed with a key derived from the
//     secret, signed with each side's identity key, and bound to each other.
//   - Session:      root = HKDF(DH(s,s) || DH(e,e) || DH(s_h,e_j) || DH(e_h,s_j) || PSK),
//     where PSK is derived from the one-time code's pair key (as in Noise or
//     WireGuard pre-shared keys). Reading a conversation takes the X25519
//     secrets AND the code, which only the two people exchanged; every
//     conversation has a new code, so a new PSK. Ephemeral keys and the pair
//     key are wiped after pairing (forward secrecy for the session against
//     later theft of identity keys).
//   - Messages:     one symmetric hash-ratchet chain per direction; every
//     message gets a fresh key that is deleted after use. AES-256-GCM
//     AEAD with associated data binding room, sender and sequence number,
//     plus an Ed25519 signature over the whole envelope.
package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var b64 = base64.RawURLEncoding

func B64(b []byte) string { return b64.EncodeToString(b) }

func UnB64(s string) ([]byte, error) { return b64.DecodeString(s) }

func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}

// Wipe overwrites a secret in memory (best effort; Go may have copies).
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ---------- identity ----------

type Identity struct {
	Name    string             `json:"name"`
	SignSK  ed25519.PrivateKey `json:"-"`
	SignPK  ed25519.PublicKey  `json:"-"`
	DHSK    *ecdh.PrivateKey   `json:"-"`
	DHPK    *ecdh.PublicKey    `json:"-"`
	Created string             `json:"created"`
	// RecordsKey protects local state and records. Identity rotation makes a
	// new one; the old ones are kept in RetiredRecordsKeys only to read
	// records written before the rotation.
	RecordsKey         []byte   `json:"-"`
	RetiredRecordsKeys [][]byte `json:"-"`
	// ResealFrom is set between a rotation and the moment every state file
	// has been re-sealed under the new key (finished on the next start if the
	// process stopped half way).
	ResealFrom []byte `json:"-"`
}

func NewIdentity(name string) (*Identity, error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{Name: name, SignSK: sk, SignPK: pk, DHSK: dh, DHPK: dh.PublicKey(), RecordsKey: RandomBytes(32)}, nil
}

// Fingerprint is a stable, human-comparable identifier for a signing key.
func Fingerprint(signPK []byte) string {
	h := sha256.Sum256(append([]byte("agent-talk/fp/v1"), signPK...))
	return strings.ToUpper(hex.EncodeToString(h[:10]))
}

func FormatFingerprint(fp string) string {
	var parts []string
	for i := 0; i < len(fp); i += 4 {
		end := i + 4
		if end > len(fp) {
			end = len(fp)
		}
		parts = append(parts, fp[i:end])
	}
	return strings.Join(parts, " ")
}

// SafetyNumber is the same on both ends; humans can compare it out of band
// (phone, Slack, in person) to rule out a man-in-the-middle.
func SafetyNumber(a, b []byte) string {
	x, y := a, b
	if string(x) > string(y) {
		x, y = y, x
	}
	h := sha256.New()
	h.Write([]byte("agent-talk/safety/v1"))
	h.Write(x)
	h.Write(y)
	sum := h.Sum(nil)
	var groups []string
	for i := 0; i < 12; i += 2 {
		n := (int(sum[i])<<8 | int(sum[i+1])) % 100000
		groups = append(groups, fmt.Sprintf("%05d", n))
	}
	return strings.Join(groups, " ")
}

// ---------- KDF / AEAD ----------

func HKDF(secret, salt []byte, info string, n int) []byte {
	out, err := hkdf.Key(sha256.New, secret, salt, info, n)
	if err != nil {
		panic(err)
	}
	return out
}

func DH(sk *ecdh.PrivateKey, pk *ecdh.PublicKey) ([]byte, error) {
	s, err := sk.ECDH(pk)
	if err != nil {
		return nil, err
	}
	var zero [32]byte
	if hmac.Equal(s, zero[:]) {
		return nil, errors.New("low-order public key")
	}
	return s, nil
}

// Seal encrypts with AES-256-GCM (256-bit key, 96-bit random nonce, 128-bit
// tag). Every message uses a fresh ratchet key, so nonce reuse under one key
// cannot happen in practice.
func Seal(key, plaintext, aad []byte) (nonce, ct []byte, err error) {
	g, err := gcm(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = RandomBytes(g.NonceSize())
	return nonce, g.Seal(nil, nonce, plaintext, aad), nil
}

func Open(key, nonce, ct, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != g.NonceSize() {
		return nil, errors.New("bad nonce")
	}
	pt, err := g.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("decryption failed: message was tampered with or not meant for this agent")
	}
	return pt, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256 needs a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ---------- symmetric ratchet ----------

func hmacSHA(key []byte, b byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{b})
	return m.Sum(nil)
}

// ChainStep returns (messageKey, nextChainKey).
func ChainStep(ck []byte) ([]byte, []byte) {
	return hmacSHA(ck, 0x01), hmacSHA(ck, 0x02)
}

// ---------- sealed box (for enterprise audit escrow) ----------

// SealTo encrypts to an X25519 public key with an ephemeral sender key.
func SealTo(recipient *ecdh.PublicKey, plaintext []byte) (string, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := DH(eph, recipient)
	if err != nil {
		return "", err
	}
	epk := eph.PublicKey().Bytes()
	key := HKDF(shared, append(append([]byte{}, epk...), recipient.Bytes()...), "agent-talk/audit/v1", 32)
	nonce, ct, err := Seal(key, plaintext, epk)
	if err != nil {
		return "", err
	}
	return B64(epk) + "." + B64(nonce) + "." + B64(ct), nil
}

func OpenSealed(sk *ecdh.PrivateKey, box string) ([]byte, error) {
	parts := strings.Split(box, ".")
	if len(parts) != 3 {
		return nil, errors.New("bad sealed box")
	}
	epk, err1 := UnB64(parts[0])
	nonce, err2 := UnB64(parts[1])
	ct, err3 := UnB64(parts[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(epk)
	if err != nil {
		return nil, err
	}
	shared, err := DH(sk, pub)
	if err != nil {
		return nil, err
	}
	key := HKDF(shared, append(append([]byte{}, epk...), sk.PublicKey().Bytes()...), "agent-talk/audit/v1", 32)
	return Open(key, nonce, ct, epk)
}
