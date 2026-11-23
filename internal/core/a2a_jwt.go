package core

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A2A message tokens.
//
// Every A2A SendMessage carries "Authorization: Bearer <JWT>": an EdDSA JWT
// signed with the sending agent's Ed25519 identity key that names both
// agents. The relay checks it before storing the message and keeps it with
// the message; the receiving agent checks it again when it reads the message.
//
//	header:  {"alg":"EdDSA","typ":"JWT","kid":<sender fingerprint>}
//	payload: {"iss": sender fingerprint, "aud": receiver fingerprint,
//	          "sub": conversation (contextId), "iat", "exp", "jti",
//	          "msg": base64url SHA-256 of the sealed message's signed bytes}
//
// "msg" ties the token to one sealed message (room, sender, seq, nonce,
// ciphertext), so it cannot be reused for another.
//
// "cb" is the one-time-code cross-check: an HMAC of the same message with a
// key derived from the conversation's one-time code. The relay sees it but
// cannot make one (it never had the code); the receiver checks it on every
// message, so each message shows it came from whoever paired with the code.

// A2AJWTScheme is the Agent Card security scheme name for these tokens.
const A2AJWTScheme = "agentTalkJWT"

// A2ATokenTTL is how long a token is accepted by the relay after issue.
var A2ATokenTTL = 2 * time.Minute

const tokenSkew = 60 * time.Second

type A2AClaims struct {
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	Sub string `json:"sub"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Jti string `json:"jti"`
	Msg string `json:"msg"`
	CB  string `json:"cb,omitempty"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

func sealedDigest(room, senderB64 string, m *MessagePost) string {
	h := sha256.Sum256(MessageSigBytes(room, senderB64, m.Seq, m.Nonce, m.CT))
	return B64(h[:])
}

// MakeA2AToken signs a token for sealed message m from sk to the agent with
// signing key receiverB64 (base64) in conversation room.
func MakeA2AToken(sk ed25519.PrivateKey, receiverB64, room string, m *MessagePost, codeKey []byte) string {
	pk := sk.Public().(ed25519.PublicKey)
	rpk, _ := UnB64(receiverB64)
	now := time.Now()
	h, _ := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: Fingerprint(pk)})
	cl := A2AClaims{Iss: Fingerprint(pk), Aud: Fingerprint(rpk), Sub: room, Iat: now.Unix(),
		Exp: now.Add(A2ATokenTTL).Unix(), Jti: B64(RandomBytes(12)), Msg: sealedDigest(room, B64(pk), m)}
	if len(codeKey) > 0 {
		cl.CB = codeBinding(codeKey, cl.Msg)
	}
	c, _ := json.Marshal(cl)
	input := B64(h) + "." + B64(c)
	return input + "." + B64(ed25519.Sign(sk, []byte(input)))
}

// codeCheckKey derives the cross-check key from the one-time code's pair key.
func codeCheckKey(pairKey []byte) []byte {
	return HKDF(pairKey, []byte("agent-talk"), "agent-talk/code-check/v1", 32)
}

func codeBinding(codeKey []byte, msgDigest string) string {
	m := hmac.New(sha256.New, codeKey)
	m.Write([]byte("agent-talk/code-check/v1|" + msgDigest))
	return B64(m.Sum(nil))
}

// CheckCodeBinding verifies a token's one-time-code cross-check.
func CheckCodeBinding(tok string, codeKey []byte) error {
	c, err := PeekA2AToken(tok)
	if err != nil {
		return err
	}
	if c.CB == "" || subtle.ConstantTimeCompare([]byte(c.CB), []byte(codeBinding(codeKey, c.Msg))) != 1 {
		return errors.New("message does not match this conversation's one-time code")
	}
	return nil
}

// PeekA2AToken reads the claims without checking anything, to find out who
// claims to have sent it. Always follow with VerifyA2AToken.
func PeekA2AToken(tok string) (*A2AClaims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("token is not a JWT")
	}
	raw, err := UnB64(parts[1])
	var c A2AClaims
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return nil, errors.New("token payload is malformed")
	}
	return &c, nil
}

// VerifyA2AToken checks a token: EdDSA only, signed by senderPK, naming
// sender and receiver, for this conversation and exactly this sealed message.
// checkTime is false for the receiver: a message may wait at the relay
// longer than a token lives.
func VerifyA2AToken(tok string, senderPK ed25519.PublicKey, receiverPK []byte, room string, m *MessagePost, checkTime bool, now time.Time) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return errors.New("token is not a JWT")
	}
	hraw, err1 := UnB64(parts[0])
	sig, err2 := UnB64(parts[2])
	var h jwtHeader
	if errors.Join(err1, err2) != nil || json.Unmarshal(hraw, &h) != nil || h.Alg != "EdDSA" || h.Typ != "JWT" {
		return errors.New("token must be an EdDSA JWT")
	}
	if len(senderPK) != ed25519.PublicKeySize || !ed25519.Verify(senderPK, []byte(parts[0]+"."+parts[1]), sig) {
		return errors.New("token signature is not the sender's")
	}
	c, err := PeekA2AToken(tok)
	if err != nil {
		return err
	}
	same := func(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	switch {
	case !same(c.Iss, Fingerprint(senderPK)) || !same(h.Kid, c.Iss):
		return errors.New("token issuer is not the sender")
	case !same(c.Aud, Fingerprint(receiverPK)):
		return errors.New("token is meant for a different agent")
	case c.Sub != room:
		return errors.New("token is for a different conversation")
	case !same(c.Msg, sealedDigest(room, B64(senderPK), m)):
		return errors.New("token is for a different message")
	case c.Jti == "":
		return errors.New("token has no id")
	}
	if checkTime {
		if c.Iat > now.Add(tokenSkew).Unix() || c.Exp < now.Add(-tokenSkew).Unix() || c.Exp-c.Iat > int64((A2ATokenTTL+tokenSkew)/time.Second) {
			return fmt.Errorf("token is expired or not yet valid")
		}
	}
	return nil
}
