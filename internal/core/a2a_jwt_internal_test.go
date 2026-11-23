package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestA2ATokenRules(t *testing.T) {
	_, alice, _ := ed25519.GenerateKey(rand.Reader)
	_, bob, _ := ed25519.GenerateKey(rand.Reader)
	_, mallory, _ := ed25519.GenerateKey(rand.Reader)
	apk, bpk := alice.Public().(ed25519.PublicKey), bob.Public().(ed25519.PublicKey)
	m := &MessagePost{Seq: 3, Nonce: "bm9uY2U", CT: "Y2lwaGVy", Sig: "x"}
	code := RandomBytes(32)
	tok := MakeA2AToken(alice, B64(bpk), "room", m, code)
	now := time.Now()
	if err := VerifyA2AToken(tok, apk, bpk, "room", m, true, now); err != nil {
		t.Fatalf("valid token refused: %v", err)
	}
	c, _ := PeekA2AToken(tok)
	if c.Iss != Fingerprint(apk) || c.Aud != Fingerprint(bpk) || c.Sub != "room" || c.Jti == "" || c.CB == "" {
		t.Fatalf("claims: %+v", c)
	}
	other := &MessagePost{Seq: 4, Nonce: m.Nonce, CT: m.CT}
	forgedHeader := B64([]byte(`{"alg":"none","typ":"JWT","kid":"`+c.Iss+`"}`)) + tok[strings.Index(tok, "."):]
	bad := map[string]error{
		"meant for someone else": VerifyA2AToken(tok, apk, mallory.Public().(ed25519.PublicKey), "room", m, true, now),
		"other conversation":     VerifyA2AToken(tok, apk, bpk, "room2", m, true, now),
		"other message":          VerifyA2AToken(tok, apk, bpk, "room", other, true, now),
		"expired":                VerifyA2AToken(tok, apk, bpk, "room", m, true, now.Add(10*time.Minute)),
		"signed by someone else": VerifyA2AToken(MakeA2AToken(mallory, B64(bpk), "room", m, nil), apk, bpk, "room", m, true, now),
		"alg none":               VerifyA2AToken(forgedHeader, apk, bpk, "room", m, true, now),
		"not a JWT":              VerifyA2AToken("abc", apk, bpk, "room", m, true, now),
	}
	for name, err := range bad {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The receiver does not check expiry: messages wait at the relay.
	if err := VerifyA2AToken(tok, apk, bpk, "room", m, false, now.Add(time.Hour)); err != nil {
		t.Fatalf("receiver refused an old but valid token: %v", err)
	}
	// One-time-code cross-check.
	if CheckCodeBinding(tok, code) != nil {
		t.Fatal("cross-check with the right code failed")
	}
	if CheckCodeBinding(tok, RandomBytes(32)) == nil || CheckCodeBinding(MakeA2AToken(alice, B64(bpk), "room", m, nil), code) == nil {
		t.Fatal("cross-check passed without the code")
	}
	// Changing any claim breaks the signature.
	parts := strings.Split(tok, ".")
	var cl map[string]any
	raw, _ := UnB64(parts[1])
	json.Unmarshal(raw, &cl)
	cl["aud"] = Fingerprint(mallory.Public().(ed25519.PublicKey))
	nb, _ := json.Marshal(cl)
	if VerifyA2AToken(parts[0]+"."+B64(nb)+"."+parts[2], apk, mallory.Public().(ed25519.PublicKey), "room", m, true, now) == nil {
		t.Fatal("edited claims accepted")
	}
}
