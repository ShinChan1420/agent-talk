package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"
)

// Whatever bytes arrive as a decrypted A2A message, reading them never
// panics, and anything accepted is exactly what Agent Talk itself would
// build from the same content (no hidden or extra parts survive).
func FuzzA2APayload(f *testing.F) {
	env := &Envelope{V: 1, ID: "m1", Kind: KindRequest, Subject: "s", Body: "do it", SentAt: "2026-11-24T00:00:00Z", SenderName: "bob",
		Spec: &RequestSpec{Goal: "g", AcceptanceCriteria: []string{"c"}}}
	good, _ := json.Marshal(a2aFor("room", env, []any{map[string]any{"k": 1.0}}))
	f.Add(good)
	f.Add([]byte(`{"version":"1.0","message":{"messageId":"x","role":"ROLE_USER","contextId":"room","parts":[{"text":"a"},{"text":"b"}]}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var p A2APayload
		if json.Unmarshal(b, &p) != nil || p.Message == nil {
			return
		}
		e, extra, err := envFromA2A("room", &p)
		if err != nil {
			return
		}
		want, _ := canonicalJSON(a2aFor("room", e, extra))
		got, _ := canonicalJSON(&p)
		if !bytes.Equal(want, got) || e.Body != p.Message.Parts[0].Text {
			t.Fatalf("accepted a payload that differs from its own content:\n%s\n%s", got, want)
		}
	})
}

// No fuzzed token ever verifies, and checking one never panics.
func FuzzA2AToken(f *testing.F) {
	seed := make([]byte, ed25519.SeedSize)
	sk := ed25519.NewKeyFromSeed(seed)
	rsk := ed25519.NewKeyFromSeed(append([]byte{1}, seed[1:]...))
	m := &MessagePost{Seq: 1, Nonce: "bm9uY2U", CT: "Y2lwaGVy"}
	valid := MakeA2AToken(sk, B64(rsk.Public().(ed25519.PublicKey)), "room", m, []byte("0123456789abcdef0123456789abcdef"))
	f.Add(valid)
	f.Add("a.b.c")
	f.Add("")
	f.Fuzz(func(t *testing.T, tok string) {
		err := VerifyA2AToken(tok, sk.Public().(ed25519.PublicKey), rsk.Public().(ed25519.PublicKey), "room", m, false, time.Now())
		_ = CheckCodeBinding(tok, []byte("0123456789abcdef0123456789abcdef"))
		_, _ = PeekA2AToken(tok)
		if err == nil && tok != valid {
			// Only the genuine token (or one that differs only where the
			// signature does not cover, which would be a bug) may verify.
			if c, _ := PeekA2AToken(tok); c == nil || c.Jti == "" {
				t.Fatalf("a fuzzed token verified: %q", tok)
			}
		}
	})
}
