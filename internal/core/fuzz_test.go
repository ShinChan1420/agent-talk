package core_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

func FuzzParseInviteCode(f *testing.F) {
	c := &core.InviteCode{Mode: core.ModePersonal, InviteID: make([]byte, 8), Secret: make([]byte, 16), HostFP: make([]byte, 10)}
	f.Add(c.String())
	f.Add("AL1-U-AAAAA-BBBBB@https://x")
	f.Add("al1-e-----")
	f.Fuzz(func(t *testing.T, s string) {
		code, err := core.ParseInviteCode(s)
		if err != nil {
			return
		}
		// Anything accepted must round-trip exactly.
		again, err := core.ParseInviteCode(code.String())
		if err != nil || again.String() != code.String() {
			t.Fatalf("round trip failed for %q", s)
		}
	})
}

func FuzzRedact(f *testing.F) {
	for _, s := range []string{"password: hunter2", "mail me a@b.co", "4111 1111 1111 1111", "-----BEGIN RSA PRIVATE KEY-----\nx", "plain text", "DOB: 1/2/1990"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r := core.Redact(s)
		// Redaction is stable and leaves nothing detectable behind.
		if core.Redact(r) != r {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, r, core.Redact(r))
		}
		if f := core.DetectSensitive(r); len(f) > 0 {
			t.Fatalf("still sensitive after redaction: %q -> %q (%v)", s, r, f)
		}
	})
}

func FuzzVerifyRequest(f *testing.F) {
	f.Add("Agent Talk key=AAAA,ts=1,sig=BBBB", []byte("body"))
	f.Add("Agent Talk ,,,===", []byte(nil))
	f.Fuzz(func(t *testing.T, header string, body []byte) {
		req, _ := http.NewRequest("POST", "http://x/v1/invites", nil)
		req.Header.Set("Authorization", header)
		if _, err := core.VerifyRequest(req, body); err == nil {
			t.Fatalf("forged header accepted: %q", header)
		}
	})
}

func FuzzOpenSealed(f *testing.F) {
	sk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	box, _ := core.SealTo(sk.PublicKey(), []byte("record"))
	f.Add(box)
	f.Add("a.b.c")
	f.Fuzz(func(t *testing.T, s string) {
		pt, err := core.OpenSealed(sk, s)
		if err == nil && s != box && string(pt) == "record" {
			// only the genuine box (or an encoding-equivalent one) may open
			if !strings.HasPrefix(s, strings.Split(box, ".")[0]) {
				t.Fatalf("forged box opened")
			}
		}
	})
}

func FuzzRecordFile(f *testing.F) {
	f.Add([]byte(`{"v":1,"i":0,"n":"AAAA","c":"BBBB"}`))
	f.Add([]byte("garbage\n\n{}"))
	f.Fuzz(func(t *testing.T, content []byte) {
		dir := t.TempDir()
		st := &core.Store{Dir: dir, RecordsDir: dir, MacKey: make([]byte, 32)}
		st.Init()
		os.WriteFile(filepath.Join(dir, "room.agent-talk"), content, 0o600)
		if _, err := st.VerifyTranscriptFile("room"); err == nil && len(strings.TrimSpace(string(content))) > 0 {
			t.Fatalf("random record content verified: %q", content)
		}
	})
}

// A correctly paired but malicious peer sends malformed envelopes through
// the real encryption path. The receiver must never crash, and anything
// out of protocol must close the conversation.
func TestMaliciousPeerEnvelopes(t *testing.T) {
	bodies := map[string]string{
		"not json":            `this is not json`,
		"wrong version":       `{"v":2,"id":"x1","kind":"note","body":"hi"}`,
		"unknown kind":        `{"v":1,"id":"x2","kind":"execute","body":"rm -rf /"}`,
		"missing id":          `{"v":1,"kind":"note","body":"hi"}`,
		"spec on a note":      `{"v":1,"id":"x3","kind":"note","body":"hi","spec":{"acceptance_criteria":["a"]}}`,
		"report on a request": `{"v":1,"id":"x4","kind":"request","body":"hi","report":{"status":"done"}}`,
		"bad report status":   `{"v":1,"id":"x5","kind":"result","body":"hi","report":{"status":"hacked"}}`,
		"forged confirmation": `{"v":1,"id":"x6","kind":"identity_confirmation","body":"{\"safety_number\":\"00000 00000 00000 00000 00000 00000\"}"}`,
		"huge array":          `{"v":1,"id":"x7","kind":"request","body":"hi","spec":{"acceptance_criteria":[` + strings.Repeat(`"a",`, 500) + `"a"]}}`,
		"null bytes":          "{\"v\":1,\"id\":\"x8\",\"kind\":\"note\",\"body\":\"\\u0000\\u0000\"}",
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			alice, mallory := e.agent("alice"), e.agent("mallory")
			room, _ := pair(t, alice, mallory, core.ModePersonal)
			if err := mallory.SendRawEnvelope(ctx, room, []byte(body)); err != nil {
				t.Fatal(err)
			}
			res := must(alice.Check(ctx, room, 2*time.Second))
			_, closed := alice.Store.Quarantined(room)
			if name == "null bytes" {
				if closed || len(res.Messages) != 1 {
					t.Fatalf("valid (if odd) message rejected: %+v", res)
				}
				return
			}
			if !closed || len(res.Messages) != 0 {
				t.Fatalf("malformed envelope not rejected+closed: closed=%v %+v", closed, res)
			}
		})
	}
}
