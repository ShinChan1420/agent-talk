package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// dismissAt confirms warnings until warning number k, which it dismisses.
// k=0 never dismisses. phrase is what it types at the final step.
type dismissAt struct {
	k, n   int
	phrase string
}

func (d *dismissAt) Ask(context.Context, string, string) (bool, string, error) { return true, "", nil }
func (d *dismissAt) AskDanger(context.Context, string, string) (bool, error) {
	d.n++
	return d.k == 0 || d.n < d.k, nil
}
func (d *dismissAt) AskText(context.Context, string, string, string) (string, bool, error) {
	return d.phrase, true, nil
}
func (d *dismissAt) ShowSecret(context.Context, string, string, string) error { return nil }

func (d *dismissAt) AskFolder(context.Context, string, string) (string, bool, error) {
	return "", false, nil
}

// transcriptText decrypts the record (as `agent-talk transcript` would).
func transcriptText(t *testing.T, a *core.Agent, room string) string {
	recs, err := a.Store.ReadTranscript(room)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(recs)
	return string(b)
}

func TestSensitiveInformationRitualAndRedaction(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	an := &capture{}
	alice.Notify = an
	room, _ := pair(t, alice, bob, core.ModePersonal)
	body := "Login for the staging box: password: Hunter2-staging! and ping me at shin.xin@example.com or +61 412 345 678"
	send := func(ap core.Approver) error {
		_, err := alice.Send(ctx, ap, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: body})
		return err
	}

	// No way to ask the human -> blocked.
	var nae *core.NeedsApprovalError
	if err := send(nil); !errors.As(err, &nae) {
		t.Fatalf("expected block, got %v", err)
	}
	// Dismiss at warning 1, 2 or 3 -> not sent.
	for k := 1; k <= 3; k++ {
		d := &dismissAt{k: k, phrase: core.AcceptPhrase}
		if err := send(d); !errors.Is(err, core.ErrSensitiveDismissed) || d.n != k {
			t.Fatalf("dismiss at %d: err=%v asked=%d", k, err, d.n)
		}
	}
	// All three confirmed but the sentence is wrong -> not sent.
	for _, wrong := range []string{"", "i accept", "I accept and I am aware of this potential information leak", strings.ToUpper(core.AcceptPhrase)} {
		d := &dismissAt{phrase: wrong}
		if err := send(d); err == nil || d.n != 3 {
			t.Fatalf("wrong phrase %q accepted (asked %d)", wrong, d.n)
		}
	}
	if got := must(bob.Check(ctx, room, 0)); len(got.Messages) != 0 {
		t.Fatal("something was sent before consent")
	}
	// Full ritual -> sent.
	y := &yesApprover{}
	must(alice.Send(ctx, y, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: body}))
	if y.danger != 3 {
		t.Fatalf("expected 3 red warnings, got %d", y.danger)
	}
	got := must(bob.Check(ctx, room, 2*time.Second)).Messages[0]
	if got.Body != body || len(got.Sensitive) < 3 || !strings.Contains(got.Guidance, "NOT saved") {
		t.Fatalf("receiver: %+v", got)
	}

	// Neither transcript, nor the notifications, contain the values.
	for _, a := range []*core.Agent{alice, bob} {
		tr := transcriptText(t, a, room)
		for _, secret := range []string{"Hunter2-staging", "shin.xin@example.com", "412 345 678"} {
			if strings.Contains(tr, secret) {
				t.Fatalf("%s transcript contains %q", a.ID.Name, secret)
			}
		}
		if !strings.Contains(tr, "[REDACTED:password]") || !strings.Contains(tr, "[REDACTED:email]") || !strings.Contains(tr, "[REDACTED:phone]") {
			t.Fatalf("%s transcript not redacted:\n%s", a.ID.Name, tr)
		}
		if _, err := a.Store.VerifyTranscriptFile(room); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(transcriptText(t, alice, room), "typed the acceptance sentence") {
		t.Fatal("consent not recorded")
	}
	for _, ev := range an.take() {
		if strings.Contains(ev.Message+ev.Title, "Hunter2") || strings.Contains(ev.Message+ev.Title, "example.com") {
			t.Fatalf("notification leaked: %+v", ev)
		}
	}
	// The conversation file (inbox) holds no plaintext either.
	for _, a := range []*core.Agent{alice, bob} {
		raw, _ := os.ReadFile(filepath.Join(a.Cfg.DataDir, "conversations", room+".json"))
		if strings.Contains(string(raw), "Hunter2") {
			t.Fatal("plaintext secret in conversation state")
		}
	}
	// Private keys stay blocked even with the full ritual.
	raw, _ := os.ReadFile(filepath.Join(alice.Cfg.DataDir, "identity.json"))
	if _, err := alice.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: string(raw)}); err == nil || !strings.Contains(err.Error(), "BLOCKED") {
		t.Fatalf("key material not blocked: %v", err)
	}
}

func TestSensitiveDetection(t *testing.T) {
	positives := []string{
		"password: hunter22", "my pwd is S3cr3t!", "api_key=abcd1234efgh", "AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "sk-proj-abcdefghijklmnopqrstuvwxyz123456", "Authorization: Bearer abcdefghijklmnop.qrstuv",
		"postgres://admin:pa55word@db.internal:5432/app", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"email me at jane.doe@corp.example", "call 0412 345 678", "+1 415 555 0132", "card 4111 1111 1111 1111",
		"SSN 123-45-6789", "TFN: 123 456 782", "passport number PA1234567", "DOB: 03/04/1990", "BSB 062-000 account number 12345678",
		"my home address is 12 Example St, Sydney NSW 2000",
	}
	for _, p := range positives {
		if len(core.DetectSensitive(p)) == 0 {
			t.Errorf("not detected: %q", p)
		}
	}
	negatives := []string{
		"Please summarise the Q3 report by Friday.", "The build passed 42 tests in 3.2s.", "Meet at 3pm on 12/05.",
		"version 1.24.7", "order #12345", "t=1763561234567890123 msg 3", "build 1700000000000000001", "AL1-P-2JY6F-HOGXC-TH5C2", "31AE AB4F 7CBA DCB4 6504", "the password policy needs review",
	}
	for i := 0; i < 300; i++ { // safety numbers must never look sensitive
		a, _ := core.NewIdentity("a")
		b, _ := core.NewIdentity("b")
		negatives = append(negatives, core.SafetyNumber(a.SignPK, b.SignPK), "Safety number "+core.SafetyNumber(a.SignPK, b.SignPK)+" fingerprint "+core.FormatFingerprint(core.Fingerprint(a.SignPK)))
	}
	for _, n := range negatives {
		if f := core.DetectSensitive(n); len(f) > 0 {
			t.Errorf("false positive on %q: %+v", n, f)
		}
	}
}

func TestTamperingIsDetected(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	h, _ := pairRaw(t, alice, bob, core.ModePersonal)
	room := h.ConversationID

	// An agent edits the (encrypted) conversation file.
	p := filepath.Join(alice.Cfg.DataDir, "conversations", room+".json")
	flipState(t, p)
	if _, err := alice.Store.LoadConversation(room); !errors.Is(err, core.ErrTampered) {
		t.Fatalf("edited conversation accepted: %v", err)
	}
	if _, err := alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "x"}); err == nil {
		t.Fatal("send worked on a tampered conversation")
	}
	res := must(alice.Check(ctx, "", 0))
	if !strings.Contains(strings.Join(res.Warnings, " "), "TAMPER DETECTED") {
		t.Fatalf("tamper not reported: %+v", res.Warnings)
	}

	// Marking a contact as verified by hand is detected too.
	cp := filepath.Join(bob.Cfg.DataDir, "contacts.json")
	if strings.Contains(string(must(os.ReadFile(cp))), "verified") {
		t.Fatal("contacts stored readable")
	}
	flipState(t, cp)
	if _, err := bob.Store.LoadContacts(); !errors.Is(err, core.ErrTampered) {
		t.Fatalf("edited contacts accepted: %v", err)
	}

	// Deleting the last transcript record (and re-chaining) is detected.
	recs := must(bob.Store.ReadTranscript(room))
	tp := bob.Store.TranscriptPath(room)
	lines := strings.Split(strings.TrimSpace(string(must(os.ReadFile(tp)))), "\n")
	os.WriteFile(tp, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o600)
	if len(recs) < 1 {
		t.Fatal("expected a record")
	}
	if _, err := bob.Store.VerifyTranscriptFile(room); err == nil {
		t.Fatal("truncated transcript passed verification")
	}
}

func TestConfigCanOnlyTightenAndPolicyIsLocked(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, v any, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		b, _ := json.Marshal(v)
		os.WriteFile(p, b, mode)
		os.Chmod(p, mode)
		return p
	}
	// A user config can't loosen the built-in floor.
	cfgPath := write("config.json", map[string]any{"data_dir": filepath.Join(dir, "d"), "approval": map[string]any{"incoming_threshold": "high"}}, 0o600)
	if _, err := core.LoadConfig(cfgPath); err == nil {
		t.Fatal("incoming_threshold high accepted")
	}

	old := core.PolicyPath
	defer func() { core.PolicyPath = old }()
	cfgPath = write("config.json", map[string]any{"data_dir": filepath.Join(dir, "d"), "relay_url": "https://relay.acme.example",
		"enterprise": map[string]any{"trusted_org_roots": []string{"USER-ADDED-ROOT"}}}, 0o600)
	core.PolicyPath = write("policy.json", map[string]any{"allowed_modes": []string{"personal", "enterprise"}, "incoming_threshold": "low",
		"trusted_org_roots": []string{"ADMIN-ROOT"}, "relay_allowlist": []string{"https://relay.acme.example"}, "disable_notify_command": true}, 0o644)
	cfg, err := core.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Approval.IncomingThreshold != "low" || len(cfg.AllowedModes) != 2 || fmt.Sprint(cfg.Enterprise.TrustedOrgRoots) != "[ADMIN-ROOT]" {
		t.Fatalf("policy not applied: %+v %+v %+v", cfg.Approval, cfg.AllowedModes, cfg.Enterprise.TrustedOrgRoots)
	}
	// A relay outside the allowlist is refused.
	bad := write("config2.json", map[string]any{"data_dir": filepath.Join(dir, "d"), "relay_url": "https://evil.example"}, 0o600)
	if _, err := core.LoadConfig(bad); err == nil {
		t.Fatal("non-allowlisted relay accepted")
	}
	// A policy file anyone can edit makes Agent Talk refuse to start.
	if runtime.GOOS == "windows" {
		return // Windows uses ACLs, not mode bits: see TestWindowsPolicyACL.
	}
	os.Chmod(core.PolicyPath, 0o666)
	if _, err := core.LoadConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "REFUSING") {
		t.Fatalf("writable policy accepted: %v", err)
	}
}

func TestPolicyLeftAtOldPathRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	oldP, oldL := core.PolicyPath, core.LegacyPolicyPath
	defer func() { core.PolicyPath, core.LegacyPolicyPath = oldP, oldL }()
	core.PolicyPath = filepath.Join(dir, "new", "policy.json")
	core.LegacyPolicyPath = filepath.Join(dir, "policy.json")
	os.WriteFile(core.LegacyPolicyPath, []byte(`{"incoming_threshold":"low"}`), 0o644)
	cfg := filepath.Join(dir, "config.json")
	os.WriteFile(cfg, []byte(`{"data_dir":"`+filepath.ToSlash(filepath.Join(dir, "d"))+`"}`), 0o600)
	if _, err := core.LoadConfig(cfg); err == nil || !strings.Contains(err.Error(), "old AgentLink path") {
		t.Fatalf("policy at the old path was ignored: %v", err)
	}
}
