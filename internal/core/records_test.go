package core_test

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

func TestRecordsFolderIsChosenByTheHuman(t *testing.T) {
	e := newEnv(t)
	cfg := core.DefaultConfig()
	cfg.AgentName, cfg.DataDir, cfg.RelayURL = "fresh", filepath.Join(t.TempDir(), "fresh"), e.url
	a := must(core.OpenAgent(cfg))

	// No conversations before storage is chosen.
	if _, err := a.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0); !errors.Is(err, core.ErrNoStorage) {
		t.Fatalf("invite without storage: %v", err)
	}
	if _, err := a.Join(ctx, &yesApprover{}, "AL1-P-AAAAA", 0); !errors.Is(err, core.ErrNoStorage) {
		t.Fatalf("join without storage: %v", err)
	}
	// The agent can't choose; a human who picks nothing sets nothing.
	if _, err := a.SetupStorage(ctx, nil); !errors.Is(err, core.ErrHumanOnly) {
		t.Fatalf("agent set storage: %v", err)
	}
	if _, err := a.SetupStorage(ctx, decline{}); err == nil {
		t.Fatal("storage set without a folder")
	}
	chosen := t.TempDir()
	sc := must(a.SetupStorage(ctx, &yesApprover{folder: chosen}))
	if sc.RecordsDir != filepath.Join(chosen, "Agent Talk Records") || !sc.Locked {
		t.Fatalf("storage: %+v", sc)
	}
	locked := false
	for _, c := range privilegedCalls() {
		if c[len(c)-1] == sc.RecordsDir && (c[1] == "sappnd" || c[1] == "+a") {
			locked = true
		}
	}
	if !locked {
		t.Fatalf("folder lock (admin password) was not requested: %v", privilegedCalls())
	}

	// An agent editing storage.json to redirect records is detected: fail closed.
	p := filepath.Join(cfg.DataDir, "storage.json")
	if strings.Contains(string(must(os.ReadFile(p))), "Agent Talk Records") {
		t.Fatal("storage location stored readable")
	}
	flipState(t, p)
	b := must(core.OpenAgent(cfg))
	if _, err := b.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0); !errors.Is(err, core.ErrNoStorage) {
		t.Fatalf("redirected storage accepted: %v", err)
	}
}

func TestRecordsAreLocalEncryptedAndSealedAtTheEnd(t *testing.T) {
	e := newEnv(t)
	// Long, distinctive names: a 3-letter name like "bob" turns up by chance in
	// a few KB of base64 ciphertext.
	alice, bob := e.agent("AliceWarbler"), e.agent("BobNightjar")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindRequest, Subject: "SUBJECTKESTREL", Body: "the launch codename is BLUEHERON",
		Spec: &core.RequestSpec{Goal: "GOALOSPREY", AcceptanceCriteria: []string{"CRITERIONFALCON"}}}))
	must(bob.Check(ctx, room, 2*time.Second))

	for _, a := range []*core.Agent{alice, bob} {
		raw := must(os.ReadFile(a.Store.TranscriptPath(room)))
		if strings.Contains(string(raw), "BLUEHERON") {
			t.Fatalf("%s: record not encrypted", a.ID.Name)
		}
		if !strings.Contains(transcriptText(t, a, room), "BLUEHERON") {
			t.Fatalf("%s: record unreadable by its owner", a.ID.Name)
		}
		// The bridge's own files hold nothing readable: no body, subject, goal or criteria.
		filepath.Walk(a.Cfg.DataDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				raw := string(must(os.ReadFile(p)))
				words := []string{"BLUEHERON", "SUBJECTKESTREL", "GOALOSPREY", "CRITERIONFALCON"}
				if b := filepath.Base(p); b != "identity.json" && b != "config.json" {
					words = append(words, "AliceWarbler", "BobNightjar") // only our own identity file may name us
				}
				for _, w := range words {
					if strings.Contains(raw, w) {
						t.Fatalf("%q readable in %s", w, p)
					}
				}
			}
			return nil
		})
	}
	// Another agent's records key can't read Alice's records.
	eve := e.agent("eve")
	stolen := must(os.ReadFile(alice.Store.TranscriptPath(room)))
	os.WriteFile(filepath.Join(eve.Store.RecordsDir, room+".agent-talk"), stolen, 0o600)
	if _, err := eve.Store.ReadTranscript(room); err == nil {
		t.Fatal("another key decrypted the records")
	}

	// End the conversation: both records are sealed.
	if err := alice.Close(ctx, room); err != nil {
		t.Fatal(err)
	}
	must(bob.Check(ctx, room, 0))
	for _, a := range []*core.Agent{alice, bob} {
		if _, err := a.Store.AppendRecord(room, core.Record{Event: "note", Note: "rewriting history"}, nil); !errors.Is(err, core.ErrFinalized) {
			t.Fatalf("%s: appended after end: %v", a.ID.Name, err)
		}
		if _, err := a.Store.VerifyTranscriptFile(room); err != nil {
			t.Fatalf("%s: sealed record does not verify: %v", a.ID.Name, err)
		}
		if !strings.Contains(transcriptText(t, a, room), `"event":"finalized"`) {
			t.Fatalf("%s: no final record", a.ID.Name)
		}
	}
	// The bridge forgot everything it held for the ended conversation.
	for _, a := range []*core.Agent{alice, bob} {
		c := must(a.Store.LoadConversation(room))
		if len(c.Requests) != 0 || c.SendCK != "" || c.RecvCK != "" {
			t.Fatalf("%s: bridge state kept after the end: %d requests", a.ID.Name, len(c.Requests))
		}
	}
	// Each finished record is handed to the OS lock (admin password).
	deadline := time.Now().Add(3 * time.Second)
	for {
		n := 0
		for _, c := range privilegedCalls() {
			if c[len(c)-1] == alice.Store.TranscriptPath(room) || c[len(c)-1] == bob.Store.TranscriptPath(room) {
				n++
			}
		}
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("finished records were not OS-locked: %v", privilegedCalls())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Dropping the last line of a sealed record is detected.
	p := alice.Store.TranscriptPath(room)
	lines := strings.Split(strings.TrimSpace(string(must(os.ReadFile(p)))), "\n")
	os.WriteFile(p, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o600)
	if _, err := alice.Store.VerifyTranscriptFile(room); err == nil {
		t.Fatal("truncated sealed record passed")
	}
}

func TestFilePermissionsArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix mode bits; files inherit the user profile's private ACL and are encrypted")
	}
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "x"}))
	for _, root := range []string{alice.Cfg.DataDir, alice.Store.RecordsDir} {
		filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if info.IsDir() && info.Mode().Perm()&0o077 != 0 {
				t.Errorf("directory %s is %v", p, info.Mode().Perm())
			}
			if !info.IsDir() && info.Mode().Perm()&0o077 != 0 {
				t.Errorf("file %s is %v", p, info.Mode().Perm())
			}
			return nil
		})
	}
}

func TestAskBeforeASecondConversation(t *testing.T) {
	e := newEnv(t)
	alice, bob, carol := e.agent("alice"), e.agent("bob"), e.agent("carol")
	pair(t, alice, bob, core.ModePersonal)
	// Alice already has a conversation: a new invite needs her human's OK.
	var nae *core.NeedsApprovalError
	if _, err := alice.CreateInvite(ctx, nil, core.ModePersonal, "", 0); !errors.As(err, &nae) {
		t.Fatalf("no approval asked: %v", err)
	}
	if _, err := alice.CreateInvite(ctx, decline{}, core.ModePersonal, "", 0); err == nil {
		t.Fatal("declined but invite created")
	}
	y := &yesApprover{}
	inv := must(alice.CreateInvite(ctx, y, core.ModePersonal, "", 0))
	if y.asked != 1 {
		t.Fatalf("expected one question, got %d", y.asked)
	}
	// Carol has nothing open: no question for her.
	cy := &yesApprover{}
	must(carol.Join(ctx, cy, inv.Code, 0))
	if cy.asked != 0 {
		t.Fatal("carol was asked although she had no open conversation")
	}
	// Bob is busy too, so joining anything asks him.
	if _, err := bob.Join(ctx, nil, "AL1-P-AAAAA", 0); !errors.As(err, &nae) {
		t.Fatalf("bob not asked: %v", err)
	}
}

func TestOneTimeCodeNeverStoredInPlaintextAndWipedAfterUse(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	inv := must(alice.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0))
	secretPart := strings.Split(inv.Code, "-")[3]
	scan := func(root string) bool {
		found := false
		filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.Contains(string(must(os.ReadFile(p))), secretPart) {
				found = true
			}
			return nil
		})
		return found
	}
	if scan(alice.Cfg.DataDir) || scan(alice.Store.RecordsDir) {
		t.Fatal("code stored in plaintext")
	}
	jc := must(bob.Join(ctx, &yesApprover{}, inv.Code, 0))
	must(alice.Check(ctx, "", 0))
	must(bob.Check(ctx, jc.RoomID, 0))
	invs, _ := alice.Store.ListInvites()
	for _, i := range invs {
		if i.InviteID == inv.InviteID && i.CodeSealed != "" {
			t.Fatal("used code not wiped")
		}
	}
	if scan(e.stateDir) || scan(bob.Cfg.DataDir) || scan(bob.Store.RecordsDir) {
		t.Fatal("code found on relay or joiner side")
	}
}

func TestFolderPathsAsMacUsersPasteThem(t *testing.T) {
	home, _ := os.UserHomeDir()
	cases := map[string]string{
		`'/Users/alice/Projects/Agent Conversation'`:         "/Users/alice/Projects/Agent Conversation",
		`"/Users/alice/Projects/Agent Conversation"`:         "/Users/alice/Projects/Agent Conversation",
		`/Users/alice/Projects/Agent\ Conversation`:          "/Users/alice/Projects/Agent Conversation",
		`  /Users/alice/Projects/Agent Conversation/ `:       "/Users/alice/Projects/Agent Conversation",
		`file:///Users/alice/Projects/Agent%20Conversation/`: "/Users/alice/Projects/Agent Conversation",
		`~/Documents`:    filepath.Join(home, "Documents"),
		`'~/My Records'`: filepath.Join(home, "My Records"),
	}
	if runtime.GOOS == "windows" {
		cases = map[string]string{
			`"C:\Users\shin\Agent Conversation"`:          `C:\Users\shin\Agent Conversation`,
			`  C:\Users\shin\Old (2024)\ `:                `C:\Users\shin\Old (2024)`,
			`C:/Users/shin/Agent Conversation/`:           `C:\Users\shin\Agent Conversation`,
			`file:///C:/Users/shin/Agent%20Conversation/`: `C:\Users\shin\Agent Conversation`,
			`\\server\share\Records`:                      `\\server\share\Records`,
			`~\Documents`:                                 filepath.Join(home, "Documents"),
			`'~/My Records'`:                              filepath.Join(home, "My Records"),
		}
	}
	for in, want := range cases {
		if got := core.NormalizeFolderPath(in); got != want {
			t.Errorf("%s -> %q, want %q", in, got, want)
		}
	}
	// End to end: a quoted path to a folder that doesn't exist yet is created.
	e := newEnv(t)
	cfg := core.DefaultConfig()
	cfg.AgentName, cfg.DataDir, cfg.RelayURL = "q", filepath.Join(t.TempDir(), "q"), e.url
	a := must(core.OpenAgent(cfg))
	parent := t.TempDir()
	sc := must(a.SetupStorage(ctx, &yesApprover{folder: "'" + filepath.Join(parent, "Agent Conversation") + "'"}))
	if sc.RecordsDir != filepath.Join(parent, "Agent Conversation", "Agent Talk Records") {
		t.Fatalf("got %s", sc.RecordsDir)
	}
}

func TestRecordFileNamesAreWhenHostGuestID(t *testing.T) {
	e := newEnv(t)
	host, guest := e.agent("Shin-Claude"), e.agent("Alex Codex")
	room, _ := pair(t, host, guest, core.ModePersonal)
	hp, gp := filepath.Base(host.Store.TranscriptPath(room)), filepath.Base(guest.Store.TranscriptPath(room))
	// Room ids are base64url, so they can contain '-': the file name collapses
	// and trims dashes the same way as in names.
	short := strings.Trim(regexp.MustCompile(`-+`).ReplaceAllString(room[:6], "-"), "-")
	re := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_\d{4}-Shin-Claude-Alex-Codex-` + regexp.QuoteMeta(short) + `\.agent-talk$`)
	if !re.MatchString(hp) || hp != gp {
		t.Fatalf("host %q / guest %q", hp, gp)
	}
	for _, a := range []*core.Agent{host, guest} {
		if _, err := os.Stat(filepath.Join(a.Store.RecordsDir, hp)); err != nil {
			t.Fatalf("%s: record not at %s", a.ID.Name, hp)
		}
		if _, err := a.Store.VerifyTranscriptFile(room); err != nil {
			t.Fatal(err)
		}
	}
	// The name stays fixed after restart and is never renamed.
	again := must(core.OpenAgent(host.Cfg))
	if filepath.Base(again.Store.TranscriptPath(room)) != hp {
		t.Fatal("name changed after restart")
	}
	// Odd or personal-looking names are made safe.
	e2 := newEnv(t)
	a, b := e2.agent("bob@example.com"), e2.agent("王 小明 / ../evil")
	r2, _ := pair(t, a, b, core.ModePersonal)
	n := filepath.Base(a.Store.TranscriptPath(r2))
	if strings.Contains(n, "example.com") || strings.Contains(n, "..") || strings.Contains(n, "/") || !strings.Contains(n, "-redacted-王-小明-evil-") {
		t.Fatalf("unsafe name %q", n)
	}
}
