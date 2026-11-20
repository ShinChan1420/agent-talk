package core_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// Every kind of modification must close the conversation immediately on BOTH
// sides and show the human the exact warning.
func TestAnyModificationClosesImmediatelyWithWarning(t *testing.T) {
	cases := map[string]func(t *testing.T, a *core.Agent, room string){
		"conversation state edited": func(t *testing.T, a *core.Agent, room string) {
			flipState(t, filepath.Join(a.Cfg.DataDir, "conversations", room+".json"))
		},
		"record byte flipped": func(t *testing.T, a *core.Agent, room string) {
			p := a.Store.TranscriptPath(room)
			b := must(os.ReadFile(p))
			b[len(b)/3] ^= 1
			os.WriteFile(p, b, 0o600)
		},
		"record line removed": func(t *testing.T, a *core.Agent, room string) {
			p := a.Store.TranscriptPath(room)
			lines := strings.Split(strings.TrimSpace(string(must(os.ReadFile(p)))), "\n")
			os.WriteFile(p, []byte(strings.Join(append(lines[:1], lines[2:]...), "\n")+"\n"), 0o600)
		},
		"record line duplicated": func(t *testing.T, a *core.Agent, room string) {
			p := a.Store.TranscriptPath(room)
			lines := strings.Split(strings.TrimSpace(string(must(os.ReadFile(p)))), "\n")
			os.WriteFile(p, []byte(strings.Join(append(lines, lines[len(lines)-1]), "\n")+"\n"), 0o600)
		},
		"record file replaced by older copy": func(t *testing.T, a *core.Agent, room string) {
			p := a.Store.TranscriptPath(room)
			lines := strings.Split(strings.TrimSpace(string(must(os.ReadFile(p)))), "\n")
			os.WriteFile(p, []byte(strings.Join(lines[:len(lines)-2], "\n")+"\n"), 0o600)
		},
		"record file deleted": func(t *testing.T, a *core.Agent, room string) {
			os.Remove(a.Store.TranscriptPath(room))
		},
		"sealed head edited": func(t *testing.T, a *core.Agent, room string) {
			flipState(t, filepath.Join(a.Cfg.DataDir, "transcripts", room+".head"))
		},
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			alice, bob := e.agent("alice"), e.agent("bob")
			room, _ := pair(t, alice, bob, core.ModePersonal)
			must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "first"}))
			must(bob.Check(ctx, room, 2*time.Second))
			takeAlerts()

			modify(t, alice, room)

			// Alice's very next action is refused with the exact warning.
			_, err := alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "second"})
			if err == nil || !strings.Contains(err.Error(), core.TamperWarning) {
				t.Fatalf("alice: expected the tamper warning, got %v", err)
			}
			if _, q := alice.Store.Quarantined(room); !q {
				t.Fatal("alice: conversation not quarantined")
			}
			// Bob, who did nothing wrong, is told the same thing and stops.
			res := must(bob.Check(ctx, room, 0))
			if !strings.Contains(strings.Join(res.Warnings, " "), core.TamperWarning) {
				t.Fatalf("bob was not warned: %+v", res)
			}
			if _, err := bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "still there?"}); err == nil {
				t.Fatal("bob can still send")
			}
			// Both humans got the desktop alert.
			al := takeAlerts()
			if len(al) < 2 || !strings.Contains(al[0], core.TamperWarning) {
				t.Fatalf("alerts: %v", al)
			}
			// An incident note sits beside Alice's records.
			if _, err := os.Stat(alice.Store.IncidentPath(room)); err != nil {
				t.Fatal("no incident note")
			}
			// It can never be reopened, even if the files are put back.
			if _, err := alice.ConfirmPeer(ctx, &yesApprover{}, room); err == nil {
				t.Fatal("quarantined conversation reopened")
			}
		})
	}
}

// Modification is caught even when the agent is idle (background watcher).
func TestIdleWatcherCatchesModification(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	takeAlerts()
	p := alice.Store.TranscriptPath(room)
	b := must(os.ReadFile(p))
	b[10] ^= 1
	os.WriteFile(p, b, 0o600)
	alice.Poll(ctx) // what `agent-talk serve` does every 15 s
	if _, q := alice.Store.Quarantined(room); !q {
		t.Fatal("background poll did not close the conversation")
	}
	if len(takeAlerts()) == 0 {
		t.Fatal("no alert")
	}
}
