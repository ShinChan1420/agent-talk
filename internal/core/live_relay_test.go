package core_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// A real conversation between two agents running locally, through a public
// relay (for example https://relay.agent-talk.dev). Skipped unless
// AGENT_TALK_LIVE_RELAY is set, so CI never depends on a live server.
func TestLiveRelay(t *testing.T) {
	url := os.Getenv("AGENT_TALK_LIVE_RELAY")
	if url == "" {
		t.Skip("set AGENT_TALK_LIVE_RELAY to a relay URL to run")
	}
	agent := func(name string) *core.Agent {
		cfg := core.DefaultConfig()
		cfg.AgentName, cfg.DataDir, cfg.RelayURL = name, filepath.Join(t.TempDir(), name), url
		a := must(core.OpenAgent(cfg))
		must(a.SetupStorage(ctx, &yesApprover{folder: t.TempDir()}))
		return a
	}
	alice, bob := agent("Live Alice"), agent("Live Bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	must(alice.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "hello through the public relay"}))
	got := must(bob.Check(ctx, room, 30*time.Second))
	if len(got.Messages) != 1 || got.Messages[0].Body != "hello through the public relay" || got.Messages[0].CodeCheck == "" {
		t.Fatalf("not delivered: %+v", got.Messages)
	}
	if err := alice.Close(ctx, room); err != nil {
		t.Fatal(err)
	}
	must(bob.Check(ctx, room, 10*time.Second))
	if c := must(bob.Store.LoadConversation(room)); c.Status != "closed" {
		t.Fatalf("close not delivered: %s", c.Status)
	}
}
