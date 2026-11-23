package core_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// With erase_on_close (hosted servers), nothing about a conversation is
// kept once it has ended and its last messages were handed over; the other
// side keeps its own sealed record as usual.
func TestEraseOnCloseKeepsNothing(t *testing.T) {
	e := newEnv(t)
	alice := e.agent("alice", func(c *core.Config) { c.EraseOnClose = true })
	bob := e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	must(alice.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "the launch codename is BLUEHERON"}))
	must(bob.Check(ctx, room, 2*time.Second))
	state := filepath.Join(alice.Cfg.DataDir, "conversations", room+".json")
	head := filepath.Join(alice.Cfg.DataDir, "transcripts", room+".head")
	record := alice.Store.TranscriptPath(room)
	if !exists(state) || !exists(head) || !exists(record) {
		t.Fatal("an open conversation should have its state and record")
	}

	// Bob writes a last message and closes; Alice's agent has not read it yet.
	must(bob.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "bye"}))
	if err := bob.Close(ctx, room); err != nil {
		t.Fatal(err)
	}
	alice.Poll(ctx)
	if !exists(state) {
		t.Fatal("erased before the agent was handed the last message")
	}
	got := must(alice.Check(ctx, room, 0))
	if len(got.Messages) != 1 || got.Messages[0].Body != "bye" {
		t.Fatalf("last message lost: %+v", got.Messages)
	}
	alice.Poll(ctx)
	for _, p := range []string{state, head, record} {
		if exists(p) {
			t.Fatalf("still on disk after the conversation ended: %s", p)
		}
	}
	if convs, invs := alice.List(); len(convs) != 0 || len(invs) != 0 {
		t.Fatalf("still listed: %+v %+v", convs, invs)
	}
	// The used invite is kept, without its code, until an hour after it
	// expires, so a second person trying the code is still reported.
	invs := must(alice.Store.ListInvites())
	if len(invs) != 1 || invs[0].CodeSealed != "" {
		t.Fatalf("used invite: %+v", invs)
	}
	invs[0].ExpiresAt = time.Now().Add(-2 * time.Hour).Unix()
	if err := alice.Store.SaveInvite(invs[0]); err != nil {
		t.Fatal(err)
	}
	alice.Poll(ctx)
	if ents, _ := os.ReadDir(filepath.Join(alice.Cfg.DataDir, "invites")); len(ents) != 0 {
		t.Fatalf("expired invite kept: %d file(s)", len(ents))
	}
	if len(alice.Contacts()) != 1 {
		t.Fatal("the contact list should stay, to reconnect and spot impostors")
	}
	// Bob, a normal agent, keeps his sealed record.
	if n, err := bob.Store.VerifyTranscriptFile(room); err != nil || n == 0 {
		t.Fatalf("the other side's record: %d %v", n, err)
	}
	// Erasing is not tampering: Alice can pair again straight away.
	again, _ := pair(t, alice, bob, core.ModePersonal)
	if c := must(alice.Store.LoadConversation(again)); c.Status != "active" {
		t.Fatalf("pairing after an erase: %s", c.Status)
	}
}
