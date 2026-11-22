package core_test

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// pairOnly pairs host and joiner without anyone confirming; returns the room.
func pairOnly(t *testing.T, host, joiner *core.Agent) string {
	t.Helper()
	inv := must(host.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0))
	jc := must(joiner.Join(ctx, &yesApprover{}, inv.Code, 0))
	must(host.Check(ctx, "", 0))
	must(joiner.Check(ctx, jc.RoomID, 0))
	must(host.Check(ctx, jc.RoomID, 0))
	must(joiner.Check(ctx, jc.RoomID, 0))
	return jc.RoomID
}

func status(t *testing.T, a *core.Agent, room string) *core.Conversation {
	t.Helper()
	return must(a.Store.LoadConversation(room))
}

// Both people confirmed each other's key once: the next conversation opens
// with no safety-number prompt on either side.
func TestConfirmedKeyOpensNextConversationDirectly(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	first, _ := pair(t, alice, bob, core.ModePersonal)
	noErr(t, alice.Close(ctx, first))
	must(bob.Check(ctx, first, 0))

	room := pairOnly(t, alice, bob)
	for _, a := range []*core.Agent{alice, bob} {
		c := status(t, a, room)
		if c.Status != "active" || !c.PeerVerified || !c.PeerConfirmed {
			t.Fatalf("%s: second conversation not open by itself: %s verified=%v confirmed=%v", a.ID.Name, c.Status, c.PeerVerified, c.PeerConfirmed)
		}
	}
	must(alice.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "hi again"}))
	recs := must(alice.Store.ReadTranscript(room))
	auto := false
	for _, r := range recs {
		auto = auto || strings.Contains(r.Note, "confirmed automatically")
	}
	if !auto {
		t.Fatal("the record does not say the key was confirmed automatically")
	}
}

// Only one side remembers: that side confirms by itself, the other is asked.
func TestOnlyTheSideThatConfirmedBeforeSkipsThePrompt(t *testing.T) {
	e := newEnv(t)
	alice := e.agent("alice")
	carol := e.agent("carol", func(c *core.Config) { c.RememberConfirmed = false })
	first, _ := pair(t, alice, carol, core.ModePersonal)
	noErr(t, alice.Close(ctx, first))
	must(carol.Check(ctx, first, 0))

	room := pairOnly(t, alice, carol)
	if c := status(t, alice, room); !c.PeerVerified || c.Status != core.StatusAwaitingConfirmation {
		t.Fatalf("alice should be confirmed and waiting: %s %v", c.Status, c.PeerVerified)
	}
	c := status(t, carol, room)
	if c.PeerVerified || !c.PeerConfirmed {
		t.Fatalf("carol must confirm herself (setting off) and should see alice's confirmation: %+v", c.Status)
	}
	must(carol.ConfirmPeer(ctx, &yesApprover{sn: c.SafetyNumber}, room))
	must(alice.Check(ctx, room, 0))
	for _, a := range []*core.Agent{alice, carol} {
		if s := status(t, a, room).Status; s != "active" {
			t.Fatalf("%s: %s", a.ID.Name, s)
		}
	}
}

// A known key under a new name is not confirmed automatically.
func TestRenamedPeerMustBeConfirmedAgain(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	first, _ := pair(t, alice, bob, core.ModePersonal)
	noErr(t, alice.Close(ctx, first))
	must(bob.Check(ctx, first, 0))
	if err := bob.SetName("alice's boss"); err != nil {
		t.Fatal(err)
	}
	room := pairOnly(t, alice, bob)
	if c := status(t, alice, room); c.PeerVerified || c.Status != core.StatusAwaitingConfirmation {
		t.Fatalf("renamed peer confirmed automatically: %s verified=%v", c.Status, c.PeerVerified)
	}
}

// failMessagePost makes the next message POST fail, like a network drop.
type failMessagePost struct{ armed atomic.Bool }

func (f *failMessagePost) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == "POST" && (strings.HasSuffix(r.URL.Path, "/messages") || strings.HasSuffix(r.URL.Path, "/a2a")) && f.armed.CompareAndSwap(true, false) {
		return nil, errors.New("network down")
	}
	return http.DefaultTransport.RoundTrip(r)
}

// A confirmation that could not be sent is sent later, so the conversation
// still opens (before, it was stuck: confirm_peer only said "already confirmed").
func TestConfirmationRetriedAfterNetworkError(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room := pairOnly(t, alice, bob)
	sn := status(t, alice, room).SafetyNumber

	ft := &failMessagePost{}
	alice.HTTP = &http.Client{Transport: ft}
	ft.armed.Store(true)
	if _, err := alice.ConfirmPeer(ctx, &yesApprover{sn: sn}, room); err == nil || !strings.Contains(err.Error(), "retries") {
		t.Fatalf("expected a send failure, got %v", err)
	}
	alice.Poll(ctx) // background retry
	must(bob.ConfirmPeer(ctx, &yesApprover{sn: sn}, room))
	must(alice.Check(ctx, room, 0))
	must(bob.Check(ctx, room, 0))
	for _, a := range []*core.Agent{alice, bob} {
		if s := status(t, a, room).Status; s != "active" {
			t.Fatalf("%s: conversation stuck at %s", a.ID.Name, s)
		}
	}
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
