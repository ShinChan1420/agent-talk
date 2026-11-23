package core_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

// With confirm_safety_number on, both people confirmed each other's key once: the next conversation opens
// with no safety-number prompt on either side.
func TestConfirmedKeyOpensNextConversationDirectly(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice", func(c *core.Config) { c.ConfirmSafetyNumber = true }), e.agent("bob", func(c *core.Config) { c.ConfirmSafetyNumber = true })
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
	alice := e.agent("alice", func(c *core.Config) { c.ConfirmSafetyNumber = true })
	carol := e.agent("carol", func(c *core.Config) { c.RememberConfirmed, c.ConfirmSafetyNumber = false, true })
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
	alice, bob := e.agent("alice", func(c *core.Config) { c.ConfirmSafetyNumber = true }), e.agent("bob", func(c *core.Config) { c.ConfirmSafetyNumber = true })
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
	alice, bob := e.agent("alice", func(c *core.Config) { c.ConfirmSafetyNumber = true }), e.agent("bob", func(c *core.Config) { c.ConfirmSafetyNumber = true })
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

// promptRecorder answers yes and remembers what each approval prompt said.
type promptRecorder struct {
	yesApprover
	details []string
}

func (p *promptRecorder) Ask(ctx context.Context, title, detail string) (bool, string, error) {
	p.details = append(p.details, title+"\n"+detail)
	return true, "ok", nil
}

// By default the one-time code is the identity check: the conversation opens
// right after pairing with no confirmation prompt, people are told who is on
// the other side, and later approvals show the identity as information only.
func TestOneTimeCodeIdentifiesThePeer(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("王小明")
	inv := must(alice.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0))
	jc := must(bob.Join(ctx, &yesApprover{}, inv.Code, 0))
	ev := must(alice.Check(ctx, "", 0)).NewConversations[0]
	if ev.Warning != "" || ev.IdentityBasis != "paired with your one-time code" || !strings.Contains(ev.Next, "no second confirmation") {
		t.Fatalf("host: %+v", ev)
	}
	must(bob.Check(ctx, jc.RoomID, 0))
	must(alice.Check(ctx, jc.RoomID, 0))
	room := jc.RoomID
	for _, a := range []*core.Agent{alice, bob} {
		if c := status(t, a, room); c.Status != "active" || c.ConfirmedBy != "code" {
			t.Fatalf("%s: not open after pairing: %s by %q", a.ID.Name, c.Status, c.ConfirmedBy)
		}
	}
	// A request that needs approval: the prompt says who it is from, as information.
	req := must(bob.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindRequest, Body: "Please deploy the staging build."}))
	must(alice.Check(ctx, room, 2*time.Second))
	ap := &promptRecorder{}
	must(alice.Review(ctx, ap, core.ReviewInput{ConversationID: room, MessageID: req.MessageID, Decision: "approve"}))
	if len(ap.details) != 1 {
		t.Fatalf("%d prompts for one approval", len(ap.details))
	}
	p := ap.details[0]
	sn := status(t, alice, room).SafetyNumber
	if !strings.Contains(p, "From: 王小明 · ") || !strings.Contains(p, "(paired with your one-time code)") || strings.Contains(p, sn) || strings.Contains(p, "safety number") {
		t.Fatalf("approval prompt should show the identity as information, not ask to confirm it:\n%s", p)
	}
}

// Someone else used the code first; when the real contact then tries it,
// their join fails with a clear message and the host is alerted once.
func TestUsedCodeTriedAgainAlertsHost(t *testing.T) {
	e := newEnv(t)
	alice, mallory, bob := e.agent("alice"), e.agent("mallory"), e.agent("bob")
	an := &capture{}
	alice.Notify = an
	inv := must(alice.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0))
	must(mallory.Join(ctx, &yesApprover{}, inv.Code, 0)) // the code leaked
	must(alice.Check(ctx, "", 0))
	an.take()
	_, err := bob.Join(ctx, &yesApprover{}, inv.Code, 0) // the real contact
	if err == nil || !strings.Contains(err.Error(), "already been used") || !strings.Contains(err.Error(), "someone else may have it") {
		t.Fatalf("joiner not told clearly: %v", err)
	}
	r := must(alice.Check(ctx, "", 0))
	if countContaining(r.Warnings, "someone else tried to join with your one-time code") != 1 || countContaining(r.Warnings, "mallory") != 1 {
		t.Fatalf("host not warned: %v", r.Warnings)
	}
	if !has(an.take(), core.EvSecurity, true) {
		t.Fatal("no urgent alert")
	}
	if again := must(alice.Check(ctx, "", 0)); countContaining(again.Warnings, "someone else tried") != 0 {
		t.Fatalf("reported twice: %v", again.Warnings)
	}
}
