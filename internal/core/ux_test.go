package core_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

func countContaining(ws []string, sub string) int {
	n := 0
	for _, w := range ws {
		if strings.Contains(w, sub) {
			n++
		}
	}
	return n
}

// A refused join is reported once, the code is revoked, and the joiner is
// told instead of waiting forever.
func TestRejectedJoinReportedOnceAndJoinerTold(t *testing.T) {
	e := newEnv(t)
	alice, mallory := e.agent("alice"), e.agent("mallory")
	pair(t, alice, mallory, core.ModePersonal)
	if err := alice.RevokeContact(ctx, &yesApprover{}, core.FormatFingerprint(core.Fingerprint(mallory.ID.SignPK))); err != nil {
		t.Fatal(err)
	}
	inv := must(alice.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0))
	jc := must(mallory.Join(ctx, &yesApprover{}, inv.Code, 0))

	first := must(alice.Check(ctx, "", 0))
	if countContaining(first.Warnings, "rejected a join attempt") != 1 || countContaining(first.Warnings, "invite was revoked") != 1 {
		t.Fatalf("first check: %v", first.Warnings)
	}
	for i := 0; i < 3; i++ {
		if again := must(alice.Check(ctx, "", 0)); countContaining(again.Warnings, "rejected") != 0 {
			t.Fatalf("rejection reported again: %v", again.Warnings)
		}
	}
	if _, live := alice.List(); len(live) != 0 {
		t.Fatal("a leaked personal invite is still live")
	}
	r := must(mallory.Check(ctx, jc.RoomID, 0))
	if countContaining(r.Warnings, "did not accept this join") != 1 {
		t.Fatalf("joiner not told: %v", r.Warnings)
	}
	if c := must(mallory.Store.LoadConversation(jc.RoomID)); c.Status != "closed" || c.PendingPairKey != "" {
		t.Fatalf("joiner still waiting: %s", c.Status)
	}
}

// blockingApprover holds the approval open until released.
type blockingApprover struct {
	yesApprover
	asked, release chan struct{}
}

func (b *blockingApprover) Ask(ctx context.Context, title, detail string) (bool, string, error) {
	close(b.asked)
	<-b.release
	return true, "ok", nil
}

// While the person decides on an approval, the agent keeps working.
func TestAgentNotFrozenWhileHumanDecides(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	sent := must(bob.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindRequest, Body: "Please run rm -rf ./cache on your machine."}))
	must(alice.Check(ctx, room, 2*time.Second))

	ap := &blockingApprover{asked: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := alice.Review(ctx, ap, core.ReviewInput{ConversationID: room, MessageID: sent.MessageID, Decision: "approve"})
		done <- err
	}()
	<-ap.asked
	listed := make(chan struct{})
	go func() {
		alice.List()
		alice.Poll(ctx)
		close(listed)
	}()
	select {
	case <-listed:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent froze while waiting for the human")
	}
	close(ap.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Rule: an open conversation with no messages for idle_close_minutes closes
// for both sides; an open request keeps it alive.
func TestIdleConversationClosesForBothSides(t *testing.T) {
	// 3 "minutes" = 900 ms: long enough that a slow CI runner's own work
	// never counts as idle time.
	defer core.SetIdleUnitForTest(300 * time.Millisecond)()
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)

	// A request waiting on a person keeps the conversation open.
	must(bob.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindRequest, Body: "Please run rm -rf ./cache on your machine."}))
	must(alice.Check(ctx, room, 2*time.Second))
	time.Sleep(1200 * time.Millisecond)
	alice.Poll(ctx)
	bob.Poll(ctx)
	for _, a := range []*core.Agent{alice, bob} {
		if c := must(a.Store.LoadConversation(room)); c.Status != "active" {
			t.Fatalf("%s: closed while a request was open", a.ID.Name)
		}
	}

	// Without open requests, 3 idle "minutes" close it for both.
	carol, dave := e.agent("carol"), e.agent("dave")
	room2, _ := pair(t, carol, dave, core.ModePersonal)
	// A message restarts the idle clock, so setup time doesn't count.
	must(dave.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room2, Kind: core.KindNote, Body: "hi"}))
	must(carol.Check(ctx, room2, 2*time.Second))
	carol.Poll(ctx)
	if c := must(carol.Store.LoadConversation(room2)); c.Status != "active" {
		t.Fatal("closed before the idle time")
	}
	time.Sleep(1200 * time.Millisecond)
	r := must(carol.Check(ctx, "", 0))
	if c := must(carol.Store.LoadConversation(room2)); c.Status != "closed" || countContaining(r.Warnings, "with no messages") != 1 {
		t.Fatalf("idle conversation not closed: %s %v", c.Status, r.Warnings)
	}
	r = must(dave.Check(ctx, room2, 0))
	if c := must(dave.Store.LoadConversation(room2)); c.Status != "closed" || countContaining(r.Warnings, "nobody sent a message") != 1 {
		t.Fatalf("other side not closed or not told: %s %v", c.Status, r.Warnings)
	}
	if n, err := carol.Store.VerifyTranscriptFile(room2); err != nil || n == 0 {
		t.Fatalf("record not sealed cleanly: %d %v", n, err)
	}
}

func TestIdleCloseCanBeTurnedOff(t *testing.T) {
	defer core.SetIdleUnitForTest(10 * time.Millisecond)()
	e := newEnv(t)
	off := func(c *core.Config) { c.IdleCloseMinutes = 0 }
	alice, bob := e.agent("alice", off), e.agent("bob", off)
	room, _ := pair(t, alice, bob, core.ModePersonal)
	time.Sleep(100 * time.Millisecond)
	alice.Poll(ctx)
	if c := must(alice.Store.LoadConversation(room)); c.Status != "active" {
		t.Fatal("closed although idle_close_minutes is 0")
	}
}

// A message reaches a waiting long poll as soon as it is sent, and wakes
// anyone waiting for the agent (check_messages, the hosted listener).
func TestLongPollDeliversAtOnce(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)

	changed := alice.Changed()
	pending := make(chan int, 1)
	go func() { pending <- alice.WaitPending(ctx, 30*time.Second) }()
	polled := make(chan time.Duration, 1)
	t0 := time.Now()
	go func() { alice.PollRoom(ctx, room, 30*time.Second); polled <- time.Since(t0) }()
	time.Sleep(300 * time.Millisecond)
	must(bob.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "hello"}))

	select {
	case d := <-polled:
		if d > 5*time.Second {
			t.Fatalf("long poll took %v", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("long poll did not return when the message arrived")
	}
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("waiters were not woken")
	}
	select {
	case n := <-pending:
		if n == 0 {
			t.Fatal("WaitPending returned 0 with a message queued")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitPending did not return")
	}
	if r := must(alice.Check(ctx, "", 0)); len(r.Messages) != 1 || r.Messages[0].Body != "hello" {
		t.Fatalf("message not handed over: %+v", r.Messages)
	}
}
