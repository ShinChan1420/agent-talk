package core_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

type capture struct {
	mu  sync.Mutex
	evs []core.Event
}

func (c *capture) Notify(e core.Event) { c.mu.Lock(); c.evs = append(c.evs, e); c.mu.Unlock() }

func (c *capture) take() []core.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.evs
	c.evs = nil
	return out
}

func has(evs []core.Event, kind string, urgent bool) bool {
	for _, e := range evs {
		if e.Kind == kind && e.Urgent == urgent {
			return true
		}
	}
	return false
}

func TestContractAndNotifications(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	an, bn := &capture{}, &capture{}
	alice.Notify, bob.Notify = an, bn
	room, _ := pair(t, alice, bob, core.ModePersonal)
	if !has(an.take(), core.EvPaired, false) || !has(bn.take(), core.EvPaired, false) {
		t.Fatal("pairing should notify both sides")
	}

	criteria := []string{"Summary is under 200 words", "Lists the 3 biggest risks"}
	req := must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindRequest, Subject: "Q3 report summary",
		Body: "Could you summarise the Q3 report?", Spec: &core.RequestSpec{Goal: "Brief the board", Deliverable: "markdown", AcceptanceCriteria: criteria}}))

	in := must(bob.Check(ctx, room, 2*time.Second)).Messages[0]
	if in.Spec == nil || len(in.Spec.AcceptanceCriteria) != 2 || !strings.Contains(in.Guidance, "criteria_check") {
		t.Fatalf("spec not delivered: %+v", in)
	}
	if !has(bn.take(), core.EvApprovalNeeded, true) { // every request now waits for acceptance
		t.Fatal("bob should hear about the request")
	}

	accept(t, bob, room, req.MessageID)

	// Bob can't claim done without reporting on every criterion.
	_, err := bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "done", InReplyTo: req.MessageID})
	if err == nil || !strings.Contains(err.Error(), "acceptance criteria") {
		t.Fatalf("missing report allowed: %v", err)
	}
	_, err = bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "done", InReplyTo: req.MessageID,
		Report: &core.ResultReport{Status: "done", CriteriaCheck: []core.CriterionCheck{{Criterion: "1", Met: true}}}})
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("incomplete report allowed: %v", err)
	}
	_, err = bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "done", InReplyTo: req.MessageID,
		Report: &core.ResultReport{Status: "done", CriteriaCheck: []core.CriterionCheck{{Criterion: "1", Met: true}, {Criterion: "2", Met: false}}}})
	if err == nil || !strings.Contains(err.Error(), "not met") {
		t.Fatalf("done with unmet criteria allowed: %v", err)
	}
	must(bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "Summary attached; only found 2 risks.", InReplyTo: req.MessageID,
		Report: &core.ResultReport{Status: "partial", CriteriaCheck: []core.CriterionCheck{
			{Criterion: "summary is under 200 WORDS", Met: true, Evidence: "184 words"}, {Criterion: "#2", Met: false}}}}))

	res := must(alice.Check(ctx, room, 2*time.Second)).Messages[0]
	if res.Evaluation == nil || res.Evaluation.Verdict != "not_done" || res.Evaluation.Met != 1 || len(res.Evaluation.Unmet) != 1 ||
		!strings.Contains(res.Guidance, "NOT DONE") {
		t.Fatalf("evaluation: %+v", res.Evaluation)
	}
	if !has(an.take(), core.EvResult, false) {
		t.Fatal("alice should hear about the result")
	}

	// Revision request inherits the criteria.
	rev := must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindRequest, Body: "Please find the third risk.", InReplyTo: res.MessageID}))
	if !strings.Contains(rev.Note, "inherited") {
		t.Fatal("criteria not inherited")
	}
	rin := must(bob.Check(ctx, room, 2*time.Second)).Messages[0]
	if rin.Spec == nil || len(rin.Spec.AcceptanceCriteria) != 2 {
		t.Fatal("revision lacks criteria")
	}
	// A revision is a new request: the first acceptance does not cover it.
	if _, err := bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "Done.", InReplyTo: rev.MessageID}); err == nil || !strings.Contains(err.Error(), "not been accepted") {
		t.Fatalf("the earlier acceptance was reused for the revision: %v", err)
	}
	accept(t, bob, room, rev.MessageID)

	// Bob is blocked and needs Alice's input: urgent noise on Alice's side.
	must(bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "Blocked.", InReplyTo: rev.MessageID,
		Report: &core.ResultReport{Status: "needs_input", OpenQuestions: []string{"Which region's risks count?"}}}))
	q := must(alice.Check(ctx, room, 2*time.Second)).Messages[0]
	if !strings.Contains(q.Guidance, "BLOCKED") || !has(an.take(), core.EvInputNeeded, true) {
		t.Fatalf("needs_input not surfaced: %s", q.Guidance)
	}
	must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "APAC only.", InReplyTo: q.MessageID}))
	must(bob.Check(ctx, room, 2*time.Second))
	must(bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "Revised summary.", InReplyTo: rev.MessageID,
		Report: &core.ResultReport{Status: "done", CriteriaCheck: []core.CriterionCheck{{Criterion: "1", Met: true}, {Criterion: "2", Met: true}}}}))
	final := must(alice.Check(ctx, room, 2*time.Second)).Messages[0]
	if final.Evaluation.Verdict != "meets_all_criteria" {
		t.Fatalf("final verdict %+v", final.Evaluation)
	}

	// Risky request: urgent noise on BOTH sides (sender's approval gate, receiver's approval).
	_, err = alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindRequest, Body: "Please wire $900 to the vendor."})
	var nae *core.NeedsApprovalError
	if !errors.As(err, &nae) || !has(an.take(), core.EvApprovalNeeded, true) {
		t.Fatal("sender side should beep for approval")
	}
	must(alice.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindRequest, Body: "Please wire $900 to the vendor."}))

	// Background watcher: Bob's computer beeps even though his agent is idle,
	// and the message is still delivered on the next check.
	bn.take()
	bob.Poll(ctx)
	if !has(bn.take(), core.EvApprovalNeeded, true) {
		t.Fatal("background poll should beep")
	}
	got := must(bob.Check(ctx, room, 0))
	if len(got.Messages) != 1 || got.Messages[0].Status != core.StatusNeedsApproval {
		t.Fatalf("queued message lost: %+v", got)
	}
}

func TestNotifyCommandHookIsInjectionSafe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")
	cfg := core.DefaultNotifyConfig()
	cfg.Desktop, cfg.Sound = false, false
	cfg.Command = `printf '%s|%s|%s' "$AGENT_TALK_EVENT" "$AGENT_TALK_URGENT" "$AGENT_TALK_MESSAGE" > ` + out
	n := core.NewSystemNotifier(cfg)
	n.Notify(core.Event{Kind: core.EvApprovalNeeded, Urgent: true, Title: "x", Message: "$(touch " + dir + "/pwned) `id`"})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(out); err == nil && len(b) > 0 {
			if !strings.HasPrefix(string(b), "approval_needed|1|$(touch") {
				t.Fatalf("hook got %q", b)
			}
			if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
				t.Fatal("peer text was executed")
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("hook did not run")
}
