package core_test

import (
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// Acceptance covers exactly the request the person saw. A revised or
// otherwise modified request is a new message and needs a new acceptance;
// reusing the accepted request's id for different content closes the
// conversation (TestReplayAndTamperStillClose).
func TestModifiedRequestNeedsNewAcceptance(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)

	first := must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindRequest, Body: "Please summarise the notes.",
		Spec: &core.RequestSpec{Goal: "a summary", AcceptanceCriteria: []string{"under 50 words"}}}))
	must(bob.Check(ctx, room, 2*time.Second))
	accept(t, bob, room, first.MessageID)
	res := must(bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "Short summary.", InReplyTo: first.MessageID,
		Report: &core.ResultReport{Status: core.ReportDone, CriteriaCheck: []core.CriterionCheck{{Criterion: "1", Met: true, Evidence: "2 words"}}}}))
	must(alice.Check(ctx, room, 2*time.Second))

	// A materially different revision of the same task.
	rev := must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindRequest,
		Body: "Now also email the summary to the whole company.", InReplyTo: res.MessageID}))
	got := must(bob.Check(ctx, room, 2*time.Second))
	if len(got.Messages) != 1 || got.Messages[0].MessageID != rev.MessageID || got.Messages[0].Status != core.StatusNeedsApproval {
		t.Fatalf("the revision must wait for a new acceptance: %+v", got.Messages)
	}
	if _, err := bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindResult, Body: "Sent.", InReplyTo: rev.MessageID,
		Report: &core.ResultReport{Status: core.ReportDone, CriteriaCheck: []core.CriterionCheck{{Criterion: "1", Met: true, Evidence: "sent"}}}}); err == nil ||
		!strings.Contains(err.Error(), "not been accepted") {
		t.Fatalf("the earlier acceptance was reused for a modified request: %v", err)
	}
	accept(t, bob, room, rev.MessageID)
}
