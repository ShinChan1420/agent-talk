package core_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

func TestRecordsStayAlignedInANormalConversation(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	for i := 0; i < 25; i++ {
		must(alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: fmt.Sprintf("a%d", i)}))
		must(bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: fmt.Sprintf("b%d", i)}))
		must(alice.Check(ctx, room, 0))
		must(bob.Check(ctx, room, 0))
	}
	for _, a := range []*core.Agent{alice, bob} {
		if c := must(a.Store.LoadConversation(room)); c.Status != "active" {
			t.Fatalf("%s: honest conversation closed: %s", a.ID.Name, c.Status)
		}
		if !strings.Contains(transcriptText(t, a, room), "records match") {
			t.Fatalf("%s: no alignment check happened", a.ID.Name)
		}
	}
	// Closing sends a final check; both sides seal cleanly.
	if err := alice.Close(ctx, room); err != nil {
		t.Fatal(err)
	}
	must(bob.Check(ctx, room, 0))
	for _, a := range []*core.Agent{alice, bob} {
		if _, q := a.Store.Quarantined(room); q {
			t.Fatalf("%s: clean close was treated as misalignment", a.ID.Name)
		}
	}
}

// An attacker with Alice's keys rewrites her record cleanly (valid chain and
// seal) to drop a message she received. Locally it verifies, but Bob's record
// disagrees, so the conversation is killed on both sides.
func TestMisalignedRecordsKillTheConversation(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	must(bob.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "the inconvenient message"}))
	must(alice.Check(ctx, room, 2*time.Second))

	if err := alice.RewriteRecordForTest(room, func(rs []core.Record) []core.Record {
		var out []core.Record
		for _, r := range rs {
			if r.Event == "received" && strings.Contains(r.Body, "inconvenient") {
				continue
			}
			out = append(out, r)
		}
		return out
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Store.VerifyTranscriptFile(room); err != nil {
		t.Fatalf("setup: rewritten record should verify locally: %v", err)
	}
	takeAlerts()
	// Alice keeps talking; her next alignment check carries her (edited) view.
	for i := 0; i < 12; i++ {
		if _, err := alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: fmt.Sprintf("n%d", i)}); err != nil {
			break
		}
	}
	res := must(bob.Check(ctx, room, 2*time.Second))
	if !strings.Contains(strings.Join(res.Warnings, " "), core.TamperWarning) || !strings.Contains(strings.Join(res.Warnings, " "), "do not match") {
		t.Fatalf("bob not warned about misaligned records: %v", res.Warnings)
	}
	if _, q := bob.Store.Quarantined(room); !q {
		t.Fatal("bob kept a misaligned conversation open")
	}
	ares := must(alice.Check(ctx, room, 0))
	if !strings.Contains(strings.Join(ares.Warnings, " "), core.TamperWarning) {
		t.Fatalf("alice not warned: %v", ares.Warnings)
	}
	if _, err := alice.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "x"}); err == nil {
		t.Fatal("alice can still send")
	}
}
