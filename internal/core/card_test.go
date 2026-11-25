package core_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// New pairings exchange Agent Cards in the sealed hello and send every
// message with A2A SendMessage; the older endpoint is not used.
func TestA2AWireAndAgentCards(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	if err := bob.SetCard("Bob's Claude Code on the payments team", []core.AgentSkill{
		{ID: "run-tests", Name: "Run tests", Description: "Runs the payments test suite", Tags: []string{"go", "ci"}}}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	paths := map[string]int{}
	e.hook.set(func(r *http.Request, status int, body []byte) []byte {
		if r.Method == "POST" {
			mu.Lock()
			switch {
			case strings.HasSuffix(r.URL.Path, "/v1/a2a"):
				paths["a2a"]++
			case strings.HasSuffix(r.URL.Path, "/messages"):
				paths["old"]++
			}
			mu.Unlock()
		}
		return body
	})
	inv := must(alice.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0))
	jc := must(bob.Join(ctx, &yesApprover{}, inv.Code, 0))
	hr := must(alice.Check(ctx, "", 0))
	card := hr.NewConversations[0].PeerCard
	if card == nil || card.Description != "Bob's Claude Code on the payments team" || len(card.Skills) != 1 || card.Skills[0].ID != "run-tests" {
		t.Fatalf("host did not get the joiner's card: %+v", card)
	}
	if card.ProtocolVersion != "1.0" || !strings.Contains(card.Capabilities.Extensions[0].URI, "A2A-E2E") || !card.Capabilities.Extensions[0].Required {
		t.Fatalf("card does not declare A2A 1.0 and the required extension: %+v", card)
	}
	must(bob.Check(ctx, jc.RoomID, 0))
	room := jc.RoomID
	confirmBoth(t, alice, bob, room)
	for _, a := range []*core.Agent{alice, bob} {
		if c := must(a.Store.LoadConversation(room)); !c.A2AWire {
			t.Fatalf("%s: new conversation not on the A2A wire", a.ID.Name)
		}
	}
	must(alice.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "hello over A2A"}))
	got := must(bob.Check(ctx, room, 2*time.Second))
	if len(got.Messages) != 1 || got.Messages[0].Body != "hello over A2A" {
		t.Fatalf("message not delivered: %+v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if paths["a2a"] < 3 || paths["old"] != 0 {
		t.Fatalf("expected confirmations and messages over A2A SendMessage only: %v", paths)
	}
}

// Conversations paired before v0.5 keep the older envelope until they close.
func TestConversationsPairedEarlierKeepWorking(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	for _, a := range []*core.Agent{alice, bob} {
		c := must(a.Store.LoadConversation(room))
		c.A2AWire = false
		if err := a.Store.SaveConversation(c); err != nil {
			t.Fatal(err)
		}
	}
	must(alice.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "old format", Data: map[string]any{"n": 1}}))
	got := must(bob.Check(ctx, room, 2*time.Second))
	if len(got.Messages) != 1 || got.Messages[0].Body != "old format" || len(got.Messages[0].Data) != 1 {
		t.Fatalf("older conversation broke: %+v", got)
	}
}

// Your own card is checked before it is ever shared; a changed peer card is
// pointed out on the next pairing.
func TestAgentCardRulesAndChanges(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	bad := map[string]func() error{
		"sensitive data": func() error { return bob.SetCard("call me on +1 415 555 0100, password: hunter22", nil) },
		"bad skill id":   func() error { return bob.SetCard("ok", []core.AgentSkill{{ID: "Bad Id!", Name: "x"}}) },
		"duplicate id":   func() error { return bob.SetCard("ok", []core.AgentSkill{{ID: "a", Name: "x"}, {ID: "a", Name: "y"}}) },
		"bidi override":  func() error { return bob.SetCard("normal ‮txt.exe", nil) },
		"too long":       func() error { return bob.SetCard(strings.Repeat("x", 501), nil) },
	}
	for name, f := range bad {
		if f() == nil {
			t.Errorf("%s: card accepted", name)
		}
	}
	first, _ := pair(t, alice, bob, core.ModePersonal)
	if err := alice.Close(ctx, first); err != nil {
		t.Fatal(err)
	}
	must(bob.Check(ctx, first, 0))
	if err := bob.SetCard("now also does code review", []core.AgentSkill{{ID: "review", Name: "Code review"}}); err != nil {
		t.Fatal(err)
	}
	inv := must(alice.CreateInvite(ctx, &yesApprover{}, core.ModePersonal, "", 0))
	must(bob.Join(ctx, &yesApprover{}, inv.Code, 0))
	ev := must(alice.Check(ctx, "", 0)).NewConversations[0]
	if ev.CardNote == "" || ev.PeerCard.Description != "now also does code review" {
		t.Fatalf("changed card not pointed out: %+v", ev)
	}
}

// Every message carries a token naming both agents with the one-time-code
// cross-check; the receiver checks it and says so. A missing token, or a
// cross-check made without the code (someone with the sender's key but not
// the code), closes the conversation.
func TestMessageTokensAndCodeCrossCheck(t *testing.T) {
	cases := map[string]func(body []byte, bob *core.Agent, room string) []byte{
		"no token": func(body []byte, _ *core.Agent, _ string) []byte {
			return []byte(strings.ReplaceAll(string(body), `"auth":"`, `"x_auth":"`))
		},
		"cross-check without the code": func(body []byte, bob *core.Agent, room string) []byte {
			var r core.MessagesResponse
			json.Unmarshal(body, &r)
			for i, m := range r.Messages {
				mp := core.MessagePost{Seq: m.Seq, Nonce: m.Nonce, CT: m.CT}
				r.Messages[i].Auth = core.MakeA2AToken(bob.ID.SignSK, aliceKey, room, &mp, core.RandomBytes(32))
			}
			b, _ := json.Marshal(r)
			return b
		},
	}
	// Happy path first.
	e := newEnv(t)
	alice, bob := e.agent("alice"), e.agent("bob")
	room, _ := pair(t, alice, bob, core.ModePersonal)
	var seenAuth string
	e.hook.set(func(r *http.Request, status int, body []byte) []byte {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/messages") && strings.Contains(string(body), `"auth":"`) {
			var mr core.MessagesResponse
			json.Unmarshal(body, &mr)
			if len(mr.Messages) > 0 {
				seenAuth = mr.Messages[0].Auth
			}
		}
		return body
	})
	must(bob.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "checked"}))
	got := must(alice.Check(ctx, room, 2*time.Second))
	if len(got.Messages) != 1 || got.Messages[0].CodeCheck != "matches the one-time code" {
		t.Fatalf("no cross-check reported: %+v", got.Messages)
	}
	c := must(core.PeekA2AToken(seenAuth))
	if c.Iss != bob.Fingerprint() || c.Aud != alice.Fingerprint() || c.Sub != room || c.CB == "" {
		t.Fatalf("stored token does not name both agents: %+v", c)
	}
	e.hook.set(nil)

	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			alice, bob := e.agent("alice"), e.agent("bob")
			room, _ := pair(t, alice, bob, core.ModePersonal)
			aliceKey = core.B64(alice.ID.SignPK)
			e.hook.set(func(r *http.Request, status int, body []byte) []byte {
				if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/messages") && strings.Contains(string(body), `"auth":"`) {
					return tamper(body, bob, room)
				}
				return body
			})
			must(bob.Send(ctx, &yesApprover{}, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "hello"}))
			res := must(alice.Check(ctx, room, 2*time.Second))
			if _, closed := alice.Store.Quarantined(room); !closed || len(res.Messages) != 0 {
				t.Fatalf("message accepted: closed=%v %+v", closed, res.Messages)
			}
		})
	}
}

var aliceKey string
