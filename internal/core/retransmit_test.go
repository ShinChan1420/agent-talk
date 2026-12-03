package core_test

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

func isMessagesGet(r *http.Request, room string) bool {
	return r.Method == "GET" && strings.Contains(r.URL.Path, room) && strings.HasSuffix(r.URL.Path, "/messages")
}

// captureFrom plays a relay that remembers the first frame sender posted in
// room; the returned func gives it (nil until seen).
func captureFrom(e *env, room string, sender *core.Agent) func() *core.StoredMessage {
	var got *core.StoredMessage
	e.hook.set(func(r *http.Request, status int, body []byte) []byte {
		if got == nil && isMessagesGet(r, room) {
			var mr core.MessagesResponse
			json.Unmarshal(body, &mr)
			for _, m := range mr.Messages {
				if m.Sender == core.B64(sender.ID.SignPK) {
					got = &m
					break
				}
			}
		}
		return body
	})
	return func() *core.StoredMessage { return got }
}

// serveExtra plays a relay that also serves m in room (when not already there).
func serveExtra(e *env, room string, m core.StoredMessage) {
	e.hook.set(func(r *http.Request, status int, body []byte) []byte {
		if !isMessagesGet(r, room) {
			return body
		}
		var mr core.MessagesResponse
		json.Unmarshal(body, &mr)
		for _, x := range mr.Messages {
			if x.Index == m.Index {
				return body
			}
		}
		mr.Messages = append(mr.Messages, m)
		b, _ := json.Marshal(mr)
		return b
	})
}

// A crash after the record line was written but before the conversation
// state was saved makes the relay's frame look new again. It must be
// processed once more without breaking the cross-side record check.
func TestRefetchAfterCrashIsHarmless(t *testing.T) {
	e := newEnv(t)
	carol, dave := e.agent("carol"), e.agent("dave")
	room, _ := pair(t, carol, dave, core.ModePersonal)
	captured := captureFrom(e, room, carol)
	snapshot := must(dave.Store.LoadConversation(room))
	must(carol.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "survives a crash"}))
	if res := must(dave.Check(ctx, room, 0)); len(res.Messages) != 1 || captured() == nil {
		t.Fatalf("setup: expected the message: %+v", res)
	}
	if err := dave.Store.SaveConversation(snapshot); err != nil {
		t.Fatal(err)
	}
	serveExtra(e, room, *captured())
	must(dave.Check(ctx, room, 0))
	e.hook.set(nil)
	if c := must(dave.Store.LoadConversation(room)); c.Status != "active" {
		t.Fatalf("re-fetch after a crash closed the conversation: %s", c.Status)
	}
	if err := dave.Close(ctx, room); err != nil {
		t.Fatal(err)
	}
	must(carol.Check(ctx, room, 0))
	for _, a := range []*core.Agent{carol, dave} {
		if _, q := a.Store.Quarantined(room); q {
			t.Fatalf("%s: re-processing after a crash broke the record cross-check", a.ID.Name)
		}
	}
}

// Anything other than an identical authenticated copy is still an attack and
// closes the conversation.
func TestReplayAndTamperStillClose(t *testing.T) {
	t.Run("conflicting frame at a used sequence number", func(t *testing.T) {
		e := newEnv(t)
		carol, dave := e.agent("carol"), e.agent("dave")
		room, _ := pair(t, carol, dave, core.ModePersonal)
		captured := captureFrom(e, room, carol)
		must(carol.Send(ctx, nil, core.SendInput{ConversationID: room, Kind: core.KindNote, Body: "the real one"}))
		must(dave.Check(ctx, room, 0))
		genuine := captured()
		if genuine == nil {
			t.Fatal("setup: no frame captured")
		}
		// Validly signed by carol's key and with a valid token, but different content at the same seq.
		cc := must(carol.Store.LoadConversation(room))
		codeKey, _ := core.UnB64(cc.CodeKey)
		forged := *genuine
		forged.Index += 1000
		forged.Nonce, forged.CT = core.B64(core.RandomBytes(12)), core.B64(core.RandomBytes(len(genuine.CT)))
		forged.Sig = core.B64(ed25519.Sign(carol.ID.SignSK, core.MessageSigBytes(room, forged.Sender, forged.Seq, forged.Nonce, forged.CT)))
		forged.Auth = core.MakeA2AToken(carol.ID.SignSK, cc.PeerSignPK, room, &core.MessagePost{Seq: forged.Seq, Nonce: forged.Nonce, CT: forged.CT}, codeKey)
		serveExtra(e, room, forged)
		res := must(dave.Check(ctx, room, 0))
		e.hook.set(nil)
		if len(res.Messages) != 0 || !strings.Contains(strings.Join(res.Warnings, " "), "reused a sequence number") {
			t.Fatalf("conflicting frame not caught: %+v", res)
		}
		if _, q := dave.Store.Quarantined(room); !q {
			t.Fatal("conflicting frame did not close the conversation")
		}
	})

	t.Run("frame from another conversation", func(t *testing.T) {
		e := newEnv(t)
		carol, dave, frank := e.agent("carol"), e.agent("dave"), e.agent("frank")
		room, _ := pair(t, carol, dave, core.ModePersonal)
		other, _ := pair(t, carol, frank, core.ModePersonal)
		captured := captureFrom(e, other, carol)
		must(carol.Send(ctx, nil, core.SendInput{ConversationID: other, Kind: core.KindNote, Body: "for frank only"}))
		must(frank.Check(ctx, other, 0))
		foreign := captured()
		if foreign == nil {
			t.Fatal("setup: no frame captured")
		}
		moved := *foreign
		moved.Index += 1000
		serveExtra(e, room, moved)
		res := must(dave.Check(ctx, room, 0))
		e.hook.set(nil)
		if len(res.Messages) != 0 {
			t.Fatalf("frame from another conversation was delivered: %+v", res)
		}
		if _, q := dave.Store.Quarantined(room); !q {
			t.Fatal("frame from another conversation did not close it")
		}
	})
}
