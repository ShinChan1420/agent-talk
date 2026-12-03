package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func testAgent(t testing.TB, name string) *Agent {
	t.Helper()
	cfg := DefaultConfig()
	cfg.AgentName, cfg.DataDir, cfg.RelayURL = name, t.TempDir(), "http://127.0.0.1:1"
	a, err := OpenAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func helloFor(a *Agent, eph *ecdh.PrivateKey) *Hello {
	return &Hello{Name: a.ID.Name, SignPK: B64(a.ID.SignPK), DHPK: B64(a.ID.DHPK.Bytes()), EphPK: B64(eph.PublicKey().Bytes())}
}

// The conversation keys depend on the pair key of the one-time code: the
// same identities and ephemeral keys with a different code give different
// keys, so the X25519 secrets alone do not open the conversation.
func TestSessionKeysAreBoundToThePairKey(t *testing.T) {
	host, joiner := testAgent(t, "host"), testAgent(t, "joiner")
	eh, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ej, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pj, ph := []byte("joiner hello"), []byte("host hello")
	pair1, pair2 := RandomBytes(32), RandomBytes(32)

	derive := func(a *Agent, role string, eph *ecdh.PrivateKey, peer *Agent, peerEph *ecdh.PrivateKey, pk []byte) *Conversation {
		c := &Conversation{RoomID: "room", Role: role}
		if err := a.deriveSession(c, eph, helloFor(peer, peerEph), pj, ph, pk); err != nil {
			t.Fatal(err)
		}
		return c
	}
	h := derive(host, "host", eh, joiner, ej, pair1)
	j := derive(joiner, "joiner", ej, host, eh, pair1)
	if h.SendCK != j.RecvCK || h.RecvCK != j.SendCK {
		t.Fatal("both sides must derive the same keys from the same code")
	}
	other := derive(joiner, "joiner", ej, host, eh, pair2)
	if other.RecvCK == h.SendCK || other.SendCK == h.RecvCK {
		t.Fatal("session keys do not depend on the pair key")
	}
	if err := joiner.deriveSession(&Conversation{RoomID: "room", Role: "joiner"}, ej, helloFor(host, eh), pj, ph, nil); err == nil {
		t.Fatal("a session without a pair key was derived")
	}
	// The PSK is not the hello key itself (domain separation).
	if bytes.Equal(sessionPSK(pair1), pair1) {
		t.Fatal("session PSK equals the pair key")
	}
}

// A peer that does not mix in the pair key is refused at pairing, with a
// clear message, instead of failing on every message later.
func TestOlderPeerWithoutPairKeyBindingIsRefused(t *testing.T) {
	a := testAgent(t, "alice")
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := RandomBytes(32)
	plain, err := a.makeHello("joiner", ModePersonal, "inv", "room", eph, "", false)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := sealHello(key, plain, "inv", "room", "joiner")
	if _, _, err := openHello(key, sealed, "inv", "room", "joiner"); err != nil {
		t.Fatalf("current hello refused: %v", err)
	}
	h := Hello{V: 1, Role: "joiner", Name: "old", SignPK: B64(a.ID.SignPK), DHPK: B64(a.ID.DHPK.Bytes()), EphPK: B64(eph.PublicKey().Bytes()),
		Mode: ModePersonal, InviteID: "inv", RoomID: "room"} // no KDF: an older version
	h.SignWith(a.ID.SignSK)
	old, _ := jsonMarshal(h)
	sealed, _ = sealHello(key, old, "inv", "room", "joiner")
	if _, _, err := openHello(key, sealed, "inv", "room", "joiner"); err == nil || !strings.Contains(err.Error(), "older version") {
		t.Fatalf("older hello accepted: %v", err)
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// A peer that does not say who it is is refused at pairing.
func TestHelloWithoutARealNameIsRefused(t *testing.T) {
	a := testAgent(t, "alice")
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := RandomBytes(32)
	a.ID.Name = PlaceholderName
	plain, _ := a.makeHello("joiner", ModePersonal, "inv", "room", eph, "", false)
	sealed, _ := sealHello(key, plain, "inv", "room", "joiner")
	if _, _, err := openHello(key, sealed, "inv", "room", "joiner"); err == nil || !strings.Contains(err.Error(), "did not say who it is") {
		t.Fatalf("unnamed peer accepted: %v", err)
	}
	if _, err := a.CreateInviteFor(context.Background(), nil, ModePersonal, "", 1, ""); !errors.Is(err, ErrNoName) {
		t.Fatalf("unnamed agent created an invite: %v", err)
	}
}

// A peer without an Agent Card (an older version) or with a card that does
// not match its hello is refused at pairing.
func TestHelloWithoutAcceptableCardIsRefused(t *testing.T) {
	a := testAgent(t, "alice")
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	key := RandomBytes(32)
	for name, mutate := range map[string]func(*Hello){
		"no card":           func(h *Hello) { h.Card = nil },
		"card for someone":  func(h *Hello) { h.Card.Name = "mallory" },
		"no e2e extension":  func(h *Hello) { h.Card.Capabilities.Extensions = nil },
		"other A2A version": func(h *Hello) { h.Card.ProtocolVersion = "0.3" },
	} {
		plain, _ := a.makeHello("joiner", ModePersonal, "inv", "room", eph, "", false)
		var h Hello
		json.Unmarshal(plain, &h)
		mutate(&h)
		h.SignWith(a.ID.SignSK)
		b, _ := json.Marshal(h)
		sealed, _ := sealHello(key, b, "inv", "room", "joiner")
		if _, _, err := openHello(key, sealed, "inv", "room", "joiner"); err == nil {
			t.Errorf("%s: hello accepted", name)
		}
	}
}
