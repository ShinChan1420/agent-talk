package core

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"testing"
)

// FuzzIngestFrame plays a relay serving frames in a paired conversation. In
// signed mode the harness signs and token-wraps the fuzzed frame with the
// sender's real keys, so sequence, gap, replay, duplicate and decryption
// handling get authenticated input; otherwise the raw signature and token are
// fuzzed too. Each run serves the fuzzed frame, the genuine frame, then the
// fuzzed frame again. Only the genuine content is ever accepted, exactly once,
// and every rejected or duplicate frame leaves the session unchanged.
func FuzzIngestFrame(f *testing.F) {
	// Fixed keys: every fuzz worker must rebuild the same session as the seeds.
	fixed := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	host, joiner := testAgent(f, "host"), testAgent(f, "joiner")
	for i, a := range []*Agent{host, joiner} {
		a.ID.SignSK = ed25519.NewKeyFromSeed(fixed(byte(10 * (i + 1))))
		a.ID.SignPK = a.ID.SignSK.Public().(ed25519.PublicKey)
		a.ID.DHSK, _ = ecdh.X25519().NewPrivateKey(fixed(byte(10*(i+1) + 1)))
		a.ID.DHPK = a.ID.DHSK.PublicKey()
	}
	eh, _ := ecdh.X25519().NewPrivateKey(fixed(3))
	ej, _ := ecdh.X25519().NewPrivateKey(fixed(4))
	derive := func(a *Agent, role string, eph *ecdh.PrivateKey, peer *Agent, peerEph *ecdh.PrivateKey) *Conversation {
		c := &Conversation{RoomID: "room", Role: role, Requests: map[string]*RequestState{}}
		hello := helloFor(peer, peerEph)
		hello.Card = peer.Card() // as in real pairing: A2A wire, and the peer's JWT scheme makes every frame need a token
		if err := a.deriveSession(c, eph, hello, []byte("joiner hello"), []byte("host hello"), fixed(5)); err != nil {
			f.Fatal(err)
		}
		c.Status = "active"
		return c
	}
	h, j := derive(host, "host", eh, joiner, ej), derive(joiner, "joiner", ej, host, eh)
	if err := joiner.Store.SaveConversation(j); err != nil {
		f.Fatal(err)
	}
	sender := B64(host.ID.SignPK)
	codeKey, _ := UnB64(h.CodeKey)
	sign := func(seq uint64, nonce, ct string) (sig, auth string) {
		sig = B64(ed25519.Sign(host.ID.SignSK, MessageSigBytes("room", sender, seq, nonce, ct)))
		return sig, MakeA2AToken(host.ID.SignSK, B64(joiner.ID.SignPK), "room", &MessagePost{Seq: seq, Nonce: nonce, CT: ct}, codeKey)
	}

	// The genuine first frame, sealed as sealAndPost does but with a fixed nonce
	// (Seal picks a random one), so every fuzz worker builds the same frame.
	env := &Envelope{V: 1, ID: "m1", Kind: KindNote, Body: "hello", SentAt: "2026-12-03T00:00:00Z", SenderName: "host"}
	ck, _ := UnB64(h.SendCK)
	mk, _ := ChainStep(ck)
	aead, err := gcm(mk)
	if err != nil {
		f.Fatal(err)
	}
	nonce := fixed(6)[:aead.NonceSize()]
	ct := aead.Seal(nil, nonce, padPlaintext(encodeMessage(h, env, nil)), MessageAAD("room", sender, 0))
	genuine := StoredMessage{Index: 1, Sender: sender, Seq: 0, Nonce: B64(nonce), CT: B64(ct)}
	genuine.Sig, genuine.Auth = sign(0, genuine.Nonce, genuine.CT)
	sameContent := func(m StoredMessage) bool {
		n, _ := UnB64(m.Nonce)
		c, _ := UnB64(m.CT)
		return m.Seq == 0 && bytes.Equal(n, nonce) && bytes.Equal(c, ct)
	}

	f.Add(true, genuine.Seq, genuine.Nonce, genuine.CT, "", "")
	f.Add(true, uint64(1), genuine.Nonce, genuine.CT, "", "")
	f.Add(true, uint64(3), genuine.Nonce, genuine.CT, "", "")
	f.Add(true, genuine.Seq, genuine.Nonce, genuine.CT+"A", "", "")
	f.Add(false, genuine.Seq, genuine.Nonce, genuine.CT, genuine.Sig, "")
	f.Add(false, uint64(5000), "", "", "", "")
	saved, _ := json.Marshal(j)

	f.Fuzz(func(t *testing.T, signed bool, seq uint64, nonce, ct, sig, auth string) {
		var c Conversation
		if err := json.Unmarshal(saved, &c); err != nil {
			t.Fatal(err)
		}
		fuzzed := StoredMessage{Index: 2, Sender: sender, Seq: seq, Nonce: nonce, CT: ct, Sig: sig, Auth: auth}
		if signed {
			fuzzed.Sig, fuzzed.Auth = sign(seq, nonce, ct)
		}
		accepted := 0
		for _, m := range []StoredMessage{fuzzed, genuine, fuzzed} {
			recvCK, recvSeq, skipped, seen := c.RecvCK, c.RecvSeq, len(c.Skipped), len(c.Seen)
			if _, err := joiner.processMessage(&c, m); err != nil {
				if c.RecvCK != recvCK || c.RecvSeq != recvSeq || len(c.Skipped) != skipped || len(c.Seen) != seen {
					t.Fatalf("a rejected or duplicate frame changed the session: %v", err)
				}
				continue
			}
			if !sameContent(m) {
				t.Fatalf("accepted content that is not the genuine frame's: %+v", m)
			}
			accepted++
		}
		if accepted != 1 {
			t.Fatalf("the genuine content was accepted %d times, want exactly once", accepted)
		}
	})
}
