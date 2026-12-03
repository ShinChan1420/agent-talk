package core

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
)

// FuzzIngestFrame plays a relay serving any frame in a paired conversation:
// signature, token, code binding, sequence and decryption checks. Whatever
// arrives, processMessage never panics and never moves the ratchet for a
// rejected frame; only the genuine frame is accepted, once, and an identical
// copy of it afterwards is a harmless duplicate.
func FuzzIngestFrame(f *testing.F) {
	host, joiner := testAgent(f, "host"), testAgent(f, "joiner")
	eh, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ej, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pairKey := RandomBytes(32)
	derive := func(a *Agent, role string, eph *ecdh.PrivateKey, peer *Agent, peerEph *ecdh.PrivateKey) *Conversation {
		c := &Conversation{RoomID: "room", Role: role, Requests: map[string]*RequestState{}}
		hello := helloFor(peer, peerEph)
		hello.Card = peer.Card() // as in real pairing: A2A wire, and the peer's JWT scheme makes every frame need a token
		if err := a.deriveSession(c, eph, hello, []byte("joiner hello"), []byte("host hello"), pairKey); err != nil {
			f.Fatal(err)
		}
		c.Status = "active"
		return c
	}
	h, j := derive(host, "host", eh, joiner, ej), derive(joiner, "joiner", ej, host, eh)
	if err := joiner.Store.SaveConversation(j); err != nil {
		f.Fatal(err)
	}

	// The genuine first frame, sealed exactly as sealAndPost does.
	env := &Envelope{V: 1, ID: "m1", Kind: KindNote, Body: "hello", SentAt: "2026-12-03T00:00:00Z", SenderName: "host"}
	ck, _ := UnB64(h.SendCK)
	mk, _ := ChainStep(ck)
	sender := B64(host.ID.SignPK)
	nonce, ct, err := Seal(mk, padPlaintext(encodeMessage(h, env, nil)), MessageAAD("room", sender, 0))
	if err != nil {
		f.Fatal(err)
	}
	genuine := StoredMessage{Index: 1, Sender: sender, Seq: 0, Nonce: B64(nonce), CT: B64(ct)}
	genuine.Sig = B64(ed25519.Sign(host.ID.SignSK, MessageSigBytes("room", sender, 0, genuine.Nonce, genuine.CT)))
	codeKey, _ := UnB64(h.CodeKey)
	genuine.Auth = MakeA2AToken(host.ID.SignSK, B64(joiner.ID.SignPK), "room", &MessagePost{Seq: 0, Nonce: genuine.Nonce, CT: genuine.CT}, codeKey)

	f.Add(genuine.Seq, genuine.Nonce, genuine.CT, genuine.Sig, genuine.Auth)
	f.Add(uint64(1), genuine.Nonce, genuine.CT, genuine.Sig, genuine.Auth)
	f.Add(genuine.Seq, genuine.Nonce, genuine.CT+"A", genuine.Sig, genuine.Auth)
	f.Add(genuine.Seq, genuine.Nonce, genuine.CT, genuine.Sig, "")
	f.Add(uint64(5000), "", "", "", "")
	saved, _ := json.Marshal(j)

	f.Fuzz(func(t *testing.T, seq uint64, nonce, ct, sig, auth string) {
		var c Conversation
		json.Unmarshal(saved, &c)
		m := StoredMessage{Index: 1, Sender: sender, Seq: seq, Nonce: nonce, CT: ct, Sig: sig, Auth: auth}
		isGenuine := m == genuine
		recvCK, recvSeq, skipped := c.RecvCK, c.RecvSeq, len(c.Skipped)
		_, err := joiner.processMessage(&c, m)
		if err != nil {
			if c.RecvCK != recvCK || c.RecvSeq != recvSeq || len(c.Skipped) != skipped || len(c.Seen) != 0 {
				t.Fatalf("a rejected frame changed the session: %v", err)
			}
			if isGenuine {
				t.Fatalf("the genuine frame was rejected: %v", err)
			}
			return
		}
		if !isGenuine {
			t.Fatalf("accepted a frame that is not the genuine one: %+v", m)
		}
		recvCK, recvSeq = c.RecvCK, c.RecvSeq
		if _, err := joiner.processMessage(&c, m); !errors.Is(err, errDuplicate) || c.RecvCK != recvCK || c.RecvSeq != recvSeq {
			t.Fatalf("an identical copy was not a harmless duplicate: %v", err)
		}
	})
}
