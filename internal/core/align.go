package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Cross-side alignment check (hard-coded).
//
// Only Agent Talk writes records, but if anything ever made one side's record
// differ from the other's, the two would no longer describe the same
// conversation. So every AlignEvery messages, and just before closing, each
// side sends the other a digest of its record:
//
//	mine:   hash chain over every message it SENT   (message id + ciphertext hash)
//	theirs: hash chain over every message it RECEIVED
//
// Ciphertext hashes are identical on both computers, so honest records
// always agree. If they don't, the conversation is killed on both sides.

// KindAlign is the internal control message carrying the digests.
const KindAlign = "record_alignment"

var AlignEvery uint64 = 10

type alignBody struct {
	SentCount  int    `json:"sent_count"`
	SentDigest string `json:"sent_digest"`
	RecvCount  int    `json:"recv_count"`
	RecvDigest string `json:"recv_digest"`
	// From the encryption protocol, not the record: the next sequence
	// number expected from the peer, i.e. everything below it was decrypted.
	RecvUpToSeq uint64 `json:"recv_up_to_seq"`
}

// recordDigest chains the message records of one direction, up to limit
// messages (limit < 0 means all). It returns how many were included.
func recordDigest(recs []Record, event string, limit int) (int, string) {
	h := sha256.Sum256([]byte("agent-talk/align/v1")) // same seed on both sides
	n := 0
	// A crash after a record was written but before the conversation state
	// was saved processes that message again, so its line can appear twice.
	counted := map[string]bool{}
	for _, r := range recs {
		k := r.MessageID + "|" + r.CTSHA256
		if r.Event != event || r.MessageID == "" || r.CTSHA256 == "" || counted[k] {
			continue
		}
		counted[k] = true
		if limit >= 0 && n >= limit {
			break
		}
		h = sha256.Sum256([]byte(hex.EncodeToString(h[:]) + "|" + r.MessageID + "|" + r.CTSHA256))
		n++
	}
	return n, hex.EncodeToString(h[:])
}

// recordDigestBelowSeq chains one direction's messages whose sequence number
// is below maxSeq.
func recordDigestBelowSeq(recs []Record, event string, maxSeq uint64) (int, string) {
	var sel []Record
	for _, r := range recs {
		if r.Event == event && r.MessageID != "" && r.CTSHA256 != "" && r.Seq < maxSeq {
			sel = append(sel, r)
		}
	}
	return recordDigest(sel, event, -1)
}

// sendAlignment sends this side's digests. Caller holds mu.
func (a *Agent) sendAlignment(ctx context.Context, c *Conversation) error {
	recs, err := a.Store.ReadTranscript(c.RoomID)
	if err != nil {
		return err
	}
	var b alignBody
	b.SentCount, b.SentDigest = recordDigest(recs, "sent", -1)
	b.RecvCount, b.RecvDigest = recordDigest(recs, "received", -1)
	b.RecvUpToSeq = c.RecvSeq
	body, _ := json.Marshal(b)
	env := Envelope{V: 1, ID: B64(RandomBytes(12)), Kind: KindAlign, Body: string(body), SentAt: time.Now().UTC().Format(time.RFC3339), SenderName: a.ID.Name}
	plain := encodeMessage(c, &env, nil)
	if _, _, _, err := a.sealAndPost(ctx, c, plain); err != nil {
		return err
	}
	c.Requests[env.ID] = &RequestState{Direction: "out", Status: "sent", Kind: KindAlign}
	_ = a.Store.SaveConversation(c)
	a.record(c, Record{Event: "alignment_sent", Note: fmt.Sprintf("sent record digest to %s: %d sent, %d received", c.PeerName, b.SentCount, b.RecvCount)})
	return nil
}

var errMisaligned = errors.New("the two sides' records of this conversation do not match")

// receiveAlignment compares the peer's digests with our own record.
// Caller holds mu. An error closes the conversation.
func (a *Agent) receiveAlignment(c *Conversation, env *Envelope) (*Incoming, error) {
	var b alignBody
	if err := json.Unmarshal([]byte(env.Body), &b); err != nil || b.SentCount < 0 || b.RecvCount < 0 {
		return nil, errors.New("malformed record-alignment message")
	}
	recs, err := a.Store.ReadTranscript(c.RoomID)
	if err != nil {
		return nil, err
	}
	// What they sent must be exactly what we received, and what they
	// received must be the first part of what we sent.
	// Everything they sent before this check has been processed here (the
	// protocol delivers in order), so our received record must match exactly.
	n, d := recordDigest(recs, "received", -1)
	if n != b.SentCount || d != b.SentDigest {
		return nil, fmt.Errorf("%w: they recorded sending %d message(s), we recorded receiving %d, or the messages differ", errMisaligned, b.SentCount, n)
	}
	// They decrypted all our messages below RecvUpToSeq: their record must
	// hold exactly those.
	n, d = recordDigestBelowSeq(recs, "sent", b.RecvUpToSeq)
	if n != b.RecvCount || d != b.RecvDigest {
		return nil, fmt.Errorf("%w: they decrypted %d of our message(s) but their record holds %d, or the messages differ", errMisaligned, n, b.RecvCount)
	}
	c.Requests[env.ID] = &RequestState{Direction: "in", Status: "info", Kind: KindAlign}
	a.record(c, Record{Event: "alignment_ok", Note: fmt.Sprintf("records match %s's: %d and %d message(s)", c.PeerName, b.SentCount, b.RecvCount)})
	return nil, nil // nothing for the agent to see
}
