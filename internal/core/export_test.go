package core

import (
	"context"
	"os"
)

// SendRawEnvelope lets tests play a malicious (but correctly paired) peer
// that sends arbitrary plaintext through the real encryption path.
func (a *Agent) SendRawEnvelope(ctx context.Context, room string, plain []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.Store.LoadConversation(room)
	if err != nil {
		return err
	}
	_, _, _, err = a.sealAndPost(ctx, c, plain)
	return err
}

// RewriteRecordForTest plays an attacker who holds this agent's keys and
// rewrites its record consistently (valid chain, valid seal).
func (a *Agent) RewriteRecordForTest(room string, edit func([]Record) []Record) error {
	recs, err := a.Store.ReadTranscript(room)
	if err != nil {
		return err
	}
	base := a.Store.recordBase(room)
	if err := os.Remove(a.Store.TranscriptPath(room)); err != nil {
		return err
	}
	os.Remove(a.Store.path("transcripts", room+".head"))
	a.Store.nmu.Lock()
	if a.Store.names == nil {
		a.Store.names = map[string]string{}
	}
	a.Store.names[room] = base
	a.Store.nmu.Unlock()
	for _, r := range edit(recs) {
		r.Hash = ""
		if _, err := a.Store.AppendRecord(room, r, nil); err != nil {
			return err
		}
	}
	a.markVerified(room)
	return nil
}
