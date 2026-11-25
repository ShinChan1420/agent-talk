package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// SendRawEnvelope lets tests play a malicious (but correctly paired) peer:
// an envelope is sent the way a real sender would encode it on this
// conversation (as an A2A payload on the A2A wire); anything that is not an
// envelope is sent as raw plaintext.
func (a *Agent) SendRawEnvelope(ctx context.Context, room string, plain []byte) error {
	a.mu.Lock()
	c, err := a.Store.LoadConversation(room)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	var env Envelope
	if c.A2AWire && json.Unmarshal(plain, &env) == nil && env.A2A == nil && env.ID != "" {
		p := a2aFor(c.RoomID, &env, nil)
		if env.V != 1 { // a wrong envelope version is a wrong A2A version on this wire
			p.Version = fmt.Sprint(env.V)
		}
		plain, _ = json.Marshal(p)
	}
	return a.SendRawPlain(ctx, room, plain)
}

// SendRawPlain sends arbitrary plaintext through the real encryption path.
func (a *Agent) SendRawPlain(ctx context.Context, room string, plain []byte) error {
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

func init() {
	// Policy files are normally required to be root-owned. Test files are
	// owned by whoever runs the tests, so for non-root runs check only the
	// "writable by others" rule.
	// Windows (Geteuid is -1) uses ACLs, which TestWindowsPolicyACL covers.
	if runtime.GOOS == "windows" {
		policyOwnerCheck = func(string) error { return nil }
	} else if os.Geteuid() > 0 {
		policyOwnerCheck = func(path string) error {
			for _, p := range []string{path, filepath.Dir(path)} {
				st, err := os.Stat(p)
				if err != nil {
					return err
				}
				if st.Mode().Perm()&0o022 != 0 {
					return errors.New(p + " is writable by non-root users")
				}
			}
			return nil
		}
	}
}

// SetIdleUnitForTest makes one idle_close "minute" last d.
func SetIdleUnitForTest(d time.Duration) (restore func()) {
	old := idleUnit
	idleUnit = d
	return func() { idleUnit = old }
}
