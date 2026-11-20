package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Integrity rule (hard-coded): before every action, and on every poll, the
// conversation's sealed state file and its encrypted record are checked. If
// ANYTHING was modified outside Agent Talk, or a message arrives tampered,
// forged, replayed or out of protocol, the conversation is closed at once on
// both sides, quarantined forever, and the human is alerted.

// TamperWarning is shown to the human, word for word, whenever a
// conversation is closed because something was modified.
const TamperWarning = "⚠️ WARNING: Someone is trying to modify the conversation, please be aware of this. Out of security rule, we cannot continue with this conversation any more."

// Alert shows a blocking desktop alert (best effort; tests replace it).
var Alert = func(title, message string) { go DesktopDialog{}.Alert(title, message) }

var ErrQuarantined = errors.New("this conversation was closed because something was modified; it can never be reopened")

type quarantineEntry struct {
	Reason string `json:"reason"`
	At     string `json:"at"`
}

func (s *Store) loadQuarantine() map[string]quarantineEntry {
	q := map[string]quarantineEntry{}
	if err := s.readSealed("quarantine.json", &q); err != nil && !errors.Is(err, os.ErrNotExist) {
		// The quarantine list itself was edited: treat every conversation as suspect.
		q["*"] = quarantineEntry{Reason: "quarantine list was modified", At: time.Now().UTC().Format(time.RFC3339)}
	}
	return q
}

func (s *Store) Quarantined(id string) (string, bool) {
	q := s.loadQuarantine()
	if e, ok := q[id]; ok {
		return e.Reason, true
	}
	if e, ok := q["*"]; ok {
		return e.Reason, true
	}
	return "", false
}

type verifiedStat struct {
	size  int64
	mtime time.Time
	count int
}

// checkIntegrity verifies one conversation. The full transcript check is
// skipped when the file is byte-for-byte where Agent Talk last left it.
func (a *Agent) checkIntegrity(id string) error {
	// Never look at a record while this process is appending to it.
	a.Store.amu.Lock()
	defer a.Store.amu.Unlock()
	if reason, q := a.Store.Quarantined(id); q {
		return fmt.Errorf("%w (%s)", ErrQuarantined, reason)
	}
	if _, err := a.Store.LoadConversation(id); err != nil {
		if errors.Is(err, ErrTampered) {
			return err
		}
		return nil // missing conversation: not an integrity problem
	}
	if a.Store.RecordsDir == "" {
		return nil
	}
	h, err := a.Store.loadHead(id)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(a.Store.TranscriptPath(id)); statErr == nil {
			return fmt.Errorf("%w: record exists without its sealed head", ErrTampered)
		}
		return nil
	}
	if err != nil {
		return err
	}
	st, err := os.Stat(a.Store.TranscriptPath(id))
	if err != nil {
		if h.Count > 0 {
			return fmt.Errorf("%w: the record file is missing", ErrTampered)
		}
		return nil
	}
	a.vmu.Lock()
	prev, ok := a.verified[id]
	a.vmu.Unlock()
	if ok && prev.size == st.Size() && prev.mtime.Equal(st.ModTime()) && prev.count == h.Count {
		return nil
	}
	if _, err := a.Store.verifyTranscriptLocked(id); err != nil {
		return err
	}
	a.markVerifiedLocked(id)
	return nil
}

func (a *Agent) markVerified(id string) {
	a.Store.amu.Lock()
	defer a.Store.amu.Unlock()
	a.markVerifiedLocked(id)
}

func (a *Agent) markVerifiedLocked(id string) {
	st, err := os.Stat(a.Store.TranscriptPath(id))
	h, herr := a.Store.loadHead(id)
	if err != nil || herr != nil {
		return
	}
	a.vmu.Lock()
	if a.verified == nil {
		a.verified = map[string]verifiedStat{}
	}
	a.verified[id] = verifiedStat{size: st.Size(), mtime: st.ModTime(), count: h.Count}
	a.vmu.Unlock()
}

// guard runs the integrity check and, on failure, closes immediately.
func (a *Agent) guard(ctx context.Context, id string) error {
	err := a.checkIntegrity(id)
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrQuarantined) {
		return err
	}
	a.emergencyClose(ctx, id, err.Error())
	return fmt.Errorf("%s\n\nShow this warning to your user word for word. Do not try to continue, reopen or repair this conversation. (Technical detail: %s)", TamperWarning, err)
}

// emergencyClose closes a conversation because something was modified.
// It does not trust the (possibly modified) conversation file.
func (a *Agent) emergencyClose(ctx context.Context, id, reason string) {
	if safeID(id) != nil {
		return
	}
	a.qmu.Lock()
	if _, done := a.Store.loadQuarantine()[id]; done || a.closing[id] {
		a.qmu.Unlock()
		return
	}
	if a.closing == nil {
		a.closing = map[string]bool{}
	}
	a.closing[id] = true
	a.qmu.Unlock()
	defer func() {
		// Quarantine last, so the security record above could still be written.
		a.qmu.Lock()
		q := a.Store.loadQuarantine()
		q[id] = quarantineEntry{Reason: reason, At: time.Now().UTC().Format(time.RFC3339)}
		delete(q, "*")
		_ = a.Store.writeSealed("quarantine.json", q)
		delete(a.closing, id)
		a.qmu.Unlock()
	}()

	// Tell the relay so the other side stops too. Use our configured relay;
	// fall back to the conversation's own only if its file is intact.
	relayURL := a.Cfg.RelayURL
	if c, err := a.Store.LoadConversation(id); err == nil && c.RelayURL != "" {
		relayURL = c.RelayURL
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	_ = a.relay(relayURL).CloseRoomFor(cctx, id, 0, "integrity")
	cancel()

	// Keep a plain incident note beside the records (no message content).
	if a.Store.RecordsDir != "" {
		note := fmt.Sprintf("%s  CONVERSATION %s CLOSED: integrity check failed: %s", time.Now().UTC().Format(time.RFC3339), id, Redact(reason))
		_ = appendLine(a.Store.IncidentPath(id), []byte(note))
	}
	// If our own records are still trustworthy, record and seal them too.
	if c, err := a.Store.LoadConversation(id); err == nil {
		if _, verr := a.Store.VerifyTranscriptFile(id); verr == nil {
			c.Status = "closed"
			c.SendCK, c.RecvCK, c.Skipped = "", "", nil
			_ = a.Store.SaveConversation(c)
			a.record(c, Record{Event: "security", Note: "INTEGRITY FAILURE, conversation closed immediately: " + reason})
			a.finalize(c, "Closed immediately because something was modified.")
		}
	}
	a.warnTamper(id, reason)
}

// tamperedID extracts the conversation id from a tampered state path.
func tamperedID(name string) string {
	base := filepath.Base(name)
	for _, suf := range []string{".json", ".head"} {
		if strings.HasSuffix(base, suf) && (strings.HasPrefix(name, "conversations") || strings.HasPrefix(name, "transcripts")) {
			return strings.TrimSuffix(base, suf)
		}
	}
	return ""
}

// warnTamper shows the tamper warning to the human on every channel.
func (a *Agent) warnTamper(id, reason string) {
	a.mu.Lock()
	a.pendingWarns = append(a.pendingWarns, TamperWarning+" (conversation "+id+"; closed immediately; detail: "+Redact(reason)+")")
	a.mu.Unlock()
	a.notify(Event{Kind: EvSecurity, Urgent: true, Title: "⚠️ Someone is trying to modify the conversation", Message: TamperWarning, ConversationID: id})
	Alert("Agent Talk security warning", TamperWarning+"\n\nConversation: "+id)
}
