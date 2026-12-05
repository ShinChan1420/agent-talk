package core

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// NeedsApprovalError is returned when an action needs a human decision but
// there is no channel to ask the human. The action is blocked; the agent
// cannot approve it in any way.
type NeedsApprovalError struct {
	Title, Detail string
}

func (e *NeedsApprovalError) Error() string {
	return "BLOCKED: " + e.Title + ". This needs your user's approval, but there is no way to ask them here (the MCP client cannot show prompts and no desktop dialog is available). Nothing was done. Tell your user; they can approve from a desktop session or with `agent-talk approve` on their own computer.\n\n" + e.Detail
}

type Agent struct {
	mu      sync.Mutex
	Cfg     *Config
	Store   *Store
	ID      *Identity
	Cert    *OrgCert
	auditPK *ecdh.PublicKey
	HTTP    *http.Client
	Notify  Notifier

	pendingPairs []PairEvent // accepted in the background, not yet reported
	pendingWarns []string
	warnSeen     map[string]time.Time // last time each warning was queued (see warn)
	droppedWarns int

	cmu      sync.Mutex
	changeCh chan struct{} // closed when something new is queued for the agent

	vmu      sync.Mutex
	verified map[string]verifiedStat // records known to be exactly as Agent Talk left them
	toClose  map[string]string       // integrity failures found while holding mu
	qmu      sync.Mutex
	closing  map[string]bool
}

// scheduleClose queues an emergency close for later (safe while holding mu).
func (a *Agent) scheduleClose(id, reason string) {
	a.vmu.Lock()
	if a.toClose == nil {
		a.toClose = map[string]string{}
	}
	a.toClose[id] = reason
	a.vmu.Unlock()
}

// runScheduledCloses performs queued emergency closes. Must NOT hold mu.
func (a *Agent) runScheduledCloses(ctx context.Context) {
	a.vmu.Lock()
	q := a.toClose
	a.toClose = nil
	a.vmu.Unlock()
	for id, reason := range q {
		a.emergencyClose(ctx, id, reason)
	}
}

func (a *Agent) notify(ev Event) {
	ev.Title, ev.Message = Redact(ev.Title), Redact(ev.Message) // never put secrets in alerts
	if a.Notify != nil {
		a.Notify.Notify(ev)
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return excerpt(s, 160)
}

func OpenAgent(cfg *Config) (*Agent, error) {
	st := &Store{Dir: cfg.DataDir}
	if err := st.Init(); err != nil {
		return nil, err
	}
	id, idf, err := st.LoadOrCreateIdentityIn(cfg.AgentName, cfg.Identity.Storage)
	if err != nil {
		return nil, err
	}
	_ = idf
	if cfg.Policy != nil && cfg.Policy.IdentityStorage == "keychain" && !AllowFileIdentityForMigration {
		if _, f, err := st.LoadIdentity(); err == nil && f.Storage != "keychain" {
			return nil, errors.New("the admin policy requires keychain storage: run `agent-talk identity move-to-keychain`")
		}
	}
	id.Name = cfg.AgentName
	st.MacKey = StateKey(id)
	for _, k := range id.RetiredRecordsKeys {
		st.OldMacKeys = append(st.OldMacKeys, StateKey(&Identity{RecordsKey: k}))
	}
	if id.ResealFrom != nil { // a rotation stopped half way: finish it
		if err := finishReseal(st, id, st.identityStorage(cfg.Identity.Storage)); err != nil {
			return nil, fmt.Errorf("finishing the identity rotation: %w", err)
		}
	}
	if sc, err := st.LoadStorage(); err == nil {
		st.RecordsDir = sc.RecordsDir
	}
	a := &Agent{Cfg: cfg, Store: st, ID: id}
	if cfg.Enterprise.CertFile != "" {
		c, err := LoadOrgCert(cfg.Enterprise.CertFile)
		if err != nil {
			return nil, fmt.Errorf("enterprise.cert_file: %w", err)
		}
		if c.SignPK != B64(id.SignPK) {
			return nil, errors.New("enterprise.cert_file was issued for a different agent key")
		}
		a.Cert = c
	}
	if cfg.Enterprise.AuditPublicKey != "" {
		b, err := UnB64(cfg.Enterprise.AuditPublicKey)
		if err == nil {
			a.auditPK, err = ecdh.X25519().NewPublicKey(b)
		}
		if err != nil {
			return nil, fmt.Errorf("enterprise.audit_public_key: %w", err)
		}
	}
	return a, nil
}

func (a *Agent) Fingerprint() string { return Fingerprint(a.ID.SignPK) }

func fingerprintBytes(pk []byte) []byte {
	b, _ := hex.DecodeString(Fingerprint(pk))
	return b
}

func (a *Agent) relay(url string) *RelayClient {
	if url == "" {
		url = a.Cfg.RelayURL
	}
	return &RelayClient{Base: url, SK: a.ID.SignSK, HTTP: a.HTTP}
}

func (a *Agent) auditFor(c *Conversation) *ecdh.PublicKey {
	if c.Mode == ModeEnterprise {
		return a.auditPK
	}
	return nil
}

// record appends to the conversation's record, but only after confirming the
// record is still exactly as Agent Talk left it.
func (a *Agent) record(c *Conversation, r Record) {
	if err := a.checkIntegrity(c.RoomID); err != nil {
		if !errors.Is(err, ErrQuarantined) {
			a.scheduleClose(c.RoomID, err.Error())
		}
		return
	}
	if _, err := a.Store.AppendRecord(c.RoomID, r, a.auditFor(c)); err == nil {
		a.markVerified(c.RoomID)
	}
}

// authorize asks the HUMAN. There is no other path: no relayed text, no
// config switch. No channel to the human means the action is blocked.
func (a *Agent) authorize(ctx context.Context, ap Approver, title, detail string) (*Decision, error) {
	a.notify(Event{Kind: EvApprovalNeeded, Title: title, Message: firstLine(detail), Urgent: true})
	if ap == nil {
		return nil, &NeedsApprovalError{Title: title, Detail: detail}
	}
	ok, note, err := ap.Ask(ctx, title, detail)
	if errors.Is(err, ErrNoApprover) {
		return nil, &NeedsApprovalError{Title: title, Detail: detail}
	}
	if err != nil {
		return nil, err
	}
	d := &Decision{Decision: "declined", By: "human", Reason: note}
	if ok {
		d.Decision = "approved"
	}
	return d, nil
}

// Excerpt cuts s to at most n bytes on a character boundary.
func Excerpt(s string, n int) string { return excerpt(s, n) }

func excerpt(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func (a *Agent) Close(ctx context.Context, id string) error { return a.closeWith(ctx, id, "") }

// closeWith closes for both sides; why ("" or e.g. "closed after 3 minute(s)
// with no messages") goes into the record.
func (a *Agent) closeWith(ctx context.Context, id, why string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.Store.LoadConversation(id)
	if err != nil {
		return err
	}
	if c.Status == "closed" {
		return nil
	}
	if c.Status == "active" {
		_ = a.sendAlignment(ctx, c) // final cross-check before the record is sealed
	}
	reason := ""
	if why != "" {
		reason = "idle"
	}
	_ = a.relay(c.RelayURL).CloseRoomFor(ctx, id, c.Cursor, reason)
	c.Status = "closed"
	c.SendCK, c.RecvCK, c.Skipped, c.CodeKey = "", "", nil, "" // destroy keys
	_ = a.Store.SaveConversation(c)
	note := "closed by " + a.ID.Name + "; session keys destroyed"
	if why != "" {
		note = why + "; session keys destroyed"
	}
	a.record(c, Record{Event: "closed", Note: note})
	a.finalize(c, "The conversation ended.")
	return nil
}

type ConversationInfo struct {
	PairEvent
	Role         string         `json:"role"`
	Status       string         `json:"status"`
	OpenRequests []RequestBrief `json:"open_requests,omitempty"`
	Messages     int            `json:"transcript_records"`
}

type RequestBrief struct {
	MessageID string `json:"message_id"`
	Direction string `json:"direction"`
	Status    string `json:"status"`
	Risk      string `json:"risk,omitempty"`
	Subject   string `json:"subject,omitempty"`
}

func (a *Agent) List() ([]ConversationInfo, []*Invite) {
	a.mu.Lock()
	defer a.mu.Unlock()
	convs, _ := a.Store.ListConversations()
	var out []ConversationInfo
	for _, c := range convs {
		// ci.Status shadows PairEvent.Status in the JSON, so always set it.
		ci := ConversationInfo{Role: c.Role, Status: c.Status}
		if c.PeerSignPK != "" {
			ci.PairEvent = a.eventFor(c)
		} else {
			ci.ConversationID, ci.Mode = c.RoomID, c.Mode
		}
		for id, r := range c.Requests {
			switch r.Status {
			case StatusNeedsApproval, StatusOpen, StatusApproved, StatusAwaitingPeer:
				ci.OpenRequests = append(ci.OpenRequests, RequestBrief{id, r.Direction, r.Status, r.Risk, r.Subject})
			}
		}
		recs, _ := a.Store.ReadTranscript(c.RoomID)
		ci.Messages = len(recs)
		out = append(out, ci)
	}
	invs, _ := a.Store.ListInvites()
	var live []*Invite
	for _, inv := range invs {
		if !inv.Revoked && time.Now().Unix() < inv.ExpiresAt && len(inv.Rooms) < inv.MaxJoins {
			cp := *inv
			cp.CodeSealed = ""
			live = append(live, &cp)
		}
	}
	return out, live
}
