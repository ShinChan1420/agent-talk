package core

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Envelope struct {
	V          int           `json:"v"`
	ID         string        `json:"id"`
	Kind       string        `json:"kind"`
	Subject    string        `json:"subject,omitempty"`
	Body       string        `json:"body"`
	InReplyTo  string        `json:"in_reply_to,omitempty"`
	SentAt     string        `json:"sent_at"`
	SenderName string        `json:"sender_name"`
	Spec       *RequestSpec  `json:"spec,omitempty"`
	Report     *ResultReport `json:"report,omitempty"`
	// Declined: a result answering a request the sender's human declined.
	Declined bool `json:"declined,omitempty"`
	// A2A is the same content as an A2A v1.0 Message (and Task for results);
	// see a2a.go.
	A2A *A2APayload `json:"a2a,omitempty"`
}

type SendInput struct {
	ConversationID string
	Kind           string
	Subject        string
	Body           string
	InReplyTo      string
	Spec           *RequestSpec  // requests only
	Report         *ResultReport // results only
	// Data is structured content for the peer, sent as an A2A data part and
	// checked exactly like the body.
	Data map[string]any
}

type SendResult struct {
	MessageID string `json:"message_id"`
	Seq       uint64 `json:"seq"`
	Risk      Risk   `json:"risk"`
	Approval  string `json:"approval,omitempty"`
	Note      string `json:"note,omitempty"`
}

func (a *Agent) activeConv(id string) (*Conversation, error) {
	if reason, q := a.Store.Quarantined(id); q {
		return nil, fmt.Errorf("%w (%s)", ErrQuarantined, reason)
	}
	c, err := a.Store.LoadConversation(id)
	if err != nil {
		return nil, err
	}
	switch c.Status {
	case "awaiting_host":
		return nil, errors.New("conversation is still waiting for the host to accept; call check_messages or pairing_status later")
	case StatusAwaitingConfirmation:
		return nil, errors.New("identities are not confirmed yet. Both humans must confirm before any message can be sent: ask your user to run confirm_peer for " + c.RoomID + " (and the other side's user must do the same)")
	case "closed":
		return nil, errors.New("conversation is closed")
	}
	return c, nil
}

func (a *Agent) Send(ctx context.Context, ap Approver, in SendInput) (*SendResult, error) {
	if err := a.guard(ctx, in.ConversationID); err != nil {
		return nil, err
	}
	defer a.runScheduledCloses(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.activeConv(in.ConversationID)
	if err != nil {
		return nil, err
	}
	if !ValidKind(in.Kind) {
		return nil, errors.New("kind must be request, note or result")
	}
	if strings.TrimSpace(in.Body) == "" {
		return nil, errors.New("body is empty")
	}
	var extra []any
	if in.Data != nil {
		extra = []any{in.Data}
	}
	dataText := a2aDataText(extra)
	if n := len(in.Body) + len(in.Subject) + a2aDataSize(extra); n > a.Cfg.MaxBytes(c.Mode) {
		return nil, fmt.Errorf("message is %d bytes; limit for %s conversations is %d", n, c.Mode, a.Cfg.MaxBytes(c.Mode))
	}
	var replyTo *RequestState
	if in.InReplyTo != "" {
		replyTo = c.Requests[in.InReplyTo]
		if replyTo == nil {
			return nil, fmt.Errorf("in_reply_to %q is not a known message in this conversation", in.InReplyTo)
		}
	}
	if in.Kind == KindResult {
		if replyTo == nil || replyTo.Direction != "in" {
			return nil, errors.New("a result must set in_reply_to to a request you received")
		}
		if replyTo.Status == StatusNeedsApproval {
			return nil, errors.New("that request has not been approved by your human. Do not act on it or report results; ask the user and call review_request first")
		}
		if replyTo.Status != StatusDeclined {
			if err := checkOutgoingReport(replyTo.Criteria, in.Report); err != nil {
				return nil, err
			}
		}
	}
	if in.Spec != nil && in.Kind != KindRequest {
		return nil, errors.New("spec (goal, acceptance criteria…) is only for requests")
	}
	if in.Report != nil && in.Kind != KindResult {
		return nil, errors.New("report is only for results")
	}
	if err := errors.Join(in.Spec.Validate(), in.Report.Validate()); err != nil {
		return nil, err
	}
	inherited := ""
	// A revision request (a request replying to a result we received)
	// inherits the original acceptance criteria unless new ones are given.
	if in.Kind == KindRequest && in.Spec == nil && replyTo != nil && replyTo.Kind == KindResult && replyTo.ReplyTo != "" {
		if orig := c.Requests[replyTo.ReplyTo]; orig != nil && len(orig.Criteria) > 0 {
			in.Spec = &RequestSpec{Goal: orig.Goal, AcceptanceCriteria: orig.Criteria}
			inherited = "Acceptance criteria inherited from the original request."
		}
	}

	allText := in.Subject + "\n" + in.Body + "\n" + in.Spec.Text() + "\n" + in.Report.Text() + "\n" + dataText
	if err := a.checkNoKeyMaterial(allText); err != nil {
		a.record(c, Record{Event: "security", Direction: "out", Note: "blocked an outgoing message containing secret key material"})
		return nil, err
	}
	if contacts, _ := a.Store.LoadContacts(); a.isRevoked(c.PeerSignPK, contacts) {
		return nil, errors.New("this peer's key has been revoked")
	}
	consented := false
	if found := DetectSensitive(allText); len(found) > 0 {
		a.mu.Unlock()
		err := a.sensitiveConsent(ctx, ap, c.PeerName, found)
		a.mu.Lock()
		var labels []string
		for _, f := range found {
			labels = append(labels, f.Label)
		}
		if err != nil {
			a.record(c, Record{Event: "security", Direction: "out", Note: "outgoing message held back: it contained sensitive information (" + strings.Join(labels, ", ") + "); " + err.Error()})
			return nil, err
		}
		consented = true
		if c, err = a.reloadForSend(c.RoomID, in.InReplyTo, &replyTo); err != nil {
			return nil, err
		}
		a.record(c, Record{Event: "sensitive_consent", Direction: "out", Note: "the user passed 3 warnings and typed the acceptance sentence to share: " + strings.Join(labels, ", ") + " (values not recorded)"})
	}
	risk := AssessRisk(allText)
	res := &SendResult{Risk: risk, Note: inherited}
	if consented {
		res.Approval = "human (sensitive-information consent)"
	}
	if !consented && RiskAtLeast(risk.Level, a.Cfg.outgoingFor(c)) {
		detail := fmt.Sprintf("Outgoing %s to %s (%s conversation), risk %s: %s\n\nSubject: %s\n\n%s",
			in.Kind, c.PeerName, c.Mode, risk.Level, strings.Join(risk.Reasons, "; "), in.Subject, excerpt(in.Body, 1500))
		// Never hold the agent lock while a person decides: polling,
		// listeners and other tools must keep working meanwhile.
		a.mu.Unlock()
		d, err := a.authorize(ctx, ap, "Send a "+risk.Level+"-risk message to "+c.PeerName+"?", detail)
		a.mu.Lock()
		if err != nil {
			return nil, err
		}
		if c, err = a.reloadForSend(c.RoomID, in.InReplyTo, &replyTo); err != nil {
			return nil, err
		}
		if d.Decision != "approved" {
			a.record(c, Record{Event: "decision", Direction: "out", Decision: d, Note: "outgoing message blocked by human", Risk: &risk})
			return nil, errors.New("the user declined sending this message")
		}
		res.Approval = d.By
	}

	env := Envelope{V: 1, ID: B64(RandomBytes(12)), Kind: in.Kind, Subject: in.Subject, Body: in.Body,
		InReplyTo: in.InReplyTo, SentAt: time.Now().UTC().Format(time.RFC3339), SenderName: a.ID.Name,
		Spec: in.Spec, Report: in.Report}
	env.Declined = in.Kind == KindResult && replyTo != nil && replyTo.Status == StatusDeclined
	plain := encodeMessage(c, &env, extra)

	seq, sig, ct, err := a.sealAndPost(ctx, c, plain)
	if err != nil {
		return nil, err
	}
	ctHash := sha(ct)
	rec := Record{Event: "sent", Direction: "out", From: a.ID.Name, MessageID: env.ID, Kind: in.Kind, TreatAs: in.Kind,
		InReplyTo: in.InReplyTo, Subject: in.Subject, Body: in.Body, Spec: in.Spec, Report: in.Report, A2AData: dataText, Risk: &risk, Seq: seq, CTSHA256: hex.EncodeToString(ctHash), SenderSig: sig}
	if res.Approval != "" {
		rec.Note = "sent with the user's approval"
	}
	st := &RequestState{Direction: "out", Status: "sent", Subject: in.Subject, Kind: in.Kind, ReplyTo: in.InReplyTo, Risk: risk.Level}
	switch in.Kind {
	case KindRequest:
		st.Status = StatusAwaitingPeer
		rec.Status = StatusAwaitingPeer
		if in.Spec != nil {
			st.Goal, st.Criteria = in.Spec.Goal, in.Spec.AcceptanceCriteria
		}
	case KindResult:
		if in.Report == nil || in.Report.Status == ReportDone || replyTo.Status == StatusDeclined {
			replyTo.Status = StatusAnswered
		}
	}
	if replyTo != nil && replyTo.Status == StatusInputNeeded {
		replyTo.Status = StatusPeerAnswered // we answered the peer's question
	}
	c.Requests[env.ID] = st
	_ = a.Store.SaveConversation(c)
	a.record(c, rec)
	res.MessageID, res.Seq = env.ID, seq
	if AlignEvery > 0 && c.SendSeq%AlignEvery == 0 {
		_ = a.sendAlignment(ctx, c) // cross-check records with the other side
	}
	return res, nil
}

// Padding buckets: every sealed message is padded up to the next of these
// sizes (then to a multiple of the largest), so the relay learns only
// roughly how big a message is.
var padBuckets = []int{256, 1024, 4096, 16384, 65536}

// padPlaintext appends spaces up to the next bucket. The plaintext is JSON,
// and every reader ignores trailing whitespace, so older receivers read it
// unchanged.
func padPlaintext(plain []byte) []byte {
	target := 0
	for _, b := range padBuckets {
		if len(plain) <= b {
			target = b
			break
		}
	}
	if target == 0 {
		top := padBuckets[len(padBuckets)-1]
		target = (len(plain) + top - 1) / top * top
	}
	out := make([]byte, target)
	copy(out, plain)
	for i := len(plain); i < target; i++ {
		out[i] = ' '
	}
	return out
}

// reloadForSend re-reads the conversation after the lock was released for a
// human decision: it may have been closed, or the request answered, meanwhile.
// Caller holds mu.
func (a *Agent) reloadForSend(room, inReplyTo string, replyTo **RequestState) (*Conversation, error) {
	c, err := a.activeConv(room)
	if err != nil {
		return nil, fmt.Errorf("the conversation changed while your user was deciding: %w", err)
	}
	if inReplyTo != "" {
		*replyTo = c.Requests[inReplyTo]
		if *replyTo == nil {
			return nil, errors.New("the message this replies to is gone")
		}
	}
	return c, nil
}

// sealAndPost encrypts one envelope with the next ratchet key and posts it.
// The ratchet is advanced and saved BEFORE sending so a key is never reused.
// Caller holds mu.
func (a *Agent) sealAndPost(ctx context.Context, c *Conversation, plain []byte) (uint64, string, []byte, error) {
	ck, _ := UnB64(c.SendCK)
	mk, next := ChainStep(ck)
	seq := c.SendSeq
	c.SendCK, c.SendSeq = B64(next), seq+1
	c.LastActivity = time.Now().UnixMilli()
	Wipe(ck)
	if err := a.Store.SaveConversation(c); err != nil {
		return 0, "", nil, err
	}
	me := B64(a.ID.SignPK)
	nonce, ct, err := Seal(mk, padPlaintext(plain), MessageAAD(c.RoomID, me, seq))
	Wipe(mk)
	if err != nil {
		return 0, "", nil, err
	}
	nb, cb := B64(nonce), B64(ct)
	sig := B64(ed25519.Sign(a.ID.SignSK, MessageSigBytes(c.RoomID, me, seq, nb, cb)))
	mp := &MessagePost{Seq: seq, Nonce: nb, CT: cb, Sig: sig}
	var err2 error
	if c.A2AWire {
		codeKey, _ := UnB64(c.CodeKey)
		err2 = a.relay(c.RelayURL).SendA2A(ctx, c.RoomID, mp, MakeA2AToken(a.ID.SignSK, c.PeerSignPK, c.RoomID, mp, codeKey))
	} else {
		err2 = a.relay(c.RelayURL).PostMessage(ctx, c.RoomID, mp)
	}
	if err2 != nil {
		return 0, "", nil, err2
	}
	return seq, sig, ct, nil
}
