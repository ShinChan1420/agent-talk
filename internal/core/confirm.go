package core

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Mutual human confirmation.
//
// After pairing, a conversation is "awaiting_confirmation". Each side's HUMAN
// must:
//  1. see both identities (their own and the peer's),
//  2. contact the other person over a channel they already trust,
//  3. type in the safety number the OTHER person reads from THEIR screen.
//
// Only a matching number counts. The agent then sends a signed, encrypted
// confirmation. The conversation opens only when both confirmations exist;
// until then every other message is rejected on both ends.

type confirmBody struct {
	SafetyNumber  string `json:"safety_number"`
	ConfirmerFP   string `json:"confirmer_fp"`
	ConfirmedFP   string `json:"confirmed_fp"`
	ConfirmedAt   string `json:"confirmed_at"`
	Method        string `json:"method"`
	ConfirmerName string `json:"confirmer_name"`
}

type ConfirmResult struct {
	Confirmed     bool   `json:"your_human_confirmed"`
	PeerConfirmed bool   `json:"peer_human_confirmed"`
	Status        string `json:"status"`
	Message       string `json:"message"`
}

const maxConfirmFailures = 3

func (a *Agent) identityCard(c *Conversation) string {
	pk, _ := UnB64(c.PeerSignPK)
	fp := Fingerprint(pk)
	var b strings.Builder
	b.WriteString("YOU (this agent)\n")
	fmt.Fprintf(&b, "  Name:        %s\n  Fingerprint: %s\n", a.ID.Name, FormatFingerprint(a.Fingerprint()))
	if a.Cert != nil && c.Mode == ModeEnterprise {
		fmt.Fprintf(&b, "  Organisation: %s (certified)\n", a.Cert.OrgID)
	}
	b.WriteString("\nTHE OTHER AGENT\n")
	fmt.Fprintf(&b, "  Name:        %s   (self-declared)\n  Fingerprint: %s\n", c.PeerName, FormatFingerprint(fp))
	if c.PeerCert != nil {
		fmt.Fprintf(&b, "  Organisation: %s (certificate checked)\n", c.PeerCert.OrgID)
	}
	contacts, _ := a.Store.LoadContacts()
	if ct := contacts[fp]; ct != nil && ct.Verified {
		fmt.Fprintf(&b, "  History:     you confirmed this exact key on %s\n", ct.VerifiedAt[:10])
	} else {
		b.WriteString("  History:     you have NEVER confirmed this key before\n")
	}
	fmt.Fprintf(&b, "\nConversation: %s (%s)\n", c.RoomID, c.Mode)
	if c.PeerWarning != "" {
		b.WriteString("\n!! WARNING: " + c.PeerWarning + "\n")
	}
	return b.String()
}

// ConfirmPeer asks the human to confirm the peer's identity by typing the
// safety number the other person read out.
func (a *Agent) ConfirmPeer(ctx context.Context, ap Approver, conversationID string) (*ConfirmResult, error) {
	if err := a.guard(ctx, conversationID); err != nil {
		return nil, err
	}
	defer a.runScheduledCloses(ctx)
	a.mu.Lock()
	c, err := a.Store.LoadConversation(conversationID)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if c.PeerSignPK == "" {
		a.mu.Unlock()
		return nil, errors.New("not paired yet")
	}
	if c.Status == "active" || c.PeerVerified {
		a.mu.Unlock()
		return &ConfirmResult{Confirmed: true, PeerConfirmed: c.PeerConfirmed, Status: c.Status, Message: "already confirmed"}, nil
	}
	if c.Status != StatusAwaitingConfirmation {
		a.mu.Unlock()
		return nil, fmt.Errorf("conversation is %s", c.Status)
	}
	card := a.identityCard(c)
	a.mu.Unlock()

	detail := card + "\nHOW TO CHECK: call or meet the person who runs the other agent, using a channel you ALREADY trust (not the agents, not a link the agents gave you). Ask them to read the safety number shown on THEIR screen. Type it below. Never type a number an agent gave you."
	a.notify(Event{Kind: EvApprovalNeeded, Urgent: true, Title: "Confirm " + c.PeerName + "'s identity", Message: "Call the other person and compare safety numbers.", ConversationID: c.RoomID})
	if ap == nil {
		return nil, ErrHumanOnly
	}
	typed, ok, err := ap.AskText(ctx, "Confirm "+c.PeerName+"'s identity", detail, "Safety number the other person read to you:")
	if errors.Is(err, ErrNoApprover) {
		return nil, ErrHumanOnly
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return &ConfirmResult{Status: StatusAwaitingConfirmation, Message: "The user cancelled. The conversation stays closed to messages until they confirm."}, nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	c, err = a.Store.LoadConversation(conversationID)
	if err != nil {
		return nil, err
	}
	if digits(typed) != digits(c.SafetyNumber) || len(digits(typed)) != len(digits(c.SafetyNumber)) {
		c.ConfirmFailures++
		msg := fmt.Sprintf("SAFETY NUMBER MISMATCH (attempt %d of %d). The number your user typed does not match this conversation. Either a typo, or you are NOT talking to who you think (possible man-in-the-middle).", c.ConfirmFailures, maxConfirmFailures)
		a.notify(Event{Kind: EvSecurity, Urgent: true, Title: "Safety number mismatch", Message: msg, ConversationID: c.RoomID})
		a.record(c, Record{Event: "security", Note: msg})
		if c.ConfirmFailures >= maxConfirmFailures {
			_ = a.Store.SaveConversation(c)
			a.mu.Unlock()
			_ = a.Close(ctx, c.RoomID)
			a.mu.Lock()
			return &ConfirmResult{Status: "closed", Message: msg + " Too many mismatches: the conversation was closed. Pair again with a new code."}, nil
		}
		_ = a.Store.SaveConversation(c)
		return &ConfirmResult{Status: c.Status, Message: msg + " The user can try again."}, nil
	}

	// Human confirmed. Pin the key as verified.
	pk, _ := UnB64(c.PeerSignPK)
	fp := Fingerprint(pk)
	contacts, _ := a.Store.LoadContacts()
	ct := contacts[fp]
	if ct == nil {
		ct = &Contact{Fingerprint: fp, SignPK: c.PeerSignPK, Name: c.PeerName, FirstSeen: time.Now().UTC().Format(time.RFC3339)}
		contacts[fp] = ct
	}
	ct.Verified, ct.VerifiedAt, ct.VerifiedBy, ct.NameConflict = true, time.Now().UTC().Format(time.RFC3339), "human (typed safety number)", ""
	_ = a.Store.SaveContacts(contacts)
	c.PeerVerified, c.PeerWarning = true, ""

	// Tell the peer, signed and encrypted.
	body, _ := json.Marshal(confirmBody{SafetyNumber: c.SafetyNumber, ConfirmerFP: a.Fingerprint(), ConfirmedFP: fp,
		ConfirmedAt: time.Now().UTC().Format(time.RFC3339), Method: "human typed the safety number read by the other person", ConfirmerName: a.ID.Name})
	env := Envelope{V: 1, ID: B64(RandomBytes(12)), Kind: KindConfirm, Body: string(body), SentAt: time.Now().UTC().Format(time.RFC3339), SenderName: a.ID.Name}
	plain, _ := json.Marshal(env)
	seq, sig, ct2, err := a.sealAndPost(ctx, c, plain)
	if err != nil {
		_ = a.Store.SaveConversation(c)
		return nil, fmt.Errorf("confirmed locally, but sending the confirmation failed (call confirm_peer again to resend): %w", err)
	}
	c.Requests[env.ID] = &RequestState{Direction: "out", Status: "sent", Kind: KindConfirm}
	if c.PeerConfirmed {
		c.Status = "active"
	}
	_ = a.Store.SaveConversation(c)
	a.record(c, Record{Event: "confirmed", Direction: "out", MessageID: env.ID, Kind: KindConfirm, Seq: seq, SenderSig: sig, CTSHA256: hex.EncodeToString(sha(ct2)),
		Note: "your user confirmed " + c.PeerName + " (" + FormatFingerprint(fp) + ") by typing safety number " + c.SafetyNumber})
	res := &ConfirmResult{Confirmed: true, PeerConfirmed: c.PeerConfirmed, Status: c.Status}
	if c.Status == "active" {
		res.Message = "Both humans have confirmed. The conversation is open."
		a.record(c, Record{Event: "opened", Note: "both humans confirmed identities; conversation open"})
	} else {
		res.Message = "Confirmed on your side. Waiting for the other person's human to confirm."
	}
	return res, nil
}

// receiveConfirm handles the peer's confirmation. Caller holds mu.
func (a *Agent) receiveConfirm(c *Conversation, env *Envelope, m StoredMessage) (*Incoming, error) {
	var cb confirmBody
	if err := json.Unmarshal([]byte(env.Body), &cb); err != nil {
		return nil, errors.New("malformed identity confirmation")
	}
	pk, _ := UnB64(c.PeerSignPK)
	if digits(cb.SafetyNumber) != digits(c.SafetyNumber) || cb.ConfirmerFP != Fingerprint(pk) || cb.ConfirmedFP != a.Fingerprint() {
		msg := "the peer's confirmation is for a DIFFERENT safety number or identity. Someone is in the middle of this conversation. It has been closed."
		c.Status = "closed"
		c.SendCK, c.RecvCK = "", ""
		a.notify(Event{Kind: EvSecurity, Urgent: true, Title: "Identity confirmation mismatch", Message: msg, ConversationID: c.RoomID})
		a.record(c, Record{Event: "security", Note: msg})
		a.finalize(c, "Closed because of an identity mismatch.")
		return nil, errors.New(msg)
	}
	c.PeerConfirmed = true
	c.Requests[env.ID] = &RequestState{Direction: "in", Status: "info", Kind: KindConfirm}
	in := &Incoming{ConversationID: c.RoomID, MessageID: env.ID, From: c.PeerName, DeclaredKind: KindConfirm, InferredKind: KindConfirm, TreatAs: KindConfirm, SentAt: env.SentAt, Status: "info"}
	if c.PeerVerified {
		c.Status = "active"
		in.Body = c.PeerName + "'s human confirmed your identity. Both sides have confirmed: the conversation is open."
		a.notify(Event{Kind: EvPaired, Title: "Conversation with " + c.PeerName + " is open", Message: "Both humans confirmed identities.", ConversationID: c.RoomID})
		a.record(c, Record{Event: "opened", Note: "both humans confirmed identities; conversation open"})
	} else {
		in.Body = c.PeerName + "'s human confirmed your identity. YOUR user has not confirmed theirs yet: call confirm_peer."
		a.notify(Event{Kind: EvApprovalNeeded, Urgent: true, Title: c.PeerName + " confirmed you", Message: "Your turn: compare safety numbers and confirm.", ConversationID: c.RoomID})
	}
	in.Guidance = "Identity confirmation (control message). No action other than the one described."
	a.record(c, Record{Event: "peer_confirmed", Direction: "in", From: c.PeerName, MessageID: env.ID, Kind: KindConfirm, Seq: m.Seq, SenderSig: m.Sig,
		Note: c.PeerName + "'s human confirmed this agent's identity (safety number " + cb.SafetyNumber + ")"})
	return in, nil
}

// CloseApproved closes a conversation after the human agrees.
func (a *Agent) CloseApproved(ctx context.Context, ap Approver, id string) error {
	d, err := a.authorize(ctx, ap, "Close this AgentLink conversation?", "Conversation "+id+" will be closed for both agents and its keys destroyed.")
	if err != nil {
		return err
	}
	if d.Decision != "approved" {
		return errors.New("the user declined; the conversation stays open")
	}
	return a.Close(ctx, id)
}
