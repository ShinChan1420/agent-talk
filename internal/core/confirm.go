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
//  3. compare safety numbers with them and confirm both screens match.
//
// Only a confirmed match counts. The agent then sends a signed, encrypted
// confirmation. The conversation opens only when both confirmations exist;
// until then every other message is rejected on both ends.
//
// By default the one-time code is the identity check: the joiner verifies
// the host's fingerprint inside the code, and the host knows whoever joined
// had the code it gave out. So the conversation opens without a second
// confirmation, and both people are shown who is on the other side. A
// person compares the safety number only when something needs a look: an
// impostor warning, the confirm_safety_number setting, or the admin policy.
//
// With confirm_safety_number, a key is confirmed once. The safety number depends only on the two signing
// keys, so when the same key pairs again, nothing new needs comparing: if the
// human already confirmed that exact key (not revoked, no impostor warning),
// Agent Talk confirms automatically. Turn this off with
// "remember_confirmed_contacts": false, or for everyone with the admin
// policy's "confirm_every_conversation".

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
	if c.PeerCard != nil && c.PeerCard.Description != "" {
		fmt.Fprintf(&b, "  Says it is:  %s\n", excerpt(strings.ReplaceAll(c.PeerCard.Description, "\n", " "), 200))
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

// ConfirmPeer shows the human the safety number and asks whether it matches
// the one on the other person's screen.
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
	if c.Status == StatusAwaitingConfirmation && c.PeerVerified && !confirmSent(c) {
		// Confirmed earlier, but telling the peer failed: send it now.
		defer a.mu.Unlock()
		return a.sendConfirm(ctx, c, "your user confirmed "+c.PeerName+" by matching safety number "+c.SafetyNumber+" (resent)",
			"human confirmed both screens show the same safety number")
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

	detail := "SAFETY NUMBER (both of you see a number here; they must be identical):\n\n    " + c.SafetyNumber + "\n\n" + card +
		"\nHOW TO CHECK: call or meet the person who runs the other agent, using a channel you ALREADY trust (not the agents, not a link the agents gave you). Read your numbers to each other. Approve only if every digit matches; if anything differs, deny: you may NOT be talking to who you think."
	a.notify(Event{Kind: EvApprovalNeeded, Urgent: true, Title: "Confirm " + c.PeerName + "'s identity", Message: "Call the other person and compare safety numbers.", ConversationID: c.RoomID})
	if ap == nil {
		return nil, ErrHumanOnly
	}
	same, _, err := ap.Ask(ctx, "Do the safety numbers match? ("+c.PeerName+")", detail)
	if errors.Is(err, ErrNoApprover) {
		return nil, ErrHumanOnly
	}
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	c, err = a.Store.LoadConversation(conversationID)
	if err != nil {
		return nil, err
	}
	if !same {
		c.ConfirmFailures++
		msg := fmt.Sprintf("SAFETY NUMBER MISMATCH (attempt %d of %d). Your user said the safety numbers do not match. You may NOT be talking to who you think (possible man-in-the-middle).", c.ConfirmFailures, maxConfirmFailures)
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
	ct.Verified, ct.VerifiedAt, ct.VerifiedBy, ct.NameConflict = true, time.Now().UTC().Format(time.RFC3339), "human (matching safety numbers)", ""
	_ = a.Store.SaveContacts(contacts)
	c.PeerVerified, c.PeerWarning, c.ConfirmedBy = true, "", "safety_number"
	_ = a.Store.SaveConversation(c)
	return a.sendConfirm(ctx, c, "your user confirmed "+c.PeerName+" ("+FormatFingerprint(fp)+") by matching safety number "+c.SafetyNumber,
		"human confirmed both screens show the same safety number")
}

// confirmSent reports whether our confirmation already reached the relay.
func confirmSent(c *Conversation) bool {
	for _, r := range c.Requests {
		if r.Direction == "out" && r.Kind == KindConfirm {
			return true
		}
	}
	return false
}

// sendConfirm tells the peer, signed and encrypted, that our human confirmed
// them, and opens the conversation if they have confirmed us too. If sending
// fails it is retried by confirm_peer and by the background poll. Caller
// holds mu; c.PeerVerified is already set and saved.
func (a *Agent) sendConfirm(ctx context.Context, c *Conversation, note, method string) (*ConfirmResult, error) {
	pk, _ := UnB64(c.PeerSignPK)
	fp := Fingerprint(pk)
	body, _ := json.Marshal(confirmBody{SafetyNumber: c.SafetyNumber, ConfirmerFP: a.Fingerprint(), ConfirmedFP: fp,
		ConfirmedAt: time.Now().UTC().Format(time.RFC3339), Method: method, ConfirmerName: a.ID.Name})
	env := Envelope{V: 1, ID: B64(RandomBytes(12)), Kind: KindConfirm, Body: string(body), SentAt: time.Now().UTC().Format(time.RFC3339), SenderName: a.ID.Name}
	plain := encodeMessage(c, &env, nil)
	seq, sig, ct2, err := a.sealAndPost(ctx, c, plain)
	if err != nil {
		_ = a.Store.SaveConversation(c)
		return nil, fmt.Errorf("confirmed locally, but telling the other side failed; Agent Talk retries in the background (or call confirm_peer again): %w", err)
	}
	c.Requests[env.ID] = &RequestState{Direction: "out", Status: "sent", Kind: KindConfirm}
	if c.PeerConfirmed {
		c.Status = "active"
		c.LastActivity = time.Now().UnixMilli()
	}
	_ = a.Store.SaveConversation(c)
	a.record(c, Record{Event: "confirmed", Direction: "out", MessageID: env.ID, Kind: KindConfirm, Seq: seq, SenderSig: sig, CTSHA256: hex.EncodeToString(sha(ct2)), Note: note})
	res := &ConfirmResult{Confirmed: true, PeerConfirmed: c.PeerConfirmed, Status: c.Status}
	if c.Status == "active" {
		res.Message = "Both humans have confirmed. The conversation is open."
		a.record(c, Record{Event: "opened", Note: "both humans confirmed identities; conversation open"})
	} else {
		res.Message = "Confirmed on your side. Waiting for the other person's human to confirm."
	}
	return res, nil
}

// rememberedConfirm reports when our human confirmed this exact peer key, if
// it may be reused for this conversation. Caller holds mu.
func (a *Agent) rememberedConfirm(c *Conversation) (string, bool) {
	if !a.Cfg.RememberConfirmed || c.PeerWarning != "" || c.PeerSignPK == "" {
		return "", false
	}
	pk, _ := UnB64(c.PeerSignPK)
	contacts, _ := a.Store.LoadContacts()
	ct := contacts[Fingerprint(pk)]
	if ct == nil || !ct.Verified || ct.Revoked || ct.NameConflict != "" || ct.SignPK != c.PeerSignPK || a.isRevoked(c.PeerSignPK, contacts) {
		return "", false
	}
	day := ct.VerifiedAt
	if len(day) >= 10 {
		day = day[:10]
	}
	return day, true
}

// autoConfirm confirms a freshly paired peer whose exact key our human
// confirmed before. Caller holds mu.
// manualConfirmNeeded reports whether a person must compare the safety
// number before this conversation opens.
func (a *Agent) manualConfirmNeeded(c *Conversation) bool {
	return a.Cfg.ConfirmSafetyNumber || c.PeerWarning != ""
}

func (a *Agent) autoConfirm(ctx context.Context, c *Conversation) {
	if c.Status != StatusAwaitingConfirmation {
		return
	}
	pk, _ := UnB64(c.PeerSignPK)
	fp := FormatFingerprint(Fingerprint(pk))
	var note, method string
	if !a.manualConfirmNeeded(c) {
		c.ConfirmedBy = "code"
		note = "identity from the one-time code: " + c.PeerName + " (" + fp + ") paired with the code your user shared"
		method = "paired with the one-time code"
	} else if day, ok := a.rememberedConfirm(c); ok {
		c.ConfirmedBy = "earlier"
		note = "confirmed automatically: your user confirmed this exact key (" + fp + ") on " + day
		method = "human confirmed this key in an earlier conversation (" + day + ")"
	} else {
		return
	}
	c.PeerVerified = true
	_ = a.Store.SaveConversation(c)
	if _, err := a.sendConfirm(ctx, c, note, method); err != nil {
		a.warn(c.RoomID + ": " + err.Error())
	}
}

// IdentityBasis says, for people, how the peer's identity was established.
func IdentityBasis(c *Conversation) string {
	switch c.ConfirmedBy {
	case "code":
		return "paired with your one-time code"
	case "earlier":
		return "safety number confirmed in an earlier conversation"
	case "safety_number":
		return "safety number confirmed"
	}
	return "not confirmed yet"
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
		c.SendCK, c.RecvCK, c.CodeKey = "", "", ""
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
		c.LastActivity = time.Now().UnixMilli()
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
	d, err := a.authorize(ctx, ap, "Close this Agent Talk conversation?", "Conversation "+id+" will be closed for both agents and its keys destroyed.")
	if err != nil {
		return err
	}
	if d.Decision != "approved" {
		return errors.New("the user declined; the conversation stays open")
	}
	return a.Close(ctx, id)
}
