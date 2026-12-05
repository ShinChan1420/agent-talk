package core

import (
	"context"
	"errors"
	"fmt"
)

type ReviewInput struct {
	ConversationID string
	MessageID      string
	Decision       string // approve | decline
	Reason         string
	NotifyPeer     bool
}

func (a *Agent) findRecord(room, msgID, event string) *Record {
	recs, _ := a.Store.ReadTranscript(room)
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].MessageID == msgID && recs[i].Event == event {
			return &recs[i]
		}
	}
	return nil
}

func (a *Agent) Review(ctx context.Context, ap Approver, in ReviewInput) (string, error) {
	if err := a.guard(ctx, in.ConversationID); err != nil {
		return "", err
	}
	defer a.runScheduledCloses(ctx)
	a.mu.Lock()
	c, err := a.activeConv(in.ConversationID)
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	st := c.Requests[in.MessageID]
	if st == nil || st.Direction != "in" {
		a.mu.Unlock()
		return "", errors.New("no incoming request with that message_id")
	}
	if st.Status != StatusNeedsApproval && st.Status != StatusOpen {
		a.mu.Unlock()
		return "", fmt.Errorf("request is already %s", st.Status)
	}
	var d *Decision
	switch in.Decision {
	case "approve":
		rec := a.findRecord(c.RoomID, in.MessageID, "received")
		body := ""
		if rec != nil {
			body = "Subject: " + rec.Subject + "\n\n" + excerpt(rec.Body, 1500)
		}
		pk, _ := UnB64(c.PeerSignPK)
		detail := fmt.Sprintf("From: %s · %s (%s)\nRisk %s %v.\n\n%s",
			c.PeerName, FormatFingerprint(Fingerprint(pk)), IdentityBasis(c), st.Risk, AssessRisk(body).Reasons, body)
		// Let polling and other tools run while the person decides.
		a.mu.Unlock()
		d, err = a.authorize(ctx, ap, "Allow your agent to carry out "+c.PeerName+"'s request?", detail)
		a.mu.Lock()
		if err != nil {
			a.mu.Unlock()
			return "", err
		}
		// Re-read: the conversation may have closed, or the request been
		// decided elsewhere (e.g. `agent-talk approve`), meanwhile.
		if c, err = a.activeConv(in.ConversationID); err != nil {
			a.mu.Unlock()
			return "", fmt.Errorf("the conversation changed while your user was deciding: %w", err)
		}
		if st = c.Requests[in.MessageID]; st == nil || (st.Status != StatusNeedsApproval && st.Status != StatusOpen) {
			a.mu.Unlock()
			return "", errors.New("the request was already decided while your user was deciding")
		}
	case "decline":
		d = &Decision{Decision: "declined", By: "agent", Reason: in.Reason} // declining is always safe
	default:
		a.mu.Unlock()
		return "", errors.New("decision must be approve or decline")
	}
	if d.Reason == "" {
		d.Reason = in.Reason
	}
	if d.Decision == "approved" {
		st.Status = StatusApproved
	} else {
		st.Status = StatusDeclined
	}
	_ = a.Store.SaveConversation(c)
	a.record(c, Record{Event: "decision", MessageID: in.MessageID, Status: st.Status, Decision: d})
	a.mu.Unlock()

	if st.Status == StatusDeclined && in.NotifyPeer {
		msg := "Declined by " + a.ID.Name + "'s supervisor."
		if d.Reason != "" {
			msg += " Reason: " + d.Reason
		}
		if _, err := a.Send(ctx, ap, SendInput{ConversationID: c.RoomID, Kind: KindResult, Subject: "declined", Body: msg, InReplyTo: in.MessageID}); err != nil {
			return st.Status, fmt.Errorf("decision recorded, but notifying the peer failed: %w", err)
		}
	}
	return st.Status, nil
}
