package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// poll accepts joins, finishes pairings and moves new messages into each
// conversation's inbox. Safe to call concurrently (background watcher and
// tool calls): messages are processed under the lock, by relay index.
func (a *Agent) poll(ctx context.Context, conversationID string, waitSec int) {
	defer a.runScheduledCloses(ctx)
	a.runScheduledCloses(ctx)
	// Check every known conversation before touching the network.
	ents, _ := os.ReadDir(a.Store.path("conversations"))
	for _, e := range ents {
		if id := strings.TrimSuffix(e.Name(), ".json"); strings.HasSuffix(e.Name(), ".json") && (conversationID == "" || id == conversationID) {
			if _, q := a.Store.Quarantined(id); !q {
				_ = a.guard(ctx, id)
			}
		}
	}
	for _, t := range a.Store.TakeTampered() {
		if id := tamperedID(t); id != "" {
			a.emergencyClose(ctx, id, "TAMPER DETECTED: "+t+" was changed outside Agent Talk")
			continue
		}
		msg := "TAMPER DETECTED: " + t + " was changed outside Agent Talk and is being ignored. Something on this computer edited Agent Talk's files."
		a.mu.Lock()
		a.warn(msg)
		a.mu.Unlock()
		a.notify(Event{Kind: EvSecurity, Urgent: true, Title: "Agent Talk files were tampered with", Message: msg})
	}
	a.mu.Lock()
	ev, warns := a.processInvites(ctx)
	a.pendingPairs = append(a.pendingPairs, ev...)
	if len(ev) > 0 {
		a.signal()
	}
	for _, w := range warns {
		a.warn(w)
	}
	convs, _ := a.Store.ListConversations()
	a.mu.Unlock()
	var idle []*Conversation

	for _, c := range convs {
		if conversationID != "" && c.RoomID != conversationID {
			continue
		}
		if c.Status == "awaiting_host" {
			a.mu.Lock()
			c2, err := a.Store.LoadConversation(c.RoomID)
			if err == nil && c2.Status == "awaiting_host" {
				done, err := a.finalizeJoin(ctx, c2)
				if err != nil {
					a.warn(err.Error())
				} else if done {
					a.pendingPairs = append(a.pendingPairs, a.eventFor(c2))
					a.signal()
				}
				c = c2
			}
			a.mu.Unlock()
		}
		if c.Status != "active" && c.Status != StatusAwaitingConfirmation {
			continue
		}
		if c.Status == StatusAwaitingConfirmation && c.PeerVerified && !confirmSent(c) {
			// Our confirmation never reached the relay (network error): retry.
			a.mu.Lock()
			if cur, err := a.Store.LoadConversation(c.RoomID); err == nil && cur.Status == StatusAwaitingConfirmation && cur.PeerVerified && !confirmSent(cur) {
				_, _ = a.sendConfirm(ctx, cur, "your user's confirmation of "+cur.PeerName+" (resent after a network error)", "human confirmed this peer")
				c.Cursor = cur.Cursor
			}
			a.mu.Unlock()
		}
		mr, err := a.relay(c.RelayURL).GetMessages(ctx, c.RoomID, c.Cursor, waitSec)
		if err != nil {
			a.mu.Lock()
			var re *RelayError
			if errors.As(err, &re) && re.Status == 404 {
				// The relay forgot this room (restarted with its state wiped); it can never resume.
				if cur, lerr := a.Store.LoadConversation(c.RoomID); lerr == nil && cur.Status != "closed" {
					a.finalize(cur, "The relay no longer has this conversation (it was restarted or wiped).")
					a.warn(c.RoomID + ": the relay no longer has this conversation, so it was closed. Start a new one.")
				}
			} else {
				a.warn(c.RoomID + ": " + err.Error())
			}
			a.mu.Unlock()
			continue
		}
		a.mu.Lock()
		cur, err := a.Store.LoadConversation(c.RoomID)
		queued := false
		if err == nil {
			for _, m := range mr.Messages {
				if m.Index <= cur.Cursor {
					continue
				}
				cur.Cursor = m.Index
				if m.Sender == B64(a.ID.SignPK) {
					continue // our own message echoed back
				}
				in, err := a.processMessage(cur, m)
				cur.LastActivity = time.Now().UnixMilli()
				if err != nil {
					// A tampered, forged, replayed or out-of-protocol message:
					// the conversation is closed immediately.
					msg := fmt.Sprintf("rejected message #%d: %v", m.Index, err)
					a.record(cur, Record{Event: "security", Note: msg, Seq: m.Seq})
					a.scheduleClose(cur.RoomID, msg)
					break
				}
				if in == nil {
					continue // control message, nothing for the agent
				}
				if box, err := a.sealInbox(cur.RoomID, in); err == nil {
					cur.Inbox = append(cur.Inbox, box)
					queued = true
				}
			}
			if mr.Closed && cur.Status != "closed" {
				cur.Status = "closed"
				cur.SendCK, cur.RecvCK, cur.Skipped, cur.CodeKey = "", "", nil, ""
				if mr.ClosedReason == "integrity" {
					a.record(cur, Record{Event: "security", Note: "the other side detected a modification and closed the conversation immediately"})
					a.finalize(cur, "Closed immediately: the other side detected that someone tried to modify the conversation.")
					a.mu.Unlock()
					a.warnTamper(cur.RoomID, "reported by "+cur.PeerName+"'s side")
					a.mu.Lock()
				} else if mr.ClosedReason == "idle" {
					a.record(cur, Record{Event: "closed", Note: "closed because nobody sent a message for a while (idle timeout)"})
					a.finalize(cur, "The conversation ended (idle timeout).")
					a.warn(fmt.Sprintf("The conversation with %s (%s) was closed because nobody sent a message for a while. Start a new one to talk again.", cur.PeerName, cur.RoomID))
				} else {
					a.record(cur, Record{Event: "closed", Note: "the peer closed the conversation"})
					a.finalize(cur, "The conversation ended.")
				}
				_ = a.relay(cur.RelayURL).CloseRoom(ctx, cur.RoomID, cur.Cursor) // ack + let the relay forget
			}
			if a.idleExpired(cur) {
				idle = append(idle, cur)
			}
			_ = a.Store.SaveConversation(cur)
		}
		a.mu.Unlock()
		if queued {
			a.signal()
		}
	}
	for _, c := range idle {
		a.closeIdle(ctx, c)
	}
	a.eraseFinished()
}

// eraseFinished deletes, with erase_on_close, every conversation that has
// ended (once the agent has been handed everything still queued for it) and
// every invite that can no longer be used.
func (a *Agent) eraseFinished() {
	if !a.Cfg.EraseOnClose {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	convs, _ := a.Store.ListConversations()
	for _, c := range convs {
		if c.Status == "closed" && len(c.Inbox) == 0 {
			if a.Store.EraseConversation(c.RoomID) == nil {
				a.vmu.Lock()
				delete(a.verified, c.RoomID)
				a.vmu.Unlock()
			}
		}
	}
	invs, _ := a.Store.ListInvites()
	now := time.Now().Unix()
	for _, inv := range invs {
		// Kept (without its code, wiped on use) until an hour after expiry:
		// joins are accepted that long, and late tries are reported.
		if inv.Revoked || now > inv.ExpiresAt+3600 {
			_ = a.Store.DeleteInvite(inv.InviteID)
		}
	}
}

// idleExpired reports whether an open conversation has had no message for
// idle_close_minutes. A request still waiting on a person or being worked
// on (needs approval, open, approved, awaiting the peer, peer needs input)
// keeps it open. Caller holds mu.
func (a *Agent) idleExpired(c *Conversation) bool {
	limit := a.Cfg.IdleCloseMinutes
	if limit <= 0 || c.Status != "active" {
		return false
	}
	if c.LastActivity == 0 { // opened before this rule existed: start counting now
		c.LastActivity = time.Now().UnixMilli()
		return false
	}
	if len(c.Inbox) > 0 {
		return false // messages the agent has not seen yet
	}
	for _, r := range c.Requests {
		switch r.Status {
		case StatusNeedsApproval, StatusOpen, StatusApproved, StatusAwaitingPeer, StatusInputNeeded:
			return false
		}
	}
	return time.Since(time.UnixMilli(c.LastActivity)) >= time.Duration(limit)*idleUnit
}

// idleUnit is one "minute" of idle_close_minutes (tests shorten it).
var idleUnit = time.Minute

// closeIdle shuts an idle conversation down for both sides.
func (a *Agent) closeIdle(ctx context.Context, c *Conversation) {
	why := fmt.Sprintf("closed after %d minute(s) with no messages", a.Cfg.IdleCloseMinutes)
	if err := a.closeWith(ctx, c.RoomID, why); err != nil {
		return
	}
	a.mu.Lock()
	a.warn(fmt.Sprintf("The conversation with %s (%s) was %s (idle_close_minutes). Start a new one to talk again.", c.PeerName, c.RoomID, why))
	a.mu.Unlock()
	a.notify(Event{Kind: EvNote, Title: "Conversation with " + c.PeerName + " closed", Message: "It was " + why + ".", ConversationID: c.RoomID})
}

// Changed returns a channel that is closed the next time something is
// queued for the agent (a message, a new conversation or a warning) or a
// pairing starts. Waiters re-check after it fires.
func (a *Agent) Changed() <-chan struct{} { return a.changed() }

func (a *Agent) changed() <-chan struct{} {
	a.cmu.Lock()
	defer a.cmu.Unlock()
	if a.changeCh == nil {
		a.changeCh = make(chan struct{})
	}
	return a.changeCh
}

func (a *Agent) signal() {
	a.cmu.Lock()
	defer a.cmu.Unlock()
	if a.changeCh != nil {
		close(a.changeCh)
		a.changeCh = nil
	}
}

// WarnRepeatAfter: the same warning is queued at most once in this window.
var WarnRepeatAfter = 10 * time.Minute

const (
	maxQueuedWarns   = 200
	MaxWarningsShown = 20
)

// warn queues a warning for the agent. The same text again within
// WarnRepeatAfter is dropped, so a relay that is down does not wake the
// listener every few seconds or flood check_messages. Caller holds mu.
func (a *Agent) warn(msg string) {
	now := time.Now()
	if a.warnSeen == nil {
		a.warnSeen = map[string]time.Time{}
	}
	for k, t := range a.warnSeen {
		if now.Sub(t) >= WarnRepeatAfter {
			delete(a.warnSeen, k)
		}
	}
	if _, seen := a.warnSeen[msg]; seen {
		return
	}
	a.warnSeen[msg] = now
	if len(a.pendingWarns) >= maxQueuedWarns {
		a.pendingWarns = a.pendingWarns[1:]
		a.droppedWarns++
	}
	a.pendingWarns = append(a.pendingWarns, msg)
	a.signal()
}

// drain returns (and clears) everything not yet shown to the agent.
func (a *Agent) drain(conversationID string) *CheckResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	res := &CheckResult{Messages: []Incoming{}}
	var keepPairs []PairEvent
	for _, p := range a.pendingPairs {
		if conversationID == "" || p.ConversationID == conversationID {
			res.NewConversations = append(res.NewConversations, p)
		} else {
			keepPairs = append(keepPairs, p)
		}
	}
	a.pendingPairs = keepPairs
	n := min(len(a.pendingWarns), MaxWarningsShown)
	res.Warnings = append([]string(nil), a.pendingWarns[:n]...)
	a.pendingWarns = a.pendingWarns[n:]
	if len(a.pendingWarns) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("(%d more warning(s) waiting: call check_messages again)", len(a.pendingWarns)))
	}
	if a.droppedWarns > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("(%d older warning(s) were dropped because too many piled up)", a.droppedWarns))
		a.droppedWarns = 0
	}
	convs, _ := a.Store.ListConversations()
	used := 0
	for _, c := range convs {
		if (conversationID != "" && c.RoomID != conversationID) || len(c.Inbox) == 0 {
			continue
		}
		var keep []string
		for _, box := range c.Inbox {
			if len(res.Messages) >= MaxMessagesPerCall || (len(res.Messages) > 0 && used >= CheckBudgetBytes) {
				keep = append(keep, box)
				continue
			}
			m, err := a.openInbox(c.RoomID, box)
			if err != nil {
				res.Warnings = append(res.Warnings, "could not read a queued message: "+err.Error())
				continue
			}
			// Status may have changed since it was queued (e.g. approved in a terminal).
			if st := c.Requests[m.MessageID]; st != nil && m.TreatAs == KindRequest {
				m.Status = st.Status
			}
			if len(m.Body) > MaxBodyShownBytes {
				cut := excerpt(m.Body, MaxBodyShownBytes)
				m.Guidance += fmt.Sprintf(" NOTE: the body was %d bytes and only the first %d are shown to protect your context window. Ask the peer to split it, or read the rest with get_transcript.", len(m.Body), len(cut))
				m.A2A.cutText(m.Body, cut)
				m.Body = cut
			}
			if b, err := json.Marshal(m); err == nil && len(res.Messages) > 0 && used+len(b) > CheckBudgetBytes {
				keep = append(keep, box)
				continue
			} else if err == nil {
				used += len(b)
			}
			res.Messages = append(res.Messages, m)
		}
		c.Inbox = keep
		res.MorePending += len(keep)
		_ = a.Store.SaveConversation(c)
	}
	if res.MorePending > 0 {
		res.Note = fmt.Sprintf("%d more message(s) are waiting. Handle these first, then call check_messages again.", res.MorePending)
	}
	return res
}

// Poll is the background watcher's entry point: fetch, record, notify;
// the agent sees the messages on its next check_messages.
func (a *Agent) Poll(ctx context.Context) { a.poll(ctx, "", 0) }

// Pending polls once and counts what check_messages would hand over, without taking it.
func (a *Agent) Pending(ctx context.Context) int {
	a.poll(ctx, "", 0)
	return a.queued()
}

// WaitPending is Pending as a long poll: it returns as soon as something is
// queued (the background watcher fills the queue), or after wait with 0.
func (a *Agent) WaitPending(ctx context.Context, wait time.Duration) int {
	n := a.Pending(ctx)
	deadline := time.After(wait)
	for n == 0 {
		ch := a.changed() // take the channel before counting, so no change is missed
		if n = a.queued(); n > 0 {
			break
		}
		select {
		case <-ch:
		case <-deadline:
			return a.queued()
		case <-ctx.Done():
			return a.queued()
		}
		n = a.queued()
	}
	return n
}

func (a *Agent) queued() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.pendingPairs) + len(a.pendingWarns)
	convs, _ := a.Store.ListConversations()
	for _, c := range convs {
		n += len(c.Inbox)
	}
	return n
}

// Rooms reports the conversations that exchange messages (confirmed or
// awaiting confirmation) and whether a pairing is in progress (a live invite
// or a join waiting for the host), for the background watcher.
func (a *Agent) Rooms() (open []string, pairing bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	convs, _ := a.Store.ListConversations()
	for _, c := range convs {
		switch c.Status {
		case "active", StatusAwaitingConfirmation:
			if _, q := a.Store.Quarantined(c.RoomID); !q {
				open = append(open, c.RoomID)
			}
		case "awaiting_host":
			pairing = true
		}
	}
	invs, _ := a.Store.ListInvites()
	for _, inv := range invs {
		if !inv.Revoked && time.Now().Unix() < inv.ExpiresAt && len(inv.Rooms) < inv.MaxJoins {
			pairing = true
		}
	}
	return open, pairing
}

// PollRoom long-polls one conversation: it returns as soon as the relay has
// something for it, or after wait.
func (a *Agent) PollRoom(ctx context.Context, room string, wait time.Duration) {
	a.poll(ctx, room, max(0, min(int(wait.Seconds()), 55)))
}

// Check pairs pending conversations and returns new messages.
// conversationID "" means all conversations.
func (a *Agent) Check(ctx context.Context, conversationID string, wait time.Duration) (*CheckResult, error) {
	deadline := time.Now().Add(wait)
	for {
		ws := 0
		if conversationID != "" && wait > 0 {
			ws = max(0, min(int(time.Until(deadline).Seconds()), 55))
		}
		ch := a.changed()
		a.poll(ctx, conversationID, ws)
		res := a.drain(conversationID)
		if len(res.Messages) > 0 || len(res.NewConversations) > 0 || len(res.Warnings) > 0 || wait <= 0 || time.Now().After(deadline) {
			return res, nil
		}
		if conversationID == "" || ws == 0 {
			// The background watcher long-polls every conversation and
			// signals as soon as something arrives; the timer is a fallback.
			select {
			case <-ctx.Done():
				return res, nil
			case <-ch:
			case <-time.After(min(5*time.Second, max(time.Until(deadline), 10*time.Millisecond))):
			}
		}
	}
}
