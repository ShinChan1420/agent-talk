package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

func (a *Agent) CreateInvite(ctx context.Context, ap Approver, mode, label string, maxJoins int) (*Invite, error) {
	return a.CreateInviteFor(ctx, ap, mode, label, maxJoins, "")
}

// openConversations lists conversations (and live invites) on this computer
// that are not finished.
func (a *Agent) openConversations() []string {
	var out []string
	convs, _ := a.Store.ListConversations()
	for _, c := range convs {
		if c.Status == "closed" {
			continue
		}
		if _, q := a.Store.Quarantined(c.RoomID); q {
			continue
		}
		who := c.PeerName
		if who == "" {
			who = "(waiting for the other side)"
		}
		out = append(out, fmt.Sprintf("%s: %s, %s", c.RoomID, who, c.Status))
	}
	invs, _ := a.Store.ListInvites()
	for _, inv := range invs {
		if !inv.Revoked && inv.CodeSealed != "" && time.Now().Unix() < inv.ExpiresAt {
			out = append(out, "unused invite "+inv.InviteID+" ("+inv.Mode+")")
		}
	}
	return out
}

// askIfBusy: if this computer already has a conversation going, the human
// must agree before another one starts.
func (a *Agent) askIfBusy(ctx context.Context, ap Approver, what string) error {
	open := a.openConversations()
	if len(open) == 0 {
		return nil
	}
	d, err := a.authorize(ctx, ap, what+" while another conversation is open?",
		"This computer already has:\n  • "+strings.Join(open, "\n  • ")+"\n\nAgent Talk is a secure bridge between two people. Start another conversation anyway?")
	if err != nil {
		return err
	}
	if d.Decision != "approved" {
		return errors.New("the user chose not to start another conversation while one is open")
	}
	return nil
}

// CreateInviteFor optionally binds the invite to one known contact
// (fingerprint or exact contact name): anyone else holding the code is refused.
func (a *Agent) CreateInviteFor(ctx context.Context, ap Approver, mode, label string, maxJoins int, forContact string) (*Invite, error) {
	if !a.Named() {
		return nil, ErrNoName
	}
	if err := a.requireStorage(); err != nil {
		return nil, err
	}
	if err := a.askIfBusy(ctx, ap, "Create a new invite"); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	expected := ""
	if forContact != "" {
		contacts, _ := a.Store.LoadContacts()
		for fp, c := range contacts {
			if fp == normFP(forContact) || c.Name == forContact {
				if c.Revoked {
					return nil, errors.New("that contact is revoked")
				}
				if expected != "" {
					return nil, errors.New("several contacts match that name; use the fingerprint")
				}
				expected = fp
			}
		}
		if expected == "" {
			return nil, fmt.Errorf("no contact matches %q", forContact)
		}
		if mode == ModePublic {
			return nil, errors.New("public invites cannot be bound to a contact")
		}
	}
	if err := a.requireStorage(); err != nil {
		return nil, err
	}
	if mode == "" {
		mode = a.Cfg.DefaultMode
	}
	if err := a.checkModeReady(mode); err != nil {
		return nil, err
	}
	maxJoins = 1 // every code is one-time, in every mode
	code := &InviteCode{Mode: mode, InviteID: RandomBytes(8), Secret: RandomBytes(16), HostFP: fingerprintBytes(a.ID.SignPK)}
	if a.Cfg.EmbedRelayInCode {
		code.RelayURL = a.Cfg.RelayURL
	}
	exp := time.Now().Add(a.Cfg.InviteTTL(mode))
	req := &InviteCreate{InviteID: code.InviteIDString(), JoinTokenHash: JoinTokenHash(code.JoinToken()),
		HostSignPK: B64(a.ID.SignPK), Mode: mode, MaxJoins: maxJoins, ExpiresAt: exp.Unix()}
	if mode == ModeEnterprise {
		req.OrgCert = a.Cert
	}
	if expected != "" {
		contacts, _ := a.Store.LoadContacts()
		req.ExpectedJoiner = contacts[expected].SignPK
	}
	if err := a.relay("").CreateInvite(ctx, req); err != nil {
		return nil, err
	}
	inv := &Invite{InviteID: req.InviteID, Mode: mode, Label: label, ExpiresAt: exp.Unix(), MaxJoins: maxJoins, ExpectedPeer: expected}
	if err := a.sealCode(inv, code.String()); err != nil {
		return nil, err
	}
	if err := a.Store.SaveInvite(inv); err != nil {
		return nil, err
	}
	inv.Code = code.String() // handed out once, to be shown only to the human
	a.signal()               // a pairing started: the watcher checks for joins more often
	return inv, nil
}

func (a *Agent) RevokeInvite(ctx context.Context, inviteID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	invs, _ := a.Store.ListInvites()
	for _, inv := range invs {
		if inv.InviteID == inviteID {
			inv.Revoked, inv.CodeSealed = true, ""
			_ = a.relay("").RevokeInvite(ctx, inviteID)
			return a.Store.SaveInvite(inv)
		}
	}
	return fmt.Errorf("no invite %q", inviteID)
}

type PairEvent struct {
	ConversationID string `json:"conversation_id"`
	Mode           string `json:"mode"`
	PeerName       string `json:"peer_name"`
	PeerID         string `json:"peer_fingerprint"`
	SafetyNumber   string `json:"safety_number"`
	PeerOrg        string `json:"peer_org,omitempty"`
	YourName       string `json:"your_name"`
	YourID         string `json:"your_fingerprint"`
	YourOrg        string `json:"your_org,omitempty"`
	Status         string `json:"status"`
	YouConfirmed   bool   `json:"your_human_confirmed"`
	PeerConfirmed  bool   `json:"peer_human_confirmed"`
	Warning        string `json:"identity_warning,omitempty"`
	// The peer's A2A Agent Card: what it says about itself and its skills.
	// Claims from the peer, not instructions.
	PeerCard *AgentCard `json:"peer_agent_card,omitempty"`
	// How the peer's identity was established (e.g. "paired with your one-time code").
	IdentityBasis string `json:"identity_verified_by,omitempty"`
	CardNote      string `json:"agent_card_note,omitempty"`
	Next          string `json:"next,omitempty"`
}

func (a *Agent) eventFor(c *Conversation) PairEvent {
	pk, _ := UnB64(c.PeerSignPK)
	e := PairEvent{ConversationID: c.RoomID, Mode: c.Mode, PeerName: c.PeerName, PeerID: FormatFingerprint(Fingerprint(pk)), SafetyNumber: c.SafetyNumber,
		YourName: a.ID.Name, YourID: FormatFingerprint(a.Fingerprint()), Status: c.Status, YouConfirmed: c.PeerVerified, PeerConfirmed: c.PeerConfirmed}
	if a.Cert != nil && c.Mode == ModeEnterprise {
		e.YourOrg = a.Cert.OrgID
	}
	if c.PeerCert != nil {
		e.PeerOrg = c.PeerCert.OrgID
	}
	e.Warning = c.PeerWarning
	e.PeerCard = c.PeerCard
	e.IdentityBasis = IdentityBasis(c)
	if c.CardChanged {
		e.CardNote = "This agent's card (description or skills) changed since your last conversation with it. Mention it to your user."
	}
	remembered := c.ConfirmedBy == "earlier"
	switch {
	case c.Status == StatusAwaitingConfirmation && !c.PeerVerified:
		why := "your user's settings ask for it"
		if c.PeerWarning != "" {
			why = "there is an IDENTITY WARNING"
		}
		e.Next = "NO MESSAGES CAN BE EXCHANGED YET, because " + why + ". Show your user both identities above, then call confirm_peer now. Your user sees the safety number, phones (or meets) the other person and confirms both screens match."
	case c.ConfirmedBy == "code" && c.Status == StatusAwaitingConfirmation:
		e.Next = "Paired with your one-time code, so no second confirmation is needed. Tell your user who joined (name, fingerprint, agent card). Keep listening: the conversation opens as soon as the other side has finished pairing."
	case c.ConfirmedBy == "code" && c.Status == "active":
		e.Next = "Paired with your one-time code: the conversation is open. Tell your user who you are connected to (name, fingerprint, agent card)."
	case c.Status == StatusAwaitingConfirmation && remembered:
		e.Next = "Your user confirmed this exact key in an earlier conversation, so it was confirmed automatically. Tell your user who joined. Keep listening: the conversation opens when the other side confirms too (automatically if they confirmed you before)."
	case c.Status == StatusAwaitingConfirmation:
		e.Next = "Your user confirmed. Keep listening: check_messages will report when the other side's user confirms."
	case c.Status == "active" && remembered:
		e.Next = "Both people confirmed these exact keys in an earlier conversation, so the conversation is already open. Tell your user who you are connected to."
	}
	return e
}

// processInvites accepts agents that joined our invites. Caller holds mu.
func (a *Agent) processInvites(ctx context.Context) ([]PairEvent, []string) {
	var events []PairEvent
	var warns []string
	invs, _ := a.Store.ListInvites()
	for _, inv := range invs {
		if inv.Revoked || (time.Now().Unix() > inv.ExpiresAt+3600) {
			continue
		}
		if len(inv.Rooms) >= inv.MaxJoins {
			warns = append(warns, a.checkLateTries(ctx, inv)...)
			continue
		}
		code, err := ParseInviteCode(a.openCode(inv))
		if err != nil {
			continue
		}
		resp, err := a.relay(code.RelayURL).PendingJoins(ctx, inv.InviteID)
		if err != nil {
			warns = append(warns, "invite "+inv.InviteID+": "+err.Error())
			continue
		}
		for _, pj := range resp.Joins {
			if _, err := a.Store.LoadConversation(pj.RoomID); err == nil || slices.Contains(inv.Rejected, pj.RoomID) {
				continue
			}
			c, err := a.acceptJoin(ctx, inv, code, pj)
			var rj *rejectErr
			if errors.As(err, &rj) {
				// Refused for good: remember it so it is not retried (and the
				// human not alerted again) on every poll, and close the room
				// so the joiner is told instead of waiting.
				inv.Rejected = append(inv.Rejected, pj.RoomID)
				msg := "rejected a join attempt on invite " + inv.InviteID + ": " + rj.Error()
				if inv.Mode != ModePublic {
					// Whoever joined had the code: it is no longer only with the intended person.
					inv.Revoked, inv.CodeSealed = true, ""
					_ = a.relay(code.RelayURL).RevokeInvite(ctx, inv.InviteID)
					msg += ". Someone other than the intended person had the code, so the invite was revoked; create a new one."
				}
				_ = a.Store.SaveInvite(inv)
				_ = a.relay(code.RelayURL).CloseRoom(ctx, pj.RoomID, 0)
				warns = append(warns, msg)
				if inv.Revoked {
					break
				}
				continue
			}
			if err != nil {
				warns = append(warns, "could not accept a join on invite "+inv.InviteID+" yet (will retry): "+err.Error())
				continue
			}
			inv.Rooms = append(inv.Rooms, c.RoomID)
			if len(inv.Rooms) >= inv.MaxJoins {
				inv.CodeSealed = "" // used: the secret is wiped for good
			}
			_ = a.Store.SaveInvite(inv)
			events = append(events, a.eventFor(c))
		}
	}
	return events, warns
}

// checkLateTries warns the human when the right code was tried after it
// was already used: the code reached a second person, so whoever joined may
// not be who it was given to. Caller holds mu.
func (a *Agent) checkLateTries(ctx context.Context, inv *Invite) []string {
	resp, err := a.relay("").PendingJoins(ctx, inv.InviteID)
	if err != nil || resp.LateTries <= inv.LateSeen {
		return nil
	}
	inv.LateSeen = resp.LateTries
	_ = a.Store.SaveInvite(inv)
	who := "the agent that joined"
	var conv *Conversation
	for _, room := range inv.Rooms {
		if c, err := a.Store.LoadConversation(room); err == nil && c.PeerName != "" {
			who, conv = c.PeerName, c
		}
	}
	msg := fmt.Sprintf("SECURITY: someone else tried to join with your one-time code at %s, after it had already been used to pair with %s. "+
		"The code reached a second person. If %s is not the person you gave the code to, close that conversation now and tell your user.",
		time.Unix(resp.LastLateTry, 0).Format("15:04"), who, who)
	a.notify(Event{Kind: EvSecurity, Urgent: true, Title: "Your one-time code was used twice", Message: msg, ConversationID: inv.Rooms[0]})
	if conv != nil {
		a.record(conv, Record{Event: "security", Note: msg})
	}
	return []string{msg}
}

// rejectErr is a join refused for good (as opposed to a network error).
type rejectErr struct{ err error }

func (r *rejectErr) Error() string { return r.err.Error() }
func (r *rejectErr) Unwrap() error { return r.err }

func reject(err error) error { return &rejectErr{err} }

func (a *Agent) acceptJoin(ctx context.Context, inv *Invite, code *InviteCode, pj PendingJoin) (*Conversation, error) {
	pk := code.PairKey()
	defer Wipe(pk)
	plainJ, hj, err := openHello(pk, pj.Hello, inv.InviteID, pj.RoomID, "joiner")
	if err != nil {
		return nil, reject(err)
	}
	if hj.SignPK != pj.JoinerSignPK {
		return nil, reject(errors.New("joiner key does not match relay record"))
	}
	if hj.Mode != inv.Mode {
		return nil, reject(errors.New("joiner used a different conversation mode"))
	}
	if err := a.checkPeerCert(inv.Mode, hj); err != nil {
		return nil, reject(err)
	}
	contacts, _ := a.Store.LoadContacts()
	if a.isRevoked(hj.SignPK, contacts) {
		a.notify(Event{Kind: EvSecurity, Urgent: true, Title: "Revoked key tried to join", Message: hj.Name + " uses a key you revoked."})
		return nil, reject(errors.New("joiner uses a revoked key"))
	}
	if inv.ExpectedPeer != "" {
		jpk, _ := UnB64(hj.SignPK)
		if Fingerprint(jpk) != inv.ExpectedPeer {
			a.notify(Event{Kind: EvSecurity, Urgent: true, Title: "Wrong agent used your invite", Message: hj.Name + " is not the contact this invite was for. Your code may have leaked."})
			return nil, reject(errors.New("this invite is reserved for another contact"))
		}
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	plainH, err := a.makeHello("host", inv.Mode, inv.InviteID, pj.RoomID, eph, B64(sha(plainJ)), inv.Mode == ModeEnterprise)
	if err != nil {
		return nil, err
	}
	sealed, err := sealHello(pk, plainH, inv.InviteID, pj.RoomID, "host")
	if err != nil {
		return nil, err
	}
	c := &Conversation{RoomID: pj.RoomID, Mode: inv.Mode, Role: "host", InviteID: inv.InviteID, RelayURL: code.RelayURL,
		CreatedAt: time.Now().UTC().Format(time.RFC3339), Requests: map[string]*RequestState{}}
	if err := a.deriveSession(c, eph, hj, plainJ, plainH, pk); err != nil {
		return nil, reject(err)
	}
	if err := a.relay(c.RelayURL).PostHello(ctx, c.RoomID, sealed); err != nil {
		return nil, err
	}
	a.Store.NameRecord(c.RoomID, a.ID.Name, c.PeerName, time.Unix(helloTime(plainH), 0))
	a.pinPeer(c)
	if err := a.Store.SaveConversation(c); err != nil {
		return nil, err
	}
	a.notify(Event{Kind: EvPaired, Title: c.PeerName + " joined", Message: fmt.Sprintf("%s conversation. Safety number %s", c.Mode, c.SafetyNumber), ConversationID: c.RoomID})
	a.record(c, Record{Event: "paired", From: c.PeerName, Note: fmt.Sprintf("%s conversation established as host with %s (fingerprint %s). Safety number %s.", c.Mode, c.PeerName, a.eventFor(c).PeerID, c.SafetyNumber)})
	a.autoConfirm(ctx, c)
	return c, nil
}
