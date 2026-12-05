package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

func (a *Agent) Join(ctx context.Context, ap Approver, codeStr string, wait time.Duration) (*Conversation, error) {
	if !a.Named() {
		return nil, ErrNoName
	}
	if err := a.requireStorage(); err != nil {
		return nil, err
	}
	if err := a.askIfBusy(ctx, ap, "Join a new conversation"); err != nil {
		return nil, err
	}
	a.mu.Lock()
	if err := a.requireStorage(); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	code, err := ParseInviteCode(codeStr)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if err := a.checkModeReady(code.Mode); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if subtle.ConstantTimeCompare(code.HostFP, fingerprintBytes(a.ID.SignPK)) == 1 {
		a.mu.Unlock()
		return nil, errors.New("this is your own invite code; give it to the other agent")
	}
	relayURL := code.RelayURL
	room := B64(RandomBytes(16))
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	invite := code.InviteIDString()
	if relayURL != "" && !a.Cfg.RelayAllowed(relayURL) {
		a.mu.Unlock()
		return nil, fmt.Errorf("the invite points to relay %s, which the admin policy does not allow", relayURL)
	}
	plainJ, err := a.makeHello("joiner", code.Mode, invite, room, eph, "", code.Mode == ModeEnterprise)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	pk := code.PairKey()
	sealed, err := sealHello(pk, plainJ, invite, room, "joiner")
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	jr := &JoinRequest{RoomID: room, JoinToken: B64(code.JoinToken()), JoinerSignPK: B64(a.ID.SignPK), Hello: sealed}
	if code.Mode == ModeEnterprise {
		jr.OrgCert = a.Cert
	}
	if err := a.relay(relayURL).Join(ctx, invite, jr); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	c := &Conversation{RoomID: room, Mode: code.Mode, Role: "joiner", Status: "awaiting_host", InviteID: invite, RelayURL: relayURL,
		CreatedAt: time.Now().UTC().Format(time.RFC3339), Requests: map[string]*RequestState{},
		PendingPairKey: B64(pk), PendingEphSK: B64(eph.Bytes()), PendingHello: B64(plainJ), PendingHostFP: hex.EncodeToString(code.HostFP)}
	Wipe(pk)
	if err := a.Store.SaveConversation(c); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	a.mu.Unlock()
	a.signal() // a pairing started: the watcher checks for the host's answer more often

	deadline := time.Now().Add(wait)
	for {
		a.mu.Lock()
		c, _ = a.Store.LoadConversation(room)
		done, err := a.finalizeJoin(ctx, c)
		a.mu.Unlock()
		if err != nil || done || time.Now().After(deadline) {
			return c, err
		}
		select {
		case <-ctx.Done():
			return c, nil
		case <-time.After(time.Second):
		}
	}
}

// finalizeJoin completes pairing once the host has answered. Caller holds mu.
func (a *Agent) finalizeJoin(ctx context.Context, c *Conversation) (bool, error) {
	if c.Status != "awaiting_host" {
		return c.Status == "active", nil
	}
	sealed, err := a.relay(c.RelayURL).GetHello(ctx, c.RoomID)
	var re *RelayError
	if errors.As(err, &re) && re.Status == 425 {
		return false, nil // the host has not answered yet
	}
	if errors.As(err, &re) && (re.Status == 404 || re.Status == 410) {
		// The host refused this join, or the invite expired or was revoked
		// and the relay dropped the room. It will never complete.
		msg := "the host did not accept this join (they declined it, or the invite expired or was revoked). Ask them for a new code."
		c.Status = "closed"
		c.PendingPairKey, c.PendingEphSK, c.PendingHello, c.PendingHostFP = "", "", "", ""
		_ = a.Store.SaveConversation(c)
		a.notify(Event{Kind: EvSecurity, Title: "Join did not complete", Message: msg, ConversationID: c.RoomID})
		_ = a.relay(c.RelayURL).CloseRoom(ctx, c.RoomID, 0)
		return false, errors.New(c.RoomID + ": " + msg)
	}
	if err != nil {
		return false, err
	}
	pk, _ := UnB64(c.PendingPairKey)
	defer Wipe(pk) // also needed for the session key below
	plainH, hh, err := openHello(pk, sealed, c.InviteID, c.RoomID, "host")
	fail := func(msg string) (bool, error) {
		a.notify(Event{Kind: EvSecurity, Title: "Pairing aborted", Message: msg, Urgent: true, ConversationID: c.RoomID})
		a.record(c, Record{Event: "security", Note: msg})
		c.Status = "closed"
		c.PendingPairKey, c.PendingEphSK = "", ""
		_ = a.Store.SaveConversation(c)
		a.finalize(c, "Pairing aborted for security reasons.")
		return false, errors.New("SECURITY: " + msg)
	}
	if err != nil {
		return fail("host hello rejected: " + err.Error())
	}
	hostPK, _ := UnB64(hh.SignPK)
	wantFP, _ := hex.DecodeString(c.PendingHostFP)
	if subtle.ConstantTimeCompare(fingerprintBytes(hostPK), wantFP) != 1 {
		return fail("the host's identity does not match the fingerprint inside the invite code (possible man-in-the-middle); pairing aborted")
	}
	plainJ, _ := UnB64(c.PendingHello)
	if hh.JoinerHelloHash != B64(sha(plainJ)) {
		return fail("host answered a different join request; pairing aborted")
	}
	if hh.Mode != c.Mode {
		return fail("host changed the conversation mode; pairing aborted")
	}
	if err := a.checkPeerCert(c.Mode, hh); err != nil {
		return fail(err.Error())
	}
	if contacts, _ := a.Store.LoadContacts(); a.isRevoked(hh.SignPK, contacts) {
		return fail("the host uses a key you revoked; pairing aborted")
	}
	ephB, _ := UnB64(c.PendingEphSK)
	eph, err := ecdh.X25519().NewPrivateKey(ephB)
	Wipe(ephB)
	if err != nil {
		return false, err
	}
	if err := a.deriveSession(c, eph, hh, plainJ, plainH, pk); err != nil {
		return false, err
	}
	c.PendingPairKey, c.PendingEphSK, c.PendingHello, c.PendingHostFP = "", "", "", ""
	a.Store.NameRecord(c.RoomID, c.PeerName, a.ID.Name, time.Unix(hh.Time, 0))
	a.pinPeer(c)
	if err := a.Store.SaveConversation(c); err != nil {
		return false, err
	}
	a.notify(Event{Kind: EvPaired, Title: "Connected to " + c.PeerName, Message: fmt.Sprintf("%s conversation. Safety number %s", c.Mode, c.SafetyNumber), ConversationID: c.RoomID})
	a.record(c, Record{Event: "paired", From: c.PeerName, Note: fmt.Sprintf("%s conversation established as joiner with %s (fingerprint %s, matches invite code). Safety number %s.", c.Mode, c.PeerName, a.eventFor(c).PeerID, c.SafetyNumber)})
	a.autoConfirm(ctx, c)
	return true, nil
}
