package core

import (
	"encoding/json"
	"errors"
	"strings"
)

func (a *Agent) inboxKey() []byte { return inboxKeyFrom(a.Store.MacKey) }

func inboxKeyFrom(mac []byte) []byte {
	return HKDF(mac, []byte("agent-talk"), "agent-talk/inbox/v1", 32)
}

// openWithOld opens with the current key, then with keys from before an
// identity rotation (the entry itself sits in a file sealed by the new key).
func (a *Agent) openWithOld(derive func([]byte) []byte, nonce, ct, aad []byte) ([]byte, error) {
	pt, err := Open(derive(a.Store.MacKey), nonce, ct, aad)
	for _, old := range a.Store.OldMacKeys {
		if err == nil {
			break
		}
		pt, err = Open(derive(old), nonce, ct, aad)
	}
	return pt, err
}

func (a *Agent) sealInbox(room string, in *Incoming) (string, error) {
	b, _ := json.Marshal(in)
	nonce, ct, err := Seal(a.inboxKey(), b, []byte("inbox|"+room))
	if err != nil {
		return "", err
	}
	return B64(nonce) + "." + B64(ct), nil
}

func (a *Agent) openInbox(room, box string) (Incoming, error) {
	var in Incoming
	n, c, ok := strings.Cut(box, ".")
	if !ok {
		return in, errors.New("corrupt inbox entry")
	}
	nonce, err1 := UnB64(n)
	ct, err2 := UnB64(c)
	if errors.Join(err1, err2) != nil {
		return in, errors.New("corrupt inbox entry")
	}
	pt, err := a.openWithOld(inboxKeyFrom, nonce, ct, []byte("inbox|"+room))
	if err != nil {
		return in, err
	}
	return in, json.Unmarshal(pt, &in)
}

func (a *Agent) codeKey() []byte { return codeKeyFrom(a.Store.MacKey) }

func codeKeyFrom(mac []byte) []byte {
	return HKDF(mac, []byte("agent-talk"), "agent-talk/invite-code/v1", 32)
}

func (a *Agent) sealCode(inv *Invite, code string) error {
	nonce, ct, err := Seal(a.codeKey(), []byte(code), []byte("invite|"+inv.InviteID))
	if err != nil {
		return err
	}
	inv.CodeSealed = B64(nonce) + "." + B64(ct)
	return nil
}

func (a *Agent) openCode(inv *Invite) string {
	n, c, ok := strings.Cut(inv.CodeSealed, ".")
	if !ok {
		return ""
	}
	nonce, err1 := UnB64(n)
	ct, err2 := UnB64(c)
	if errors.Join(err1, err2) != nil {
		return ""
	}
	pt, err := a.openWithOld(codeKeyFrom, nonce, ct, []byte("invite|"+inv.InviteID))
	if err != nil {
		return ""
	}
	return string(pt)
}

// MaskCode is what the AGENT sees instead of the code.
func MaskCode(code string) string {
	if len(code) < 12 {
		return "(hidden)"
	}
	return code[:6] + "•••••-•••••-••• (one-time code shown only to your user)"
}
