// Package relay is the Agent Talk mailbox server.
//
// Store-and-forward only: the relay keeps a message just until the other
// member has received it, then deletes it. Pairing hellos are deleted once
// used, everything is wiped when a conversation closes, and undelivered
// ciphertext expires after a week. The only lasting copies of a conversation
// are on the two agents' computers.
//
// The relay is NOT trusted with content: it only ever stores sealed hellos
// and end-to-end encrypted messages. It does enforce access control so that
// outsiders cannot even fetch the ciphertext:
//   - invites can only be joined with a join token derived from the invite
//     secret (the relay only knows its hash);
//   - every room is locked to exactly two signing keys; every request must be
//     signed by one of them;
//   - in enterprise mode (or when started with --org-root) members must
//     present an organisation certificate.
package relay

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

type invite struct {
	core.InviteCreate
	Joins   []string `json:"joins"`
	Revoked bool     `json:"revoked"`
	// Attempts to join with the right code after it was used: the code
	// reached someone besides the joiner. Reported to the host.
	LateTries   int   `json:"late_tries,omitempty"`
	LastLateTry int64 `json:"last_late_try,omitempty"`
}

type room struct {
	ID           string               `json:"id"`
	InviteID     string               `json:"invite_id"`
	Mode         string               `json:"mode"`
	Host         string               `json:"host"`
	Joiner       string               `json:"joiner"`
	JoinHello    string               `json:"join_hello"`
	HostHello    string               `json:"host_hello,omitempty"`
	CreatedAt    int64                `json:"created_at"`
	LastActive   int64                `json:"last_active,omitempty"` // last request by either member
	Messages     []core.StoredMessage `json:"messages"`
	LastSeq      map[string]int64     `json:"last_seq"`
	Closed       bool                 `json:"closed"`
	ClosedBy     map[string]bool      `json:"closed_by,omitempty"`
	ClosedReason string               `json:"closed_reason,omitempty"`
}

type state struct {
	Invites map[string]*invite `json:"invites"`
	Rooms   map[string]*room   `json:"rooms"`
	NextIdx int64              `json:"next_idx"`
}

type Options struct {
	// File to persist state (ciphertext only). Empty = memory only.
	StateFile string
	// If non-empty, ALL rooms require members with a certificate from one
	// of these org roots (lock the relay to your organisation).
	OrgRoots []string
	// Agent keys (sign_pk or fingerprint) that may not use this relay.
	RevokedKeys []string
	// Limits
	MaxRoomMessages int
	MaxBodyBytes    int64
	// Live (unexpired, unrevoked) invites one key may hold, and in total.
	MaxInvitesPerKey int
	MaxInvites       int
	// New invites per client address per hour. Keys are free to make, so the
	// per-key limits alone do not stop one machine from filling the relay.
	InvitesPerIPPerHour int
	// TrustCloudflareIP takes the client address from CF-Connecting-IP (only
	// when the relay is reachable through Cloudflare alone).
	TrustCloudflareIP bool
	Logger            *log.Logger
}

// UndeliveredTTL is how long ciphertext waits for a recipient that never comes.
var UndeliveredTTL = 7 * 24 * time.Hour

// RoomIdleTTL forgets a room (and its metadata: who talked to whom, when)
// once neither member has used it for this long, closed or not.
var RoomIdleTTL = 7 * 24 * time.Hour

// SweepInterval is how often expired state is cleaned up.
var SweepInterval = time.Minute

type Server struct {
	lastSweep time.Time
	opt       Options
	mu        sync.Mutex
	st        state
	notify    map[string]chan struct{}
	limiter   map[string][]time.Time
	ipInvites map[string][]time.Time
}

func New(opt Options) (*Server, error) {
	if opt.MaxRoomMessages == 0 {
		opt.MaxRoomMessages = 10000
	}
	if opt.MaxBodyBytes == 0 {
		opt.MaxBodyBytes = 1 << 20
	}
	if opt.MaxInvitesPerKey == 0 {
		opt.MaxInvitesPerKey = 50
	}
	if opt.MaxInvites == 0 {
		opt.MaxInvites = 50000
	}
	if opt.InvitesPerIPPerHour == 0 {
		opt.InvitesPerIPPerHour = 120
	}
	if opt.Logger == nil {
		opt.Logger = log.New(os.Stderr, "relay ", log.LstdFlags)
	}
	s := &Server{opt: opt, st: state{Invites: map[string]*invite{}, Rooms: map[string]*room{}},
		notify: map[string]chan struct{}{}, limiter: map[string][]time.Time{}, ipInvites: map[string][]time.Time{}}
	if opt.StateFile != "" {
		if b, err := os.ReadFile(opt.StateFile); err == nil {
			if err := json.Unmarshal(b, &s.st); err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return s, nil
}

func (s *Server) persist() {
	if s.opt.StateFile == "" {
		return
	}
	b, _ := json.Marshal(&s.st)
	tmp := s.opt.StateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, s.opt.StateFile)
	}
}

func (s *Server) wake(roomID string) {
	if ch, ok := s.notify[roomID]; ok {
		close(ch)
		delete(s.notify, roomID)
	}
}

type httpErr struct {
	code int
	msg  string
}

func fail(code int, msg string) *httpErr { return &httpErr{code, msg} }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) rateOK(key string) bool {
	now := time.Now()
	win := s.limiter[key][:0]
	for _, t := range s.limiter[key] {
		if now.Sub(t) < time.Minute {
			win = append(win, t)
		}
	}
	if len(win) >= 600 {
		s.limiter[key] = win
		return false
	}
	s.limiter[key] = append(win, now)
	return true
}

// ipOK limits invite creation per client address. Caller holds mu.
func (s *Server) ipOK(ip string) bool {
	now := time.Now()
	win := s.ipInvites[ip][:0]
	for _, t := range s.ipInvites[ip] {
		if now.Sub(t) < time.Hour {
			win = append(win, t)
		}
	}
	if len(win) >= s.opt.InvitesPerIPPerHour {
		s.ipInvites[ip] = win
		return false
	}
	s.ipInvites[ip] = append(win, now)
	return true
}

func (s *Server) clientIP(r *http.Request) string {
	if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); s.opt.TrustCloudflareIP && net.ParseIP(ip) != nil {
		return ip
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// LocalOnly serves h only to requests from this machine (loopback), plus
// /healthz to anyone. Use it when the relay sits behind a public tunnel that
// should expose the hosted MCP endpoints only: hosted agents reach the relay
// over loopback inside the same process's machine or container.
// allowedHosts, if given, also serve the relay API to requests addressed to
// those hostnames (a public relay address such as relay.example.com, reached
// through a tunnel), so agents running on people's own computers can use it.
func LocalOnly(h http.Handler, allowedHosts ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		ok := r.URL.Path == "/healthz" || (err == nil && ip != nil && ip.IsLoopback())
		reqHost := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		for _, a := range allowedHosts {
			ok = ok || (a != "" && reqHost == strings.ToLower(a))
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// touch marks a room as in use. Kept in memory; written with the next change.
func touch(rm *room) { rm.LastActive = time.Now().Unix() }

func (s *Server) revoked(caller string) bool {
	pk, _ := core.UnB64(caller)
	fp := core.Fingerprint(pk)
	for _, r := range s.opt.RevokedKeys {
		r = strings.TrimSpace(r)
		if r == caller || strings.ToUpper(strings.ReplaceAll(r, " ", "")) == fp {
			return true
		}
	}
	return false
}

func validKey(b64 string) bool {
	b, err := core.UnB64(b64)
	return err == nil && len(b) == ed25519.PublicKeySize
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	_, err := core.UnB64(id)
	return err == nil
}

func (s *Server) checkCert(mode string, cert *core.OrgCert, key string) *httpErr {
	if len(s.opt.OrgRoots) == 0 {
		return nil
	}
	pk, _ := core.UnB64(key)
	if err := cert.Verify(s.opt.OrgRoots, pk); err != nil {
		return fail(403, "this relay only serves members of its organisation: "+err.Error())
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.opt.MaxBodyBytes))
	if err != nil {
		writeJSON(w, 413, map[string]string{"error": "body too large"})
		return
	}
	if r.URL.Path == "/healthz" {
		writeJSON(w, 200, map[string]string{"status": "ok"})
		return
	}
	// A2A SendMessage authenticates with a Bearer JWT naming both agents;
	// everything else (and older agents) with a signed request.
	var caller, bearer string
	if r.URL.Path == "/v1/a2a" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		bearer = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		caller, err = s.verifyBearer(body, bearer)
	} else {
		caller, err = core.VerifyRequest(r, body)
	}
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": err.Error()})
		return
	}
	if s.revoked(caller) {
		writeJSON(w, 403, map[string]string{"error": "this key has been revoked on this relay"})
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	var out any
	var he *httpErr
	s.mu.Lock()
	s.sweep()
	if !s.rateOK(caller) {
		s.mu.Unlock()
		writeJSON(w, 429, map[string]string{"error": "rate limited"})
		return
	}
	switch {
	case r.Method == "POST" && len(parts) == 2 && parts[0] == "v1" && parts[1] == "invites":
		if !s.ipOK(s.clientIP(r)) {
			he = fail(429, "too many new invites from this address; try again later")
			break
		}
		he = s.createInvite(caller, body)
	case r.Method == "POST" && len(parts) == 4 && parts[1] == "invites" && parts[3] == "join":
		he = s.join(caller, parts[2], body)
	case r.Method == "GET" && len(parts) == 4 && parts[1] == "invites" && parts[3] == "joins":
		out, he = s.pendingJoins(caller, parts[2])
	case r.Method == "DELETE" && len(parts) == 3 && parts[1] == "invites":
		he = s.revoke(caller, parts[2])
	case len(parts) == 4 && parts[1] == "rooms" && parts[3] == "hello":
		out, he = s.hello(caller, r.Method, parts[2], body)
	case r.Method == "POST" && len(parts) == 4 && parts[1] == "rooms" && parts[3] == "messages":
		he = s.post(caller, parts[2], body)
	case r.Method == "POST" && len(parts) == 2 && parts[0] == "v1" && parts[1] == "a2a":
		out, he = s.a2a(caller, body, bearer)
	case r.Method == "GET" && len(parts) == 4 && parts[1] == "rooms" && parts[3] == "messages":
		s.mu.Unlock()
		s.get(w, r, caller, parts[2])
		return
	case r.Method == "DELETE" && len(parts) == 3 && parts[1] == "rooms":
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		he = s.closeRoom(caller, parts[2], after, r.URL.Query().Get("reason"))
	default:
		he = fail(404, "not found")
	}
	s.mu.Unlock()
	if he != nil && out != nil { // A2A JSON-RPC error object
		writeJSON(w, he.code, out)
		return
	}
	if he != nil {
		writeJSON(w, he.code, map[string]string{"error": he.msg})
		return
	}
	if out == nil {
		out = map[string]string{"status": "ok"}
	}
	writeJSON(w, 200, out)
}

func (s *Server) createInvite(caller string, body []byte) *httpErr {
	var in core.InviteCreate
	if json.Unmarshal(body, &in) != nil || !validID(in.InviteID) || in.JoinTokenHash == "" {
		return fail(400, "bad invite")
	}
	if in.HostSignPK != caller {
		return fail(403, "invite must be created by the host key")
	}
	if !core.ValidMode(in.Mode) || in.MaxJoins < 1 || in.MaxJoins > 1000 {
		return fail(400, "bad mode or max_joins")
	}
	if in.MaxJoins != 1 {
		return fail(400, "invite codes are one-time: max_joins must be 1")
	}
	if in.ExpiresAt < time.Now().Unix() || in.ExpiresAt > time.Now().Add(31*24*time.Hour).Unix() {
		return fail(400, "bad expiry")
	}
	if he := s.checkCert(in.Mode, in.OrgCert, caller); he != nil {
		return he
	}
	if _, exists := s.st.Invites[in.InviteID]; exists {
		return fail(409, "invite id in use")
	}
	live, mine := 0, 0
	for _, inv := range s.st.Invites {
		if !inv.Revoked && time.Now().Unix() <= inv.ExpiresAt {
			live++
			if inv.HostSignPK == caller {
				mine++
			}
		}
	}
	if mine >= s.opt.MaxInvitesPerKey {
		return fail(429, "this agent has too many open invites; revoke some or wait for them to expire")
	}
	if live >= s.opt.MaxInvites {
		return fail(503, "relay is full; try again later")
	}
	s.st.Invites[in.InviteID] = &invite{InviteCreate: in}
	s.persist()
	s.opt.Logger.Printf("invite created mode=%s max_joins=%d", in.Mode, in.MaxJoins)
	return nil
}

func (s *Server) join(caller, inviteID string, body []byte) *httpErr {
	inv := s.st.Invites[inviteID]
	if inv == nil || inv.Revoked || time.Now().Unix() > inv.ExpiresAt {
		return fail(404, "invite not found, expired or revoked")
	}
	var in core.JoinRequest
	if json.Unmarshal(body, &in) != nil || !validID(in.RoomID) || in.Hello == "" {
		return fail(400, "bad join request")
	}
	tok, err := core.UnB64(in.JoinToken)
	if err != nil || subtle.ConstantTimeCompare([]byte(core.JoinTokenHash(tok)), []byte(inv.JoinTokenHash)) != 1 {
		return fail(403, "wrong invite code")
	}
	if in.JoinerSignPK != caller || caller == inv.HostSignPK {
		return fail(403, "joiner key mismatch")
	}
	if inv.ExpectedJoiner != "" && inv.ExpectedJoiner != caller {
		return fail(403, "this invite is reserved for another agent")
	}
	for _, rid := range inv.Joins {
		if rm := s.st.Rooms[rid]; rm != nil && rm.Joiner == caller {
			return fail(409, "this agent already joined this invite") // a retry, not a second person
		}
	}
	if len(inv.Joins) >= inv.MaxJoins {
		// The right code, after it was used: tell the host.
		inv.LateTries++
		inv.LastLateTry = time.Now().Unix()
		s.persist()
		return fail(410, "this one-time code has already been used. If you didn't use it yourself, tell the person who gave it to you: someone else may have it")
	}
	if he := s.checkCert(inv.Mode, in.OrgCert, caller); he != nil {
		return he
	}
	if _, exists := s.st.Rooms[in.RoomID]; exists {
		return fail(409, "room id in use")
	}
	s.st.Rooms[in.RoomID] = &room{ID: in.RoomID, InviteID: inviteID, Mode: inv.Mode, Host: inv.HostSignPK, Joiner: caller,
		JoinHello: in.Hello, CreatedAt: time.Now().Unix(), LastActive: time.Now().Unix(), LastSeq: map[string]int64{}}
	inv.Joins = append(inv.Joins, in.RoomID)
	s.persist()
	s.opt.Logger.Printf("join on invite (mode=%s, %d/%d)", inv.Mode, len(inv.Joins), inv.MaxJoins)
	return nil
}

func (s *Server) pendingJoins(caller, inviteID string) (any, *httpErr) {
	inv := s.st.Invites[inviteID]
	if inv == nil || inv.HostSignPK != caller {
		return nil, fail(404, "invite not found")
	}
	out := []core.PendingJoin{}
	for _, rid := range inv.Joins {
		rm := s.st.Rooms[rid]
		if rm != nil && rm.HostHello == "" && !rm.Closed {
			out = append(out, core.PendingJoin{RoomID: rid, JoinerSignPK: rm.Joiner, Hello: rm.JoinHello, CreatedAt: rm.CreatedAt})
		}
	}
	return map[string]any{"joins": out, "late_tries": inv.LateTries, "last_late_try": inv.LastLateTry}, nil
}

func (s *Server) revoke(caller, inviteID string) *httpErr {
	inv := s.st.Invites[inviteID]
	if inv == nil || inv.HostSignPK != caller {
		return fail(404, "invite not found")
	}
	inv.Revoked = true
	s.persist()
	return nil
}

func (s *Server) member(caller, roomID string) (*room, *httpErr) {
	rm := s.st.Rooms[roomID]
	if rm == nil || (caller != rm.Host && caller != rm.Joiner) {
		return nil, fail(404, "room not found") // same answer for "exists but not yours"
	}
	return rm, nil
}

func (s *Server) hello(caller, method, roomID string, body []byte) (any, *httpErr) {
	rm, he := s.member(caller, roomID)
	if he != nil {
		return nil, he
	}
	touch(rm)
	switch method {
	case "POST":
		if caller != rm.Host {
			return nil, fail(403, "only the host answers a join")
		}
		if rm.HostHello != "" {
			return nil, fail(409, "already answered")
		}
		var in core.HelloPost
		if json.Unmarshal(body, &in) != nil || in.Hello == "" {
			return nil, fail(400, "bad hello")
		}
		rm.HostHello = in.Hello
		s.persist()
		return nil, nil
	case "GET":
		if caller != rm.Joiner {
			return nil, fail(403, "only the joiner reads the host hello")
		}
		if rm.HostHello == "" {
			return nil, fail(425, "host has not answered yet")
		}
		if rm.HostHello == "done" {
			return nil, fail(410, "pairing already completed")
		}
		return core.HelloPost{Hello: rm.HostHello}, nil
	}
	return nil, fail(405, "method not allowed")
}

func (s *Server) post(caller, roomID string, body []byte) *httpErr {
	rm, he := s.member(caller, roomID)
	if he != nil {
		return he
	}
	touch(rm)
	if rm.Closed {
		return fail(410, "conversation closed")
	}
	if rm.HostHello == "" {
		return fail(425, "pairing not complete")
	}
	var m core.MessagePost
	if json.Unmarshal(body, &m) != nil || m.Nonce == "" || m.CT == "" {
		return fail(400, "bad message")
	}
	pk, _ := core.UnB64(caller)
	sig, err := core.UnB64(m.Sig)
	if err != nil || !ed25519.Verify(pk, core.MessageSigBytes(roomID, caller, m.Seq, m.Nonce, m.CT), sig) {
		return fail(403, "bad message signature")
	}
	if last, ok := rm.LastSeq[caller]; ok && int64(m.Seq) <= last {
		return fail(409, "sequence number must increase")
	}
	if len(rm.Messages) >= s.opt.MaxRoomMessages {
		return fail(507, "room is full")
	}
	if caller == rm.Joiner && rm.JoinHello != "" {
		// The joiner can only post after reading the host's hello, so both
		// pairing hellos have done their job: forget them.
		rm.JoinHello, rm.HostHello = "", "done"
	}
	s.st.NextIdx++
	rm.Messages = append(rm.Messages, core.StoredMessage{Index: s.st.NextIdx, Sender: caller, Seq: m.Seq, Nonce: m.Nonce, CT: m.CT, Sig: m.Sig, ReceivedAt: time.Now().Unix(), Auth: m.Auth})
	rm.LastSeq[caller] = int64(m.Seq)
	s.persist()
	s.wake(roomID)
	return nil
}

// verifyBearer authenticates an A2A SendMessage by its JWT: the token must
// be signed by one member of the message's conversation, name the other as
// its audience, be fresh, and be for exactly this sealed message. Returns the
// sender's key.
func (s *Server) verifyBearer(body []byte, tok string) (string, error) {
	var req core.JSONRPCRequest
	var p core.SendMessageParams
	if json.Unmarshal(body, &req) != nil || json.Unmarshal(req.Params, &p) != nil {
		return "", errors.New("invalid A2A request")
	}
	room, sp, err := core.ParseOuterMessage(&p.Message)
	if err != nil {
		return "", err
	}
	claims, err := core.PeekA2AToken(tok)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	rm := s.st.Rooms[room]
	var sender, receiver string
	if rm != nil {
		for _, k := range [][2]string{{rm.Host, rm.Joiner}, {rm.Joiner, rm.Host}} {
			if pk, _ := core.UnB64(k[0]); core.Fingerprint(pk) == claims.Iss {
				sender, receiver = k[0], k[1]
			}
		}
	}
	s.mu.Unlock()
	if sender == "" {
		return "", errors.New("token is not from a member of this conversation")
	}
	spk, _ := core.UnB64(sender)
	rpk, _ := core.UnB64(receiver)
	if err := core.VerifyA2AToken(tok, spk, rpk, room, &sp.MessagePost, true, time.Now()); err != nil {
		return "", err
	}
	return sender, nil
}

// a2a handles A2A JSON-RPC: SendMessage with a sealed message for the other
// member of a room. Errors are JSON-RPC error objects, sent with the same
// HTTP status as the plain endpoints. Caller holds mu.
func (s *Server) a2a(caller string, body []byte, bearer string) (any, *httpErr) {
	var req core.JSONRPCRequest
	fail2 := func(code int, rpc int, msg string) (any, *httpErr) {
		return core.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &core.JSONRPCError{Code: rpc, Message: msg, Data: map[string]int{"status": code}}}, fail(code, msg)
	}
	if json.Unmarshal(body, &req) != nil || req.JSONRPC != "2.0" {
		return fail2(400, -32600, "invalid JSON-RPC request")
	}
	if req.Method != "SendMessage" {
		return fail2(404, -32601, "method not found: this relay accepts SendMessage only")
	}
	var p core.SendMessageParams
	if json.Unmarshal(req.Params, &p) != nil {
		return fail2(400, -32602, "invalid params")
	}
	room, sp, err := core.ParseOuterMessage(&p.Message)
	if err != nil {
		return fail2(400, -32602, err.Error())
	}
	if sp.Sender != caller {
		return fail2(403, -32602, "the sealed message must come from the key that signed the request")
	}
	sp.MessagePost.Auth = bearer // kept with the message so the receiver can check it too
	mp, _ := json.Marshal(sp.MessagePost)
	if he := s.post(caller, room, mp); he != nil {
		return fail2(he.code, -32000, he.msg)
	}
	ack := core.A2AMessage{MessageID: core.B64(core.RandomBytes(12)), Role: "ROLE_AGENT", ContextID: room, Parts: []core.A2APart{{Text: "stored for the other agent"}}}
	return core.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"message": ack}}, nil
}

func (s *Server) get(w http.ResponseWriter, r *http.Request, caller, roomID string) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait = max(0, min(wait, 55))
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		s.mu.Lock()
		rm, he := s.member(caller, roomID)
		if he != nil {
			s.mu.Unlock()
			writeJSON(w, he.code, map[string]string{"error": he.msg})
			return
		}
		touch(rm)
		// Asking for messages after N acknowledges everything up to N: the
		// caller has the other member's messages, so the relay deletes them.
		kept := rm.Messages[:0]
		for _, m := range rm.Messages {
			if m.Sender != caller && m.Index <= after {
				continue
			}
			kept = append(kept, m)
		}
		if len(kept) != len(rm.Messages) {
			rm.Messages = kept
			s.persist()
		}
		out := core.MessagesResponse{Messages: []core.StoredMessage{}, Closed: rm.Closed, ClosedReason: rm.ClosedReason}
		for _, m := range rm.Messages {
			if m.Index > after {
				out.Messages = append(out.Messages, m)
			}
		}
		if len(out.Messages) > 0 || rm.Closed || time.Now().After(deadline) {
			s.mu.Unlock()
			writeJSON(w, 200, out)
			return
		}
		ch, ok := s.notify[roomID]
		if !ok {
			ch = make(chan struct{})
			s.notify[roomID] = ch
		}
		s.mu.Unlock()
		select {
		case <-ch:
		case <-time.After(time.Until(deadline)):
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) closeRoom(caller, roomID string, after int64, reason string) *httpErr {
	rm, he := s.member(caller, roomID)
	if he != nil {
		return he
	}
	// The caller has everything up to `after` from the other member.
	kept := rm.Messages[:0]
	for _, m := range rm.Messages {
		if !(m.Sender != caller && m.Index <= after) {
			kept = append(kept, m)
		}
	}
	rm.Messages = kept
	if rm.ClosedBy == nil {
		rm.ClosedBy = map[string]bool{}
	}
	rm.ClosedBy[caller] = true
	if reason == "integrity" || (reason == "idle" && rm.ClosedReason == "") {
		rm.ClosedReason = reason
	}
	if rm.ClosedBy[rm.Host] && rm.ClosedBy[rm.Joiner] && len(rm.Messages) == 0 {
		delete(s.st.Rooms, roomID) // both sides are done: forget the room entirely
		s.persist()
		s.wake(roomID)
		return nil
	}
	rm.Closed = true
	// Wipe pairing data now; messages still in flight are kept only until
	// the other member fetches them (or they expire), then deleted.
	rm.JoinHello, rm.HostHello = "", "done"
	s.persist()
	s.wake(roomID)
	return nil
}

// sweep drops expired invites, undelivered ciphertext, rooms nobody uses any
// more, joins nobody answered, and old rate-limit entries. Caller holds mu.
func (s *Server) sweep() {
	if time.Since(s.lastSweep) < SweepInterval {
		return
	}
	s.lastSweep = time.Now()
	now := time.Now()
	changed := false
	for id, inv := range s.st.Invites {
		if now.Unix() > inv.ExpiresAt+3600 || inv.Revoked {
			delete(s.st.Invites, id)
			changed = true
		}
	}
	for id, rm := range s.st.Rooms {
		kept := rm.Messages[:0]
		for _, m := range rm.Messages {
			if now.Sub(time.Unix(m.ReceivedAt, 0)) < UndeliveredTTL {
				kept = append(kept, m)
			}
		}
		if len(kept) != len(rm.Messages) {
			rm.Messages, changed = kept, true
		}
		last := max(rm.CreatedAt, rm.LastActive)
		idle := now.Sub(time.Unix(last, 0))
		// A join the host never answered dies with its invite (an hour
		// after expiry, like the invite itself).
		inv := s.st.Invites[rm.InviteID]
		unanswered := rm.HostHello == "" && (inv == nil || now.Unix() > inv.ExpiresAt+3600)
		if (rm.Closed && idle > UndeliveredTTL) || idle > RoomIdleTTL || unanswered {
			delete(s.st.Rooms, id)
			s.wake(id)
			changed = true
		}
	}
	for k, ts := range s.limiter {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Minute {
			delete(s.limiter, k)
		}
	}
	for k, ts := range s.ipInvites {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Hour {
			delete(s.ipInvites, k)
		}
	}
	if changed {
		s.persist()
	}
}
