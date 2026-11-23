package relay_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/ShinChan1420/agent-talk/internal/relay"
)

func newRelay(t testing.TB, opt relay.Options) *httptest.Server {
	opt.Logger = log.New(io.Discard, "", 0)
	srv, err := relay.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

func key() ed25519.PrivateKey {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	return sk
}

func pub(sk ed25519.PrivateKey) string { return core.B64(sk.Public().(ed25519.PublicKey)) }

// raw sends a request signed by sk (or unsigned if sk is nil), optionally
// letting the test corrupt the request after signing.
func raw(t *testing.T, base, method, path string, body []byte, sk ed25519.PrivateKey, after func(*http.Request)) int {
	t.Helper()
	req, _ := http.NewRequest(method, base+path, bytes.NewReader(body))
	if sk != nil {
		core.SignRequest(req, sk, body)
	}
	if after != nil {
		after(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func js(v any) []byte { b, _ := json.Marshal(v); return b }

// setupRoom creates an invite and a joined room; returns host, joiner, room.
func setupRoom(t *testing.T, base string) (ed25519.PrivateKey, ed25519.PrivateKey, string, []byte) {
	host, joiner := key(), key()
	tok := []byte("join-token-0123456789-abcdefghij")
	inv := core.InviteCreate{InviteID: core.B64(core.RandomBytes(8)), JoinTokenHash: core.JoinTokenHash(tok), HostSignPK: pub(host),
		Mode: "personal", MaxJoins: 1, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if c := raw(t, base, "POST", "/v1/invites", js(inv), host, nil); c != 200 {
		t.Fatalf("create invite: %d", c)
	}
	room := core.B64(core.RandomBytes(16))
	jr := core.JoinRequest{RoomID: room, JoinToken: core.B64(tok), JoinerSignPK: pub(joiner), Hello: "sealed"}
	if c := raw(t, base, "POST", "/v1/invites/"+inv.InviteID+"/join", js(jr), joiner, nil); c != 200 {
		t.Fatalf("join: %d", c)
	}
	if c := raw(t, base, "POST", "/v1/rooms/"+room+"/hello", js(core.HelloPost{Hello: "h"}), host, nil); c != 200 {
		t.Fatalf("hello: %d", c)
	}
	return host, joiner, room, tok
}

func msg(sk ed25519.PrivateKey, room string, seq uint64) []byte {
	nonce, ct := "bm9uY2U", "Y2lwaGVydGV4dA"
	sig := core.B64(ed25519.Sign(sk, core.MessageSigBytes(room, pub(sk), seq, nonce, ct)))
	return js(core.MessagePost{Seq: seq, Nonce: nonce, CT: ct, Sig: sig})
}

func TestRelayAuthentication(t *testing.T) {
	ts := newRelay(t, relay.Options{})
	host, _, room, _ := setupRoom(t, ts.URL)
	path := "/v1/rooms/" + room + "/messages?after=0"

	cases := map[string]struct {
		sk    ed25519.PrivateKey
		after func(*http.Request)
		want  int
	}{
		"no auth":       {nil, nil, 401},
		"member, valid": {host, nil, 200},
		"stale timestamp": {host, func(r *http.Request) {
			r.Header.Set("Authorization", strings.Replace(r.Header.Get("Authorization"), "ts=", "ts=1", 1))
		}, 401},
		"path changed":       {host, func(r *http.Request) { r.URL.RawQuery = "after=5" }, 401},
		"garbage header":     {host, func(r *http.Request) { r.Header.Set("Authorization", "Agent Talk key=x,ts=y,sig=z") }, 401},
		"non-member key":     {key(), nil, 404},
		"other method reuse": {host, func(r *http.Request) { r.Method = "DELETE" }, 401},
	}
	for name, c := range cases {
		if got := raw(t, ts.URL, "GET", path, nil, c.sk, c.after); got != c.want {
			t.Errorf("%s: got %d want %d", name, got, c.want)
		}
	}
	// Signed body swapped for another body.
	req, _ := http.NewRequest("POST", ts.URL+"/v1/rooms/"+room+"/messages", bytes.NewReader(msg(host, room, 1)))
	core.SignRequest(req, host, []byte("different body"))
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Errorf("body swap accepted: %d", resp.StatusCode)
	}
}

func TestRelayMessageRules(t *testing.T) {
	ts := newRelay(t, relay.Options{})
	host, joiner, room, _ := setupRoom(t, ts.URL)
	_, _, room2, _ := setupRoom(t, ts.URL)
	p := "/v1/rooms/" + room + "/messages"

	if c := raw(t, ts.URL, "POST", p, msg(host, room, 1), host, nil); c != 200 {
		t.Fatalf("valid message: %d", c)
	}
	if c := raw(t, ts.URL, "POST", p, msg(host, room, 1), host, nil); c != 409 {
		t.Errorf("repeated seq: %d", c)
	}
	if c := raw(t, ts.URL, "POST", p, msg(joiner, room, 1), host, nil); c != 403 {
		t.Errorf("message signed by the other member, posted by host: %d", c)
	}
	// A valid message for room A replayed into room B (signature binds the room).
	if c := raw(t, ts.URL, "POST", "/v1/rooms/"+room2+"/messages", msg(host, room, 7), host, nil); c != 404 && c != 403 {
		t.Errorf("cross-room replay: %d", c)
	}
	if c := raw(t, ts.URL, "POST", p, []byte(`{"seq":`), host, nil); c != 400 {
		t.Errorf("malformed body: %d", c)
	}
	big := bytes.Repeat([]byte("A"), 2<<20)
	if c := raw(t, ts.URL, "POST", p, big, host, nil); c != 413 && c != 401 {
		t.Errorf("oversized body: %d", c)
	}
	if c := raw(t, ts.URL, "POST", "/v1/rooms/"+room+"/hello", js(core.HelloPost{Hello: "x"}), joiner, nil); c != 403 {
		t.Errorf("joiner posting host hello: %d", c)
	}
	if c := raw(t, ts.URL, "POST", "/v1/rooms/"+room+"/hello", js(core.HelloPost{Hello: "x"}), host, nil); c != 409 {
		t.Errorf("hello overwrite: %d", c)
	}
	for _, bad := range []string{"/v1/rooms/../invites/messages", "/v1/rooms/%2e%2e/messages", "/v1/rooms/" + strings.Repeat("a", 300) + "/messages"} {
		if c := raw(t, ts.URL, "GET", bad+"?after=0", nil, host, nil); c == 200 {
			t.Errorf("odd path %q accepted", bad)
		}
	}
}

func TestRelayInviteRules(t *testing.T) {
	ts := newRelay(t, relay.Options{})
	host, other := key(), key()
	tok := []byte("tok-0123456789-0123456789-abcdef")
	base := core.InviteCreate{InviteID: "invA", JoinTokenHash: core.JoinTokenHash(tok), HostSignPK: pub(host), Mode: "personal", MaxJoins: 1, ExpiresAt: time.Now().Add(time.Hour).Unix()}

	bad := base
	bad.HostSignPK = pub(other)
	if c := raw(t, ts.URL, "POST", "/v1/invites", js(bad), host, nil); c != 403 {
		t.Errorf("invite for someone else's key: %d", c)
	}
	bad = base
	bad.MaxJoins = 5
	if c := raw(t, ts.URL, "POST", "/v1/invites", js(bad), host, nil); c != 400 {
		t.Errorf("multi-use personal invite: %d", c)
	}
	bad = base
	bad.ExpiresAt = time.Now().Add(90 * 24 * time.Hour).Unix()
	if c := raw(t, ts.URL, "POST", "/v1/invites", js(bad), host, nil); c != 400 {
		t.Errorf("far expiry: %d", c)
	}
	if c := raw(t, ts.URL, "POST", "/v1/invites", js(base), host, nil); c != 200 {
		t.Fatal(c)
	}
	j1, j2 := key(), key()
	wrong := core.JoinRequest{RoomID: "r1", JoinToken: core.B64([]byte("wrong")), JoinerSignPK: pub(j1), Hello: "h"}
	for i := 0; i < 50; i++ { // guessing doesn't work and doesn't use up the invite
		if c := raw(t, ts.URL, "POST", "/v1/invites/invA/join", js(wrong), j1, nil); c != 403 {
			t.Fatalf("wrong token: %d", c)
		}
	}
	ok := core.JoinRequest{RoomID: "r1", JoinToken: core.B64(tok), JoinerSignPK: pub(j1), Hello: "h"}
	if c := raw(t, ts.URL, "POST", "/v1/invites/invA/join", js(ok), j1, nil); c != 200 {
		t.Fatalf("right token: %d", c)
	}
	ok2 := core.JoinRequest{RoomID: "r2", JoinToken: core.B64(tok), JoinerSignPK: pub(j2), Hello: "h"}
	if c := raw(t, ts.URL, "POST", "/v1/invites/invA/join", js(ok2), j2, nil); c != 410 {
		t.Errorf("second join of single-use invite: %d", c)
	}
	// Only the host can list joins.
	if c := raw(t, ts.URL, "GET", "/v1/invites/invA/joins", nil, j1, nil); c != 404 {
		t.Errorf("joiner listing joins: %d", c)
	}
}

func TestRelayRateLimit(t *testing.T) {
	ts := newRelay(t, relay.Options{})
	sk := key()
	limited := false
	for i := 0; i < 700 && !limited; i++ {
		if raw(t, ts.URL, "GET", "/v1/rooms/nothing/messages?after=0", nil, sk, nil) == 429 {
			limited = true
		}
	}
	if !limited {
		t.Fatal("no rate limit after 700 requests in a minute")
	}
}

func FuzzRelayHandler(f *testing.F) {
	srv, _ := relay.New(relay.Options{Logger: log.New(io.Discard, "", 0)})
	sk := key()
	f.Add("POST", "/v1/invites", []byte(`{"invite_id":"x"}`))
	f.Add("GET", "/v1/rooms/abc/messages?after=-1&wait=99", []byte(nil))
	f.Add("DELETE", "/v1/rooms/abc?after=5&reason=integrity", []byte(nil))
	f.Add("POST", "/v1/invites/x/join", []byte(`{"room_id":"r","join_token":"!!"}`))
	f.Fuzz(func(t *testing.T, method, path string, body []byte) {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \r\n\t") || len(method) == 0 || len(method) > 10 || strings.ContainsAny(method, " \r\n\t/") {
			return
		}
		req, err := http.NewRequest(method, "http://relay"+path, bytes.NewReader(body))
		if err != nil {
			return
		}
		core.SignRequest(req, sk, body)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req) // must never panic
		if rec.Code >= 500 && rec.Code != 507 {
			t.Fatalf("%s %s -> %d", method, path, rec.Code)
		}
	})
}

// Rooms nobody uses any more are forgotten, with their metadata.
func TestRelayForgetsIdleRooms(t *testing.T) {
	oldIdle, oldSweep := relay.RoomIdleTTL, relay.SweepInterval
	relay.RoomIdleTTL, relay.SweepInterval = time.Second, 0
	defer func() { relay.RoomIdleTTL, relay.SweepInterval = oldIdle, oldSweep }()
	ts := newRelay(t, relay.Options{})
	host, _, room, _ := setupRoom(t, ts.URL)
	if c := raw(t, ts.URL, "GET", "/v1/rooms/"+room+"/messages", nil, host, nil); c != 200 {
		t.Fatalf("fresh room: %d", c)
	}
	time.Sleep(2100 * time.Millisecond)
	if c := raw(t, ts.URL, "GET", "/v1/rooms/"+room+"/messages", nil, host, nil); c != 404 {
		t.Fatalf("room idle past RoomIdleTTL still served: %d", c)
	}
}

// A join the host never answered goes away with its invite, so the joiner
// is told (404) instead of waiting forever.
func TestRelayDropsUnansweredJoins(t *testing.T) {
	old := relay.SweepInterval
	relay.SweepInterval = 0
	defer func() { relay.SweepInterval = old }()
	ts := newRelay(t, relay.Options{})
	host, joiner := key(), key()
	tok := []byte("join-token-0123456789-abcdefghij")
	inv := core.InviteCreate{InviteID: core.B64(core.RandomBytes(8)), JoinTokenHash: core.JoinTokenHash(tok), HostSignPK: pub(host),
		Mode: "personal", MaxJoins: 1, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	raw(t, ts.URL, "POST", "/v1/invites", js(inv), host, nil)
	room := core.B64(core.RandomBytes(16))
	jr := core.JoinRequest{RoomID: room, JoinToken: core.B64(tok), JoinerSignPK: pub(joiner), Hello: "sealed"}
	raw(t, ts.URL, "POST", "/v1/invites/"+inv.InviteID+"/join", js(jr), joiner, nil)
	if c := raw(t, ts.URL, "GET", "/v1/rooms/"+room+"/hello", nil, joiner, nil); c != 425 {
		t.Fatalf("waiting joiner: %d", c)
	}
	raw(t, ts.URL, "DELETE", "/v1/invites/"+inv.InviteID, nil, host, nil)
	if c := raw(t, ts.URL, "GET", "/v1/rooms/"+room+"/hello", nil, joiner, nil); c != 404 {
		t.Fatalf("join on a revoked invite still pending: %d", c)
	}
}

func TestRelayInviteCaps(t *testing.T) {
	create := func(base string, sk ed25519.PrivateKey) int {
		inv := core.InviteCreate{InviteID: core.B64(core.RandomBytes(8)), JoinTokenHash: "h", HostSignPK: pub(sk),
			Mode: "personal", MaxJoins: 1, ExpiresAt: time.Now().Add(time.Hour).Unix()}
		return raw(t, base, "POST", "/v1/invites", js(inv), sk, nil)
	}
	ts := newRelay(t, relay.Options{MaxInvitesPerKey: 2})
	k := key()
	if create(ts.URL, k) != 200 || create(ts.URL, k) != 200 {
		t.Fatal("invites under the cap refused")
	}
	if c := create(ts.URL, k); c != 429 {
		t.Fatalf("third live invite for one key: %d", c)
	}
	// Fresh keys are free, so the address is limited too.
	ts = newRelay(t, relay.Options{InvitesPerIPPerHour: 3})
	for i := 0; i < 3; i++ {
		if c := create(ts.URL, key()); c != 200 {
			t.Fatalf("invite %d: %d", i, c)
		}
	}
	if c := create(ts.URL, key()); c != 429 {
		t.Fatalf("fourth invite from one address with a new key: %d", c)
	}
}

// rpc sends a signed A2A JSON-RPC request and returns the HTTP status and response.
func rpc(t *testing.T, base string, sk ed25519.PrivateKey, method string, message core.A2AMessage) (int, core.JSONRPCResponse) {
	t.Helper()
	params, _ := json.Marshal(core.SendMessageParams{Message: message})
	body := js(core.JSONRPCRequest{JSONRPC: "2.0", ID: "1", Method: method, Params: params})
	req, _ := http.NewRequest("POST", base+"/v1/a2a", bytes.NewReader(body))
	core.SignRequest(req, sk, body)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out core.JSONRPCResponse
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func sealed(sk ed25519.PrivateKey, room string, seq uint64) *core.MessagePost {
	var mp core.MessagePost
	json.Unmarshal(msg(sk, room, seq), &mp)
	return &mp
}

// Messages are sent with A2A SendMessage; only sealed messages using the
// end-to-end extension are accepted, and the relay checks them like before.
func TestRelayA2ASendMessage(t *testing.T) {
	ts := newRelay(t, relay.Options{})
	host, joiner, room, _ := setupRoom(t, ts.URL)

	code, res := rpc(t, ts.URL, joiner, "SendMessage", core.OuterMessage(room, pub(joiner), sealed(joiner, room, 0)))
	if code != 200 || res.Error != nil || res.Result == nil {
		t.Fatalf("valid SendMessage: %d %+v", code, res.Error)
	}
	// The host fetches it as usual.
	req, _ := http.NewRequest("GET", ts.URL+"/v1/rooms/"+room+"/messages?after=0", nil)
	core.SignRequest(req, host, nil)
	resp, _ := http.DefaultClient.Do(req)
	var got core.MessagesResponse
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if len(got.Messages) != 1 || got.Messages[0].Sender != pub(joiner) {
		t.Fatalf("stored message not delivered: %+v", got)
	}

	plain := core.OuterMessage(room, pub(joiner), sealed(joiner, room, 1))
	plain.Extensions = nil
	textOnly := core.A2AMessage{MessageID: "x", Role: "ROLE_USER", ContextID: room, Extensions: []string{core.A2AE2EExtension}, Parts: []core.A2APart{{Text: "hello in plaintext"}}}
	cases := []struct {
		name   string
		sk     ed25519.PrivateKey
		method string
		m      core.A2AMessage
		status int
	}{
		{"no end-to-end extension", joiner, "SendMessage", plain, 400},
		{"plaintext part", joiner, "SendMessage", textOnly, 400},
		{"other method", joiner, "GetTask", core.OuterMessage(room, pub(joiner), sealed(joiner, room, 1)), 404},
		{"sender is not the signer", host, "SendMessage", core.OuterMessage(room, pub(joiner), sealed(joiner, room, 1)), 403},
		{"replayed sequence number", joiner, "SendMessage", core.OuterMessage(room, pub(joiner), sealed(joiner, room, 0)), 409},
		{"outsider", key(), "SendMessage", core.OuterMessage(room, pub(joiner), sealed(joiner, room, 1)), 403},
	}
	for _, c := range cases {
		code, res := rpc(t, ts.URL, c.sk, c.method, c.m)
		if code != c.status || res.Error == nil || res.Error.Message == "" {
			t.Errorf("%s: HTTP %d, JSON-RPC error %+v (want HTTP %d with an error object)", c.name, code, res.Error, c.status)
		}
	}
}

// Behind Cloudflare the invite limit counts real client addresses; without
// the option the header is ignored (anyone could set it).
func TestRelayCloudflareClientAddress(t *testing.T) {
	create := func(base, cfIP string) int {
		sk := key()
		inv := core.InviteCreate{InviteID: core.B64(core.RandomBytes(8)), JoinTokenHash: "h", HostSignPK: pub(sk),
			Mode: "personal", MaxJoins: 1, ExpiresAt: time.Now().Add(time.Hour).Unix()}
		return raw(t, base, "POST", "/v1/invites", js(inv), sk, func(r *http.Request) { r.Header.Set("CF-Connecting-IP", cfIP) })
	}
	trusted := newRelay(t, relay.Options{InvitesPerIPPerHour: 1, TrustCloudflareIP: true})
	if create(trusted.URL, "198.51.100.1") != 200 || create(trusted.URL, "198.51.100.2") != 200 {
		t.Fatal("different Cloudflare clients share one limit")
	}
	if create(trusted.URL, "198.51.100.1") != 429 {
		t.Fatal("the same Cloudflare client was not limited")
	}
	untrusted := newRelay(t, relay.Options{InvitesPerIPPerHour: 1})
	if create(untrusted.URL, "198.51.100.1") != 200 || create(untrusted.URL, "198.51.100.2") != 429 {
		t.Fatal("a forged CF-Connecting-IP was trusted")
	}
}

// Behind a public tunnel, the relay API answers only on loopback.
func TestRelayLocalOnly(t *testing.T) {
	srv, _ := relay.New(relay.Options{Logger: log.New(io.Discard, "", 0)})
	h := relay.LocalOnly(srv)
	do := func(remote, path string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := do("172.18.0.3:51234", "/v1/rooms/x/messages"); c != 404 {
		t.Fatalf("relay API reachable from the network: %d", c)
	}
	if c := do("172.18.0.3:51234", "/healthz"); c != 200 {
		t.Fatalf("health check blocked: %d", c)
	}
	if c := do("127.0.0.1:51234", "/v1/rooms/x/messages"); c != 401 { // reaches the relay (unsigned)
		t.Fatalf("relay API unreachable on loopback: %d", c)
	}
	if c := do("[::1]:51234", "/v1/rooms/x/messages"); c != 401 {
		t.Fatalf("relay API unreachable on IPv6 loopback: %d", c)
	}
}

// A2A SendMessage with "Authorization: Bearer <JWT>" naming both agents.
func TestRelayA2ABearerToken(t *testing.T) {
	ts := newRelay(t, relay.Options{})
	host, joiner, room, _ := setupRoom(t, ts.URL)
	send := func(tok string, seq uint64) (int, core.JSONRPCResponse) {
		params, _ := json.Marshal(core.SendMessageParams{Message: core.OuterMessage(room, pub(joiner), sealed(joiner, room, seq))})
		body := js(core.JSONRPCRequest{JSONRPC: "2.0", ID: "1", Method: "SendMessage", Params: params})
		req, _ := http.NewRequest("POST", ts.URL+"/v1/a2a", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out core.JSONRPCResponse
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	tokFor := func(sk ed25519.PrivateKey, to string, seq uint64) string {
		return core.MakeA2AToken(sk, to, room, sealed(joiner, room, seq), nil)
	}
	if code, res := send(tokFor(joiner, pub(host), 0), 0); code != 200 || res.Error != nil {
		t.Fatalf("valid token: %d %+v", code, res.Error)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/v1/rooms/"+room+"/messages?after=0", nil)
	core.SignRequest(req, host, nil)
	resp, _ := http.DefaultClient.Do(req)
	var got core.MessagesResponse
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if len(got.Messages) != 1 || got.Messages[0].Auth == "" {
		t.Fatalf("token not stored with the message: %+v", got)
	}
	outsider := key()
	old := core.A2ATokenTTL
	core.A2ATokenTTL = -5 * time.Minute
	expired := tokFor(joiner, pub(host), 1)
	core.A2ATokenTTL = old
	for name, tok := range map[string]string{
		"audience is not the other member": tokFor(joiner, pub(outsider), 1),
		"token for a different message":    tokFor(joiner, pub(host), 7),
		"signed by an outsider":            core.MakeA2AToken(outsider, pub(host), room, sealed(joiner, room, 1), nil),
		"expired":                          expired,
		"garbage":                          "a.b.c",
	} {
		if code, res := send(tok, 1); code != 401 || res.Error == nil && code == 200 {
			t.Errorf("%s: HTTP %d", name, code)
		}
	}
}

// The right code tried after the invite was used is counted for the host;
// a retry by the joiner itself and a wrong code are not.
func TestRelayCountsLateJoinTries(t *testing.T) {
	ts := newRelay(t, relay.Options{})
	host, joiner, _, tok := setupRoom(t, ts.URL)
	join := func(sk ed25519.PrivateKey, token []byte, inv string) int {
		jr := core.JoinRequest{RoomID: core.B64(core.RandomBytes(16)), JoinToken: core.B64(token), JoinerSignPK: pub(sk), Hello: "sealed"}
		return raw(t, ts.URL, "POST", "/v1/invites/"+inv+"/join", js(jr), sk, nil)
	}
	// A fresh invite we know the id of.
	invID := core.B64(core.RandomBytes(8))
	inv := core.InviteCreate{InviteID: invID, JoinTokenHash: core.JoinTokenHash(tok), HostSignPK: pub(host), Mode: "personal", MaxJoins: 1, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if c := raw(t, ts.URL, "POST", "/v1/invites", js(inv), host, nil); c != 200 {
		t.Fatalf("invite: %d", c)
	}
	if c := join(joiner, tok, invID); c != 200 {
		t.Fatalf("first join: %d", c)
	}
	if c := join(joiner, tok, invID); c != 409 {
		t.Fatalf("joiner retry: %d", c)
	}
	if c := join(key(), []byte("wrong-token-0123456789-abcdefghij"), invID); c != 403 {
		t.Fatalf("wrong code: %d", c)
	}
	if c := join(key(), tok, invID); c != 410 {
		t.Fatalf("second person with the right code: %d", c)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/v1/invites/"+invID+"/joins", nil)
	core.SignRequest(req, host, nil)
	resp, _ := http.DefaultClient.Do(req)
	var got core.JoinsResponse
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if got.LateTries != 1 || got.LastLateTry == 0 {
		t.Fatalf("late tries: %+v (want exactly 1: the retry and the wrong code don't count)", got)
	}
}

// A public relay hostname may use the relay API; other hostnames may not.
func TestRelayLocalOnlyWithPublicHost(t *testing.T) {
	srv, _ := relay.New(relay.Options{Logger: log.New(io.Discard, "", 0)})
	h := relay.LocalOnly(srv, "relay.example.com")
	do := func(host string) int {
		r := httptest.NewRequest("GET", "/v1/rooms/x/messages", nil)
		r.RemoteAddr, r.Host = "172.18.0.3:51234", host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, host := range []string{"relay.example.com", "RELAY.example.com", "relay.example.com:443"} {
		if c := do(host); c != 401 { // reaches the relay (unsigned)
			t.Errorf("%s: %d, want the relay", host, c)
		}
	}
	for _, host := range []string{"chat.example.com", "relay.example.com.evil.com", ""} {
		if c := do(host); c != 404 {
			t.Errorf("%s: %d, want 404", host, c)
		}
	}
}
