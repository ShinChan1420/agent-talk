package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ---------- relay wire types (everything here is public or ciphertext) ----------

type InviteCreate struct {
	InviteID      string   `json:"invite_id"`
	JoinTokenHash string   `json:"join_token_hash"`
	HostSignPK    string   `json:"host_sign_pk"`
	Mode          string   `json:"mode"`
	MaxJoins      int      `json:"max_joins"`
	ExpiresAt     int64    `json:"expires_at"`
	OrgCert       *OrgCert `json:"org_cert,omitempty"`
	// Optional: only this signing key may join (invite reserved for a contact).
	ExpectedJoiner string `json:"expected_joiner,omitempty"`
}

type JoinRequest struct {
	RoomID       string   `json:"room_id"`
	JoinToken    string   `json:"join_token"`
	JoinerSignPK string   `json:"joiner_sign_pk"`
	Hello        string   `json:"hello"` // sealed with the pairing key
	OrgCert      *OrgCert `json:"org_cert,omitempty"`
}

type PendingJoin struct {
	RoomID       string `json:"room_id"`
	JoinerSignPK string `json:"joiner_sign_pk"`
	Hello        string `json:"hello"`
	CreatedAt    int64  `json:"created_at"`
}

type HelloPost struct {
	Hello string `json:"hello"`
}

type MessagePost struct {
	Seq   uint64 `json:"seq"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
	Sig   string `json:"sig"`
}

type StoredMessage struct {
	Index      int64  `json:"index"`
	Sender     string `json:"sender"`
	Seq        uint64 `json:"seq"`
	Nonce      string `json:"nonce"`
	CT         string `json:"ct"`
	Sig        string `json:"sig"`
	ReceivedAt int64  `json:"received_at"`
}

type MessagesResponse struct {
	Messages     []StoredMessage `json:"messages"`
	Closed       bool            `json:"closed"`
	ClosedReason string          `json:"closed_reason,omitempty"`
}

// MessageAAD binds ciphertext to room, sender and sequence number.
func MessageAAD(room, senderSignPK string, seq uint64) []byte {
	return []byte("agent-talk/msg/v1|" + room + "|" + senderSignPK + "|" + strconv.FormatUint(seq, 10))
}

func MessageSigBytes(room, senderSignPK string, seq uint64, nonce, ct string) []byte {
	return append(MessageAAD(room, senderSignPK, seq), []byte("|"+nonce+"|"+ct)...)
}

// ---------- request authentication (agent -> relay) ----------

const AuthWindow = 120 * time.Second

func authPayload(method, pathQuery string, ts int64, body []byte) []byte {
	h := sha256.Sum256(body)
	return []byte("agent-talk/auth/v1\n" + method + "\n" + pathQuery + "\n" + strconv.FormatInt(ts, 10) + "\n" + hex.EncodeToString(h[:]))
}

func SignRequest(r *http.Request, sk ed25519.PrivateKey, body []byte) {
	ts := time.Now().Unix()
	sig := ed25519.Sign(sk, authPayload(r.Method, r.URL.RequestURI(), ts, body))
	pk := sk.Public().(ed25519.PublicKey)
	r.Header.Set("Authorization", fmt.Sprintf("Agent Talk key=%s,ts=%d,sig=%s", B64(pk), ts, B64(sig)))
}

// VerifyRequest returns the authenticated signing key (base64).
func VerifyRequest(r *http.Request, body []byte) (string, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Agent Talk ") {
		return "", errors.New("missing Agent Talk authorization")
	}
	f := map[string]string{}
	for _, kv := range strings.Split(strings.TrimPrefix(h, "Agent Talk "), ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
			f[k] = v
		}
	}
	pk, err1 := UnB64(f["key"])
	sig, err2 := UnB64(f["sig"])
	ts, err3 := strconv.ParseInt(f["ts"], 10, 64)
	if errors.Join(err1, err2, err3) != nil || len(pk) != ed25519.PublicKeySize {
		return "", errors.New("malformed authorization")
	}
	if d := time.Since(time.Unix(ts, 0)); d > AuthWindow || d < -AuthWindow {
		return "", errors.New("authorization timestamp outside window")
	}
	if !ed25519.Verify(pk, authPayload(r.Method, r.URL.RequestURI(), ts, body), sig) {
		return "", errors.New("bad authorization signature")
	}
	return f["key"], nil
}

// ---------- relay client ----------

type RelayClient struct {
	Base string
	SK   ed25519.PrivateKey
	HTTP *http.Client
}

type RelayError struct {
	Status int
	Msg    string
}

func (e *RelayError) Error() string { return fmt.Sprintf("relay: %d %s", e.Status, e.Msg) }

func (c *RelayClient) do(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	SignRequest(req, c.SK, body)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 70 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach relay %s: %w", c.Base, err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rb, &e)
		return &RelayError{resp.StatusCode, e.Error}
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

func (c *RelayClient) CreateInvite(ctx context.Context, in *InviteCreate) error {
	return c.do(ctx, "POST", "/v1/invites", in, nil)
}

func (c *RelayClient) Join(ctx context.Context, inviteID string, in *JoinRequest) error {
	return c.do(ctx, "POST", "/v1/invites/"+inviteID+"/join", in, nil)
}

func (c *RelayClient) PendingJoins(ctx context.Context, inviteID string) ([]PendingJoin, error) {
	var out struct {
		Joins []PendingJoin `json:"joins"`
	}
	err := c.do(ctx, "GET", "/v1/invites/"+inviteID+"/joins", nil, &out)
	return out.Joins, err
}

func (c *RelayClient) RevokeInvite(ctx context.Context, inviteID string) error {
	return c.do(ctx, "DELETE", "/v1/invites/"+inviteID, nil, nil)
}

func (c *RelayClient) PostHello(ctx context.Context, room string, hello string) error {
	return c.do(ctx, "POST", "/v1/rooms/"+room+"/hello", &HelloPost{Hello: hello}, nil)
}

func (c *RelayClient) GetHello(ctx context.Context, room string) (string, error) {
	var out HelloPost
	err := c.do(ctx, "GET", "/v1/rooms/"+room+"/hello", nil, &out)
	return out.Hello, err
}

func (c *RelayClient) PostMessage(ctx context.Context, room string, m *MessagePost) error {
	return c.do(ctx, "POST", "/v1/rooms/"+room+"/messages", m, nil)
}

func (c *RelayClient) GetMessages(ctx context.Context, room string, after int64, waitSec int) (*MessagesResponse, error) {
	var out MessagesResponse
	err := c.do(ctx, "GET", fmt.Sprintf("/v1/rooms/%s/messages?after=%d&wait=%d", room, after, waitSec), nil, &out)
	return &out, err
}

// CloseRoom closes the conversation and acknowledges everything up to
// `after`, so the relay can forget all of it.
func (c *RelayClient) CloseRoom(ctx context.Context, room string, after int64) error {
	return c.CloseRoomFor(ctx, room, after, "")
}

// CloseRoomFor closes with a reason code ("integrity" = something was modified).
func (c *RelayClient) CloseRoomFor(ctx context.Context, room string, after int64, reason string) error {
	return c.do(ctx, "DELETE", fmt.Sprintf("/v1/rooms/%s?after=%d&reason=%s", room, after, reason), nil, nil)
}
