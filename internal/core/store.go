package core

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// All local state lives under DataDir with 0700/0600 permissions:
//
//	identity.json            private keys
//	invites/<id>.json        invites this agent is hosting
//	conversations/<id>.json  peer identity + ratchet state
//	transcripts/<id>.jsonl   full plaintext record (hash-chained)
//	audit/<id>.jsonl         enterprise only: records sealed to the audit key
type Store struct {
	Dir        string
	RecordsDir string // chosen by the human; see SetupStorage
	// MacKey seals state files (conversations, invites, contacts, transcript
	// heads). It is derived from the identity key, so anything that edits
	// those files without the key is detected.
	MacKey []byte
	// OldMacKeys come from retired records keys. They only READ records
	// written before an identity rotation; nothing new is sealed with them.
	OldMacKeys [][]byte
	// resealMac is the previous state key while a rotation is unfinished.
	resealMac []byte

	tmu      sync.Mutex
	Tampered []string
	amu      sync.Mutex // serialises record appends
	nmu      sync.Mutex
	names    map[string]string // record file names chosen before the first write
}

func (s *Store) noteTamper(name string) {
	s.tmu.Lock()
	defer s.tmu.Unlock()
	for _, t := range s.Tampered {
		if t == name {
			return
		}
	}
	s.Tampered = append(s.Tampered, name)
}

func (s *Store) TakeTampered() []string {
	s.tmu.Lock()
	defer s.tmu.Unlock()
	t := s.Tampered
	s.Tampered = nil
	return t
}

var ErrTampered = errors.New("TAMPER DETECTED: a state file was changed outside Agent Talk")

// State files are ENCRYPTED with AES-256-GCM (not just sealed): the bridge
// keeps nothing readable on disk. The GCM tag also detects any edit.
type sealedFile struct {
	V     int    `json:"v"`
	Nonce string `json:"n"`
	CT    string `json:"c"`
}

func (s *Store) stateKey() []byte { return stateKeyFrom(s.MacKey) }

func stateKeyFrom(mac []byte) []byte {
	return HKDF(mac, []byte("agent-talk"), "agent-talk/state-aes256/v1", 32)
}

func (s *Store) writeSealed(name string, v any) error {
	if len(s.MacKey) == 0 {
		return errors.New("state key not loaded")
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	nonce, ct, err := Seal(s.stateKey(), data, []byte("agent-talk/state/v2|"+name))
	if err != nil {
		return err
	}
	return writeJSONAtomic(s.path(name), sealedFile{V: 2, Nonce: B64(nonce), CT: B64(ct)})
}

func (s *Store) readSealed(name string, v any) error {
	b, err := os.ReadFile(s.path(name))
	if err != nil {
		return err
	}
	var f sealedFile
	if json.Unmarshal(b, &f) != nil || f.V != 2 || len(s.MacKey) == 0 {
		s.noteTamper(name)
		return fmt.Errorf("%w: %s", ErrTampered, name)
	}
	nonce, err1 := UnB64(f.Nonce)
	ct, err2 := UnB64(f.CT)
	if errors.Join(err1, err2) != nil {
		s.noteTamper(name)
		return fmt.Errorf("%w: %s", ErrTampered, name)
	}
	pt, err := Open(s.stateKey(), nonce, ct, []byte("agent-talk/state/v2|"+name))
	if err != nil && s.resealMac != nil {
		pt, err = Open(stateKeyFrom(s.resealMac), nonce, ct, []byte("agent-talk/state/v2|"+name))
	}
	if err != nil {
		s.noteTamper(name)
		return fmt.Errorf("%w: %s", ErrTampered, name)
	}
	return json.Unmarshal(pt, v)
}

func (s *Store) path(parts ...string) string {
	return filepath.Join(append([]string{s.Dir}, parts...)...)
}

func (s *Store) Init() error {
	for _, d := range []string{"", "invites", "conversations", "transcripts"} {
		if err := os.MkdirAll(s.path(d), 0o700); err != nil {
			return err
		}
		_ = os.Chmod(s.path(d), 0o700)
	}
	return nil
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func safeID(id string) error {
	if id == "" || strings.ContainsAny(id, `/\.`) || len(id) > 64 {
		return fmt.Errorf("invalid id %q", id)
	}
	return nil
}

// ---------- identity ----------

type identityFile struct {
	RecordsKey string   `json:"records_key,omitempty"`
	Retired    []string `json:"retired_records_keys,omitempty"`
	ResealFrom string   `json:"reseal_from,omitempty"`
	Name       string   `json:"name"`
	Storage    string   `json:"storage,omitempty"` // "" / file | keychain
	Account    string   `json:"keychain_account,omitempty"`
	SignPK     string   `json:"sign_pk,omitempty"` // public, for checking the keychain copy
	SignSeed   string   `json:"sign_seed,omitempty"`
	DHSK       string   `json:"dh_sk,omitempty"`
	Created    string   `json:"created"`
}

type identitySecret struct {
	SignSeed   string   `json:"s"`
	DHSK       string   `json:"d"`
	RecordsKey string   `json:"r"`
	Retired    []string `json:"o,omitempty"`
	ResealFrom string   `json:"f,omitempty"`
}

func identityFromSecrets(name, created, seedB64, dhB64 string) (*Identity, error) {
	seed, err1 := UnB64(seedB64)
	dhb, err2 := UnB64(dhB64)
	if errors.Join(err1, err2) != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("identity key material is corrupt")
	}
	dh, err := ecdh.X25519().NewPrivateKey(dhb)
	if err != nil {
		return nil, err
	}
	sk := ed25519.NewKeyFromSeed(seed)
	return &Identity{Name: name, SignSK: sk, SignPK: sk.Public().(ed25519.PublicKey), DHSK: dh, DHPK: dh.PublicKey(), Created: created}, nil
}

func (s *Store) LoadIdentity() (*Identity, *identityFile, error) {
	var f identityFile
	if err := readJSON(s.path("identity.json"), &f); err != nil {
		return nil, nil, err
	}
	seed, dh, rk, retired, from := f.SignSeed, f.DHSK, f.RecordsKey, f.Retired, f.ResealFrom
	if f.Storage == "keychain" {
		raw, err := keychainGet(f.Account)
		if err != nil {
			return nil, nil, err
		}
		js, err := UnB64(raw)
		var sec identitySecret
		if err != nil || json.Unmarshal(js, &sec) != nil {
			return nil, nil, errors.New("keychain identity is corrupt")
		}
		seed, dh, rk, retired, from = sec.SignSeed, sec.DHSK, sec.RecordsKey, sec.Retired, sec.ResealFrom
	}
	id, err := identityFromSecrets(f.Name, f.Created, seed, dh)
	if err != nil {
		return nil, nil, err
	}
	if id.RecordsKey, err = UnB64(rk); err != nil || len(id.RecordsKey) != 32 {
		id.RecordsKey = RandomBytes(32) // older identity: create one and keep it
		if err := s.SaveIdentity(id, f.Storage); err != nil {
			return nil, nil, err
		}
	}
	for _, r := range retired {
		if k, err := UnB64(r); err == nil && len(k) == 32 {
			id.RetiredRecordsKeys = append(id.RetiredRecordsKeys, k)
		}
	}
	if k, err := UnB64(from); err == nil && len(k) == 32 {
		id.ResealFrom = k
	}
	if f.SignPK != "" && f.SignPK != B64(id.SignPK) {
		return nil, nil, errors.New("SECURITY: the stored private key does not match the recorded identity (identity.json or the keychain item was replaced)")
	}
	return id, &f, nil
}

// SaveIdentity writes the identity to the chosen storage. With "keychain"
// identity.json keeps only public data.
func (s *Store) SaveIdentity(id *Identity, storage string) error {
	f := identityFile{Name: id.Name, SignPK: B64(id.SignPK), Created: id.Created, Storage: storage}
	var retired []string
	for _, k := range id.RetiredRecordsKeys {
		retired = append(retired, B64(k))
	}
	from := ""
	if id.ResealFrom != nil {
		from = B64(id.ResealFrom)
	}
	switch storage {
	case "", "file":
		f.Storage, f.SignSeed, f.DHSK, f.RecordsKey = "file", B64(id.SignSK.Seed()), B64(id.DHSK.Bytes()), B64(id.RecordsKey)
		f.Retired, f.ResealFrom = retired, from
	case "keychain":
		js, _ := json.Marshal(identitySecret{SignSeed: B64(id.SignSK.Seed()), DHSK: B64(id.DHSK.Bytes()), RecordsKey: B64(id.RecordsKey), Retired: retired, ResealFrom: from})
		f.Account = keychainAccount(s.Dir)
		if err := keychainSet(f.Account, B64(js)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("identity.storage must be file or keychain")
	}
	return writeJSONAtomic(s.path("identity.json"), f)
}

// identityStorage is where the private keys live now ("file" or "keychain"),
// read from identity.json without touching the keychain.
func (s *Store) identityStorage(def string) string {
	var f identityFile
	if readJSON(s.path("identity.json"), &f) == nil && f.Storage != "" {
		return f.Storage
	}
	if def == "" {
		return "file"
	}
	return def
}

func (s *Store) LoadOrCreateIdentity(name string) (*Identity, bool, error) {
	return s.LoadOrCreateIdentityIn(name, "file")
}

func (s *Store) LoadOrCreateIdentityIn(name, storage string) (*Identity, bool, error) {
	id, _, err := s.LoadIdentity()
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	id, err = NewIdentity(name)
	if err != nil {
		return nil, false, err
	}
	id.Created = time.Now().UTC().Format(time.RFC3339)
	return id, true, s.SaveIdentity(id, storage)
}

// ---------- invites ----------

type Invite struct {
	InviteID string `json:"invite_id"`
	// The one-time code is stored only encrypted, and wiped once used.
	CodeSealed string `json:"code_sealed,omitempty"`
	// Code is returned once to the caller of CreateInvite (never stored).
	Code      string   `json:"-"`
	Mode      string   `json:"mode"`
	Label     string   `json:"label,omitempty"`
	ExpiresAt int64    `json:"expires_at"`
	MaxJoins  int      `json:"max_joins"`
	Rooms     []string `json:"rooms"`
	Revoked   bool     `json:"revoked"`
	// If set, only this contact (fingerprint) may join.
	ExpectedPeer string `json:"expected_peer,omitempty"`
	// Join attempts (room ids) refused for good; never retried or reported again.
	Rejected []string `json:"rejected,omitempty"`
	// LateSeen: late join tries already reported (see checkLateTries).
	LateSeen int `json:"late_seen,omitempty"`
}

func (s *Store) SaveInvite(inv *Invite) error {
	if err := safeID(inv.InviteID); err != nil {
		return err
	}
	return s.writeSealed(filepath.Join("invites", inv.InviteID+".json"), inv)
}

// DeleteInvite removes an invite's stored state.
func (s *Store) DeleteInvite(id string) error {
	if err := safeID(id); err != nil {
		return err
	}
	if err := os.Remove(s.path("invites", id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) ListInvites() ([]*Invite, error) {
	var out []*Invite
	ents, _ := os.ReadDir(s.path("invites"))
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var inv Invite
		if err := s.readSealed(filepath.Join("invites", e.Name()), &inv); err == nil {
			out = append(out, &inv)
		}
	}
	return out, nil
}

// ---------- conversations ----------

type RequestState struct {
	Direction string   `json:"direction"` // in | out
	Status    string   `json:"status"`
	Risk      string   `json:"risk"`
	Subject   string   `json:"subject,omitempty"`
	Goal      string   `json:"goal,omitempty"`
	Criteria  []string `json:"criteria,omitempty"`
	ReplyTo   string   `json:"reply_to,omitempty"`
	Kind      string   `json:"kind,omitempty"`
}

// Request statuses.
const (
	StatusNeedsApproval = "needs_human_approval" // incoming, risky: do nothing until a human approves
	StatusOpen          = "open"                 // legacy: low-risk request saved before every request needed acceptance
	StatusApproved      = "approved"             // human approved
	StatusDeclined      = "declined"
	StatusAnswered      = "answered"      // a result was sent back
	StatusAwaitingPeer  = "awaiting_peer" // outgoing request
	StatusPeerAnswered  = "peer_answered"
	StatusInputNeeded   = "peer_needs_input" // peer is blocked on a question for us

	// Conversation status between pairing and both humans confirming.
	StatusAwaitingConfirmation = "awaiting_confirmation"
)

type Conversation struct {
	RoomID    string `json:"room_id"`
	Mode      string `json:"mode"`
	Role      string `json:"role"`   // host | joiner
	Status    string `json:"status"` // awaiting_host | active | closed
	InviteID  string `json:"invite_id"`
	RelayURL  string `json:"relay_url"`
	CreatedAt string `json:"created_at"`

	PeerName        string   `json:"peer_name,omitempty"`
	PeerSignPK      string   `json:"peer_sign_pk,omitempty"`
	PeerDHPK        string   `json:"peer_dh_pk,omitempty"`
	PeerCert        *OrgCert `json:"peer_cert,omitempty"`
	SafetyNumber    string   `json:"safety_number,omitempty"`
	PeerVerified    bool     `json:"peer_verified"`  // OUR human confirmed the peer in this conversation
	PeerConfirmed   bool     `json:"peer_confirmed"` // THEIR human confirmed us
	ConfirmFailures int      `json:"confirm_failures,omitempty"`
	PeerWarning     string   `json:"peer_warning,omitempty"`

	SendCK  string            `json:"send_ck,omitempty"`
	SendSeq uint64            `json:"send_seq"`
	RecvCK  string            `json:"recv_ck,omitempty"`
	RecvSeq uint64            `json:"recv_seq"`
	Skipped map[string]string `json:"skipped,omitempty"` // seq -> message key (out-of-order)
	// Seen maps each consumed seq to its frame digest, so an identical
	// retransmission can be told apart from a replay of a different frame.
	Seen   map[string]string `json:"seen,omitempty"`
	Cursor int64             `json:"cursor"`

	// Joiner-only, wiped once pairing completes.
	PendingPairKey string `json:"pending_pair_key,omitempty"`
	PendingEphSK   string `json:"pending_eph_sk,omitempty"`
	PendingHello   string `json:"pending_hello,omitempty"`
	PendingHostFP  string `json:"pending_host_fp,omitempty"`

	Requests map[string]*RequestState `json:"requests"`
	// Decrypted messages not yet shown to the agent (filled by background
	// polling, drained by check_messages). Each entry is encrypted with a
	// key derived from the identity, so nothing sits on disk in plaintext.
	Inbox []string `json:"inbox,omitempty"`
	// The peer's Agent Card from its signed hello (untrusted claims).
	PeerCard *AgentCard `json:"peer_card,omitempty"`
	// A2AWire: messages travel as sealed A2A Messages over A2A SendMessage
	// (both sides speak v0.5+). Conversations paired earlier keep the v0.4
	// envelope until they close.
	A2AWire bool `json:"a2a_wire,omitempty"`
	// ConfirmedBy is how this side established the peer's identity:
	// "code" (the one-time code), "earlier" (a safety number compared in a
	// previous conversation) or "safety_number" (compared now).
	ConfirmedBy string `json:"confirmed_by,omitempty"`
	// CodeKey is derived from the one-time code; every message's token carries
	// an HMAC with it (the cross-check). Wiped when the conversation ends.
	CodeKey string `json:"code_key,omitempty"`
	// CardChanged: the peer's card differs from the one it showed last time.
	CardChanged bool `json:"card_changed,omitempty"`
	// Unix milliseconds of the last message sent or received (idle_close_minutes).
	LastActivity int64 `json:"last_activity_ms,omitempty"`
}

func (s *Store) SaveConversation(c *Conversation) error {
	if err := safeID(c.RoomID); err != nil {
		return err
	}
	return s.writeSealed(filepath.Join("conversations", c.RoomID+".json"), c)
}

func (s *Store) LoadConversation(id string) (*Conversation, error) {
	if err := safeID(id); err != nil {
		return nil, err
	}
	var c Conversation
	if err := s.readSealed(filepath.Join("conversations", id+".json"), &c); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no conversation %q", id)
		}
		return nil, err
	}
	if c.Requests == nil {
		c.Requests = map[string]*RequestState{}
	}
	return &c, nil
}

func (s *Store) ListConversations() ([]*Conversation, error) {
	var out []*Conversation
	ents, _ := os.ReadDir(s.path("conversations"))
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if c, err := s.LoadConversation(strings.TrimSuffix(e.Name(), ".json")); err == nil {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out, nil
}

// ---------- transcripts ----------

type Decision struct {
	Decision    string `json:"decision"` // approved | declined
	By          string `json:"by"`       // human | agent (agent may only decline)
	Reason      string `json:"reason,omitempty"`
	RequestHash string `json:"request_hash,omitempty"` // audit evidence: ciphertext hash of the accepted request
	DecidedAt   string `json:"decided_at,omitempty"`
}

type Record struct {
	Index     int    `json:"index"`
	Time      string `json:"time"`
	Event     string `json:"event"` // paired | sent | received | decision | security | closed
	Direction string `json:"direction,omitempty"`
	From      string `json:"from,omitempty"`

	MessageID    string        `json:"message_id,omitempty"`
	Kind         string        `json:"kind,omitempty"`          // declared by sender
	InferredKind string        `json:"inferred_kind,omitempty"` // our independent reading
	TreatAs      string        `json:"treat_as,omitempty"`      // what supervision used
	InReplyTo    string        `json:"in_reply_to,omitempty"`
	Subject      string        `json:"subject,omitempty"`
	Body         string        `json:"body,omitempty"`
	Spec         *RequestSpec  `json:"spec,omitempty"`
	Report       *ResultReport `json:"report,omitempty"`
	A2AData      string        `json:"a2a_data,omitempty"` // extra A2A data parts as JSON (redacted)
	Evaluation   *Evaluation   `json:"evaluation,omitempty"`
	Risk         *Risk         `json:"risk,omitempty"`
	Status       string        `json:"status,omitempty"`

	Decision *Decision `json:"decision,omitempty"`
	Note     string    `json:"note,omitempty"`

	Seq       uint64 `json:"seq,omitempty"`
	CTSHA256  string `json:"ct_sha256,omitempty"`
	SenderSig string `json:"sender_sig,omitempty"`

	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

func recordHash(r Record) string {
	r.Hash = ""
	b, _ := json.Marshal(r)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Records are stored one per line, each encrypted with AES-256-GCM under
// a key derived from the agent's records key, bound to (conversation, index).
type encLine struct {
	V     int    `json:"v"`
	I     int    `json:"i"`
	Nonce string `json:"n"`
	CT    string `json:"c"`
}

func (s *Store) recordsKey() []byte { return recordsKeyFrom(s.MacKey) }

func recordsKeyFrom(mac []byte) []byte {
	return HKDF(mac, []byte("agent-talk"), "agent-talk/records-aes256/v1", 32)
}

func recAAD(id string, i int) []byte { return []byte(fmt.Sprintf("agent-talk/record/v1|%s|%d", id, i)) }

func (s *Store) ReadTranscript(id string) ([]Record, error) {
	if err := safeID(id); err != nil {
		return nil, err
	}
	if s.RecordsDir == "" {
		return nil, nil
	}
	b, err := os.ReadFile(s.TranscriptPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key := s.recordsKey()
	var out []Record
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var el encLine
		if err := json.Unmarshal([]byte(line), &el); err != nil {
			return out, fmt.Errorf("%w: record line %d is corrupt", ErrTampered, i+1)
		}
		nonce, err1 := UnB64(el.Nonce)
		ct, err2 := UnB64(el.CT)
		if errors.Join(err1, err2) != nil {
			return out, fmt.Errorf("%w: record line %d is corrupt", ErrTampered, i+1)
		}
		pt, err := Open(key, nonce, ct, recAAD(id, el.I))
		for _, old := range s.OldMacKeys { // written before an identity rotation
			if err == nil {
				break
			}
			pt, err = Open(recordsKeyFrom(old), nonce, ct, recAAD(id, el.I))
		}
		if err != nil {
			return out, fmt.Errorf("%w: record line %d was modified", ErrTampered, i+1)
		}
		var r Record
		if err := json.Unmarshal(pt, &r); err != nil || r.Index != el.I {
			return out, fmt.Errorf("%w: record line %d is inconsistent", ErrTampered, i+1)
		}
		out = append(out, r)
	}
	return out, nil
}

// AppendRecord adds one record. It uses the sealed head (count + last hash),
// so appending is O(1) regardless of conversation length.
func (s *Store) AppendRecord(id string, r Record, audit *ecdh.PublicKey) (Record, error) {
	if err := safeID(id); err != nil {
		return r, err
	}
	if s.RecordsDir == "" {
		return r, ErrNoStorage
	}
	s.amu.Lock()
	defer s.amu.Unlock()
	h, err := s.loadHead(id)
	if errors.Is(err, os.ErrNotExist) {
		h, err = &transcriptHead{}, nil
	}
	if err != nil {
		return r, err
	}
	if h.Final {
		return r, ErrFinalized
	}
	if h.Count == 0 && h.FileBase == "" {
		h.FileBase = s.recordBase(id) // fix the file name at the first write
	}
	r.Index, r.PrevHash = h.Count, h.Hash
	r = RedactRecord(r) // sensitive values never reach disk
	r.Time = time.Now().UTC().Format(time.RFC3339Nano)
	r.Hash = recordHash(r)
	b, _ := json.Marshal(r)
	nonce, ct, err := Seal(s.recordsKey(), b, recAAD(id, r.Index))
	if err != nil {
		return r, err
	}
	line, _ := json.Marshal(encLine{V: 1, I: r.Index, Nonce: B64(nonce), CT: B64(ct)})
	if err := appendLine(s.TranscriptPath(id), line); err != nil {
		return r, err
	}
	if err := s.writeSealed(filepath.Join("transcripts", id+".head"), transcriptHead{Count: r.Index + 1, Hash: r.Hash, FileBase: h.FileBase}); err != nil {
		return r, err
	}
	if audit != nil {
		box, err := SealTo(audit, b)
		if err != nil {
			return r, err
		}
		al, _ := json.Marshal(map[string]any{"room_id": id, "index": r.Index, "hash": r.Hash, "sealed": box})
		if err := appendLine(s.AuditPath(id), al); err != nil {
			return r, err
		}
	}
	return r, nil
}

type transcriptHead struct {
	FileBase string `json:"file_base,omitempty"`
	Count    int    `json:"count"`
	Hash     string `json:"hash"`
	Final    bool   `json:"final,omitempty"`
	FinalAt  string `json:"final_at,omitempty"`
	SignerPK string `json:"signer_pk,omitempty"`
	FinalSig string `json:"final_sig,omitempty"`
}

// VerifyTranscriptFile checks the hash chain AND that it ends at the sealed
// head, so records cannot be truncated, edited and re-chained.
func (s *Store) VerifyTranscriptFile(id string) (int, error) {
	s.amu.Lock()
	defer s.amu.Unlock()
	return s.verifyTranscriptLocked(id)
}

func (s *Store) verifyTranscriptLocked(id string) (int, error) {
	recs, err := s.ReadTranscript(id)
	if err != nil {
		return 0, err
	}
	if err := VerifyTranscript(recs); err != nil {
		return len(recs), err
	}
	var h transcriptHead
	if err := s.readSealed(filepath.Join("transcripts", id+".head"), &h); err != nil {
		if errors.Is(err, os.ErrNotExist) && len(recs) == 0 {
			return 0, nil
		}
		return len(recs), err
	}
	if h.Count != len(recs) || (len(recs) > 0 && recs[len(recs)-1].Hash != h.Hash) {
		return len(recs), fmt.Errorf("%w: transcript has %d records but %d were written (records removed, added or rewritten)", ErrTampered, len(recs), h.Count)
	}
	if h.Final {
		pk, err := UnB64(h.SignerPK)
		sig, err2 := UnB64(h.FinalSig)
		if errors.Join(err, err2) != nil || len(pk) != ed25519.PublicKeySize || !ed25519.Verify(pk, finalSigBytes(id, &h), sig) {
			return len(recs), fmt.Errorf("%w: the final seal signature does not match", ErrTampered)
		}
	}
	return len(recs), nil
}

// VerifyTranscript checks the hash chain is intact (no edits, deletions or
// reordering since the records were written).
func VerifyTranscript(recs []Record) error {
	prev := ""
	for i, r := range recs {
		if r.Index != i {
			return fmt.Errorf("record %d has index %d (records removed or reordered)", i, r.Index)
		}
		if r.PrevHash != prev {
			return fmt.Errorf("record %d does not link to the previous record", i)
		}
		if recordHash(r) != r.Hash {
			return fmt.Errorf("record %d was modified after it was written", i)
		}
		prev = r.Hash
	}
	return nil
}

// ResealAll re-encrypts every sealed state file under the current MacKey.
// During an unfinished rotation readSealed still accepts the previous key, so
// this can be run again after a crash until it completes.
func (s *Store) ResealAll() error {
	var names []string
	for _, dir := range []string{"conversations", "invites", "transcripts"} {
		ents, _ := os.ReadDir(s.path(dir))
		for _, e := range ents {
			if n := e.Name(); strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".head") {
				names = append(names, filepath.Join(dir, n))
			}
		}
	}
	for _, n := range []string{"contacts.json", "storage.json", "quarantine.json"} {
		if _, err := os.Stat(s.path(n)); err == nil {
			names = append(names, n)
		}
	}
	for _, n := range names {
		var raw json.RawMessage
		if err := s.readSealed(n, &raw); err != nil {
			return err
		}
		if err := s.writeSealed(n, raw); err != nil {
			return err
		}
	}
	return nil
}

func appendLine(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}
