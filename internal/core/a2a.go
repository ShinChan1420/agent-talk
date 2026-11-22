package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// A2A payloads inside Agent Talk envelopes.
//
// Every envelope also carries its content in the shape of the A2A
// (Agent2Agent) protocol, version 1.0: a Message and, for results, a Task.
// Agents that speak A2A can read requests and results without learning
// Agent Talk's own fields. The payload travels inside the end-to-end
// encrypted envelope, so the relay never sees it.
//
// Safety: A2A must not become a way around Agent Talk's checks. The A2A view
// is derived from the envelope, and a received payload must match that view
// exactly; the only content it may add is extra data parts, and those go
// through the same key-leak block, sensitive-data detection, risk rating,
// size limit and record redaction as the body. Text, file and URL parts are
// never accepted from the peer beyond the body itself.
//
// Mapping:
//
//	request -> Message (ROLE_USER), taskId = the request's message id
//	result  -> Message (ROLE_AGENT) + Task: id = the request it answers,
//	           status from report_status, the result as an artifact
//	note    -> Message (ROLE_USER); a note in reply references the task
//	body -> text part; spec / report / extra data -> data parts

// A2AVersion is the A2A protocol version these payloads follow.
const A2AVersion = "1.0"

type A2APayload struct {
	Version string      `json:"version"`
	Message *A2AMessage `json:"message,omitempty"`
	Task    *A2ATask    `json:"task,omitempty"`
}

type A2AMessage struct {
	MessageID        string         `json:"messageId"`
	Role             string         `json:"role"`
	Extensions       []string       `json:"extensions,omitempty"`
	Parts            []A2APart      `json:"parts"`
	ContextID        string         `json:"contextId,omitempty"`
	TaskID           string         `json:"taskId,omitempty"`
	ReferenceTaskIDs []string       `json:"referenceTaskIds,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

// A2APart: exactly one of Text or Data is set (Agent Talk carries no raw
// bytes or URLs).
type A2APart struct {
	Text      string         `json:"text,omitempty"`
	Data      any            `json:"data,omitempty"`
	MediaType string         `json:"mediaType,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type A2ATask struct {
	ID        string        `json:"id"`
	ContextID string        `json:"contextId,omitempty"`
	Status    A2ATaskStatus `json:"status"`
	Artifacts []A2AArtifact `json:"artifacts,omitempty"`
}

type A2ATaskStatus struct {
	State     string `json:"state"`
	Timestamp string `json:"timestamp,omitempty"`
}

type A2AArtifact struct {
	ArtifactID string    `json:"artifactId"`
	Name       string    `json:"name,omitempty"`
	Parts      []A2APart `json:"parts"`
}

const (
	a2aRoleUser  = "ROLE_USER"
	a2aRoleAgent = "ROLE_AGENT"
	// metadata key on data parts and messages
	a2aMetaKey = "agent-talk"
	// data part roles
	a2aSpecPart   = "request_spec"
	a2aReportPart = "result_report"
	a2aExtraPart  = "data"
)

// a2aState maps a result to an A2A task state.
func a2aState(env *Envelope) string {
	if env.Declined {
		return "TASK_STATE_REJECTED"
	}
	if env.Report == nil {
		return "TASK_STATE_COMPLETED"
	}
	switch env.Report.Status {
	case ReportPartial:
		return "TASK_STATE_WORKING"
	case ReportBlocked:
		return "TASK_STATE_FAILED"
	case ReportNeedsInput:
		return "TASK_STATE_INPUT_REQUIRED"
	}
	return "TASK_STATE_COMPLETED"
}

func dataPart(role string, v any) A2APart {
	return A2APart{Data: v, MediaType: "application/json", Metadata: map[string]any{a2aMetaKey: role}}
}

// a2aFor builds the A2A view of an envelope in conversation room, with extra
// data parts (already checked) appended to the message.
func a2aFor(room string, env *Envelope, extra []any) *A2APayload {
	msg := &A2AMessage{MessageID: env.ID, Role: a2aRoleUser, ContextID: room, Parts: []A2APart{{Text: env.Body}}}
	meta := map[string]any{"kind": env.Kind, "sender_name": env.SenderName, "sent_at": env.SentAt}
	if env.Subject != "" {
		meta["subject"] = env.Subject
	}
	if env.InReplyTo != "" {
		meta["in_reply_to"] = env.InReplyTo
	}
	if env.Declined {
		meta["declined"] = true
	}
	msg.Metadata = map[string]any{a2aMetaKey: meta}
	if env.Spec != nil {
		msg.Parts = append(msg.Parts, dataPart(a2aSpecPart, env.Spec))
	}
	if env.Report != nil {
		msg.Parts = append(msg.Parts, dataPart(a2aReportPart, env.Report))
	}
	for _, x := range extra {
		msg.Parts = append(msg.Parts, dataPart(a2aExtraPart, x))
	}
	p := &A2APayload{Version: A2AVersion, Message: msg}
	switch env.Kind {
	case KindRequest:
		msg.TaskID = env.ID
		if env.InReplyTo != "" { // a revision request refers to the result it answers
			msg.ReferenceTaskIDs = []string{env.InReplyTo}
		}
	case KindResult:
		msg.Role, msg.TaskID = a2aRoleAgent, env.InReplyTo
		name := env.Subject
		if name == "" {
			name = "result"
		}
		p.Task = &A2ATask{ID: env.InReplyTo, ContextID: room,
			Status:    A2ATaskStatus{State: a2aState(env), Timestamp: env.SentAt},
			Artifacts: []A2AArtifact{{ArtifactID: env.ID, Name: name, Parts: []A2APart{{Text: env.Body}}}}}
	default:
		if env.InReplyTo != "" {
			msg.ReferenceTaskIDs = []string{env.InReplyTo}
		}
	}
	return p
}

// canonicalJSON round-trips v through JSON so that structs and maps compare
// the same way (sorted keys).
func canonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var x any
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	return json.Marshal(x)
}

// a2aExtra returns the extra data parts of a received payload after checking
// that everything else matches the envelope exactly. A nil payload (a peer
// that does not send A2A) is accepted with no extra data.
func a2aExtra(room string, env *Envelope) ([]any, error) {
	p := env.A2A
	if p == nil {
		return nil, nil
	}
	if p.Version != A2AVersion || p.Message == nil {
		return nil, fmt.Errorf("A2A payload has an unsupported version %q or no message", p.Version)
	}
	base := len(a2aFor(room, env, nil).Message.Parts)
	if len(p.Message.Parts) < base {
		return nil, errors.New("A2A payload is missing parts of the message")
	}
	var extra []any
	for _, part := range p.Message.Parts[base:] {
		role, _ := part.Metadata[a2aMetaKey].(string)
		if part.Text != "" || part.Data == nil || role != a2aExtraPart {
			return nil, errors.New("A2A payload carries content beyond the message body and data parts")
		}
		extra = append(extra, part.Data)
	}
	want, err1 := canonicalJSON(a2aFor(room, env, extra))
	got, err2 := canonicalJSON(p)
	if errors.Join(err1, err2) != nil || !bytes.Equal(want, got) {
		return nil, errors.New("A2A payload does not match the message it came with")
	}
	return extra, nil
}

// a2aDataText is the extra data as "key: value" lines, the form the
// sensitive-data detector and record redaction understand (in raw JSON a
// password reads "password":"..." with & escaped, and would slip through).
// It is what gets checked, rated and recorded.
func a2aDataText(extra []any) string {
	if len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, x[k])
			}
		case []any:
			for i, y := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), y)
			}
		default:
			s, ok := x.(string)
			if !ok {
				j, _ := json.Marshal(x)
				s = string(j)
			}
			fmt.Fprintf(&b, "%s: %s\n", path, s)
		}
	}
	for i, x := range extra {
		walk(fmt.Sprintf("data[%d]", i), normalizeJSON(x))
	}
	return b.String()
}

// a2aDataSize is the extra data's size on the wire, for the size limit.
func a2aDataSize(extra []any) int {
	if len(extra) == 0 {
		return 0
	}
	b, _ := json.Marshal(extra)
	return len(b)
}

// normalizeJSON turns any value into the generic JSON form (maps, slices,
// strings, float64, bool, nil).
func normalizeJSON(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var x any
	_ = json.Unmarshal(b, &x)
	return x
}

// cutText shortens the body text in the A2A view the same way the body was
// shortened for the agent's context window.
func (p *A2APayload) cutText(body, cut string) {
	if p == nil {
		return
	}
	fix := func(parts []A2APart) {
		for i := range parts {
			if parts[i].Text == body {
				parts[i].Text = cut
			}
		}
	}
	if p.Message != nil {
		fix(p.Message.Parts)
	}
	if p.Task != nil {
		for i := range p.Task.Artifacts {
			fix(p.Task.Artifacts[i].Parts)
		}
	}
}

// ---------- A2A as the message format (v0.5 wire) ----------
//
// On conversations paired with v0.5 or later, the encrypted plaintext IS an
// A2A payload: a Message (plus a Task for results). Agent Talk's own fields
// live in the message metadata under "agent-talk".

// encodeMessage is the plaintext to encrypt for env on conversation c.
func encodeMessage(c *Conversation, env *Envelope, extra []any) []byte {
	if c.A2AWire {
		b, _ := json.Marshal(a2aFor(c.RoomID, env, extra))
		return b
	}
	if ValidKind(env.Kind) { // v0.4 conversations: the envelope, with the A2A view inside
		env.A2A = a2aFor(c.RoomID, env, extra)
	}
	b, _ := json.Marshal(env)
	return b
}

// decodeMessage turns decrypted plaintext back into an envelope plus extra
// data parts. A conversation on the A2A wire accepts only A2A payloads, so
// nobody can fall back to the older format.
func decodeMessage(c *Conversation, plain []byte) (*Envelope, []any, error) {
	if !c.A2AWire {
		var env Envelope
		if err := json.Unmarshal(plain, &env); err != nil {
			return nil, nil, errors.New("decrypted message is not a valid Agent Talk envelope")
		}
		if !ValidKind(env.Kind) {
			if env.A2A != nil {
				return nil, nil, errors.New("control message carries an A2A payload")
			}
			return &env, nil, nil
		}
		extra, err := a2aExtra(c.RoomID, &env)
		return &env, extra, err
	}
	var p A2APayload
	dec := json.NewDecoder(bytes.NewReader(plain))
	if err := dec.Decode(&p); err != nil || p.Version != A2AVersion || p.Message == nil {
		return nil, nil, errors.New("decrypted message is not a valid A2A " + A2AVersion + " payload")
	}
	return envFromA2A(c.RoomID, &p)
}

// envFromA2A reads an A2A payload strictly: one text part (the body), data
// parts only in their known roles, and nothing that differs from what
// a2aFor would build from the same content.
func envFromA2A(room string, p *A2APayload) (*Envelope, []any, error) {
	m := p.Message
	meta, _ := m.Metadata[a2aMetaKey].(map[string]any)
	str := func(k string) string { s, _ := meta[k].(string); return s }
	env := &Envelope{V: 1, ID: m.MessageID, Kind: str("kind"), Subject: str("subject"), InReplyTo: str("in_reply_to"),
		SentAt: str("sent_at"), SenderName: str("sender_name")}
	env.Declined, _ = meta["declined"].(bool)
	if meta == nil || env.ID == "" || m.ContextID != room {
		return nil, nil, errors.New("A2A message is missing its Agent Talk metadata or belongs to another conversation")
	}
	if len(m.Parts) == 0 || m.Parts[0].Data != nil || m.Parts[0].Metadata != nil {
		return nil, nil, errors.New("A2A message must start with exactly one text part")
	}
	env.Body = m.Parts[0].Text
	var extra []any
	for _, part := range m.Parts[1:] {
		role, _ := part.Metadata[a2aMetaKey].(string)
		if part.Text != "" || part.Data == nil {
			return nil, nil, errors.New("A2A message carries content beyond one text part and data parts")
		}
		b, _ := json.Marshal(part.Data)
		switch {
		case role == a2aSpecPart && env.Spec == nil:
			env.Spec = &RequestSpec{}
			if err := json.Unmarshal(b, env.Spec); err != nil {
				return nil, nil, errors.New("A2A request spec is malformed")
			}
		case role == a2aReportPart && env.Report == nil:
			env.Report = &ResultReport{}
			if err := json.Unmarshal(b, env.Report); err != nil {
				return nil, nil, errors.New("A2A result report is malformed")
			}
		case role == a2aExtraPart:
			extra = append(extra, part.Data)
		default:
			return nil, nil, errors.New("A2A message has an unknown or repeated data part")
		}
	}
	want, err1 := canonicalJSON(a2aFor(room, env, extra))
	got, err2 := canonicalJSON(p)
	if errors.Join(err1, err2) != nil || !bytes.Equal(want, got) {
		return nil, nil, errors.New("A2A message is inconsistent (its role, task, parts or metadata do not match its content)")
	}
	return env, extra, nil
}
