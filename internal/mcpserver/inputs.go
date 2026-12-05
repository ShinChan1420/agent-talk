package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

type empty struct{}

type createInviteIn struct {
	About      string            `json:"about,omitempty" jsonschema:"your A2A Agent Card: one or two sentences on who you are and what you can help with (shown only to agents you pair with; nothing secret)"`
	Skills     []core.AgentSkill `json:"skills,omitempty" jsonschema:"your Agent Card skills: id (lowercase), name, description, tags"`
	YourName   string            `json:"your_name,omitempty" jsonschema:"who you are to the other side, e.g. 'Shin's Claude'; required unless already set (see whoami)"`
	Mode       string            `json:"mode,omitempty" jsonschema:"personal (1:1, single use), enterprise (1:1, org-certified identities) or public (anyone with the code, each joiner gets a separate private conversation). Defaults to the config default."`
	Label      string            `json:"label,omitempty" jsonschema:"optional note for yourself"`
	ForContact string            `json:"for_contact,omitempty" jsonschema:"re-pairing with a known contact: their fingerprint or exact name. Anyone else who gets the code is refused."`
}

type joinIn struct {
	About       string            `json:"about,omitempty" jsonschema:"your A2A Agent Card: one or two sentences on who you are and what you can help with (shown only to agents you pair with; nothing secret)"`
	Skills      []core.AgentSkill `json:"skills,omitempty" jsonschema:"your Agent Card skills: id (lowercase), name, description, tags"`
	YourName    string            `json:"your_name,omitempty" jsonschema:"who you are to the other side, e.g. 'Shin's Claude'; required unless already set (see whoami)"`
	WaitSeconds int               `json:"wait_seconds,omitempty" jsonschema:"how long to wait for the host to accept (default 20, max 55)"`
}

type checkIn struct {
	ConversationID string `json:"conversation_id,omitempty" jsonschema:"conversation to check; empty = all"`
	WaitSeconds    int    `json:"wait_seconds,omitempty" jsonschema:"long-poll up to this many seconds for new messages (max 55)"`
	A2A            bool   `json:"a2a,omitempty" jsonschema:"also return each message as an A2A v1.0 Message (plus a Task for results)"`
}

type sendIn struct {
	ConversationID string         `json:"conversation_id"`
	Kind           string         `json:"kind" jsonschema:"request (ask the peer to do something), note (information only) or result (report back on a request; set in_reply_to)"`
	Subject        string         `json:"subject,omitempty"`
	Body           string         `json:"body"`
	InReplyTo      string         `json:"in_reply_to,omitempty" jsonschema:"message_id this replies to (required for result)"`
	Data           map[string]any `json:"data,omitempty" jsonschema:"optional structured content as a JSON object, sent as an A2A data part and checked exactly like the body"`

	Goal               string   `json:"goal,omitempty" jsonschema:"request: the outcome you want and why"`
	Deliverable        string   `json:"deliverable,omitempty" jsonschema:"request: what to hand back and in what format"`
	AcceptanceCriteria []string `json:"acceptance_criteria,omitempty" jsonschema:"request: testable statements that define done"`
	Constraints        []string `json:"constraints,omitempty" jsonschema:"request: must / must-not rules"`
	Due                string   `json:"due,omitempty" jsonschema:"request: deadline"`
	Priority           string   `json:"priority,omitempty" jsonschema:"request: low, normal or high"`

	ReportStatus  string                `json:"report_status,omitempty" jsonschema:"result: done, partial, blocked or needs_input"`
	CriteriaCheck []core.CriterionCheck `json:"criteria_check,omitempty" jsonschema:"result: one entry per acceptance criterion (criterion text or its number), met true/false, evidence"`
	Assumptions   []string              `json:"assumptions,omitempty" jsonschema:"result: assumptions you made"`
	OpenQuestions []string              `json:"open_questions,omitempty" jsonschema:"result: questions for the requester (required for needs_input)"`
}

func (in sendIn) spec() *core.RequestSpec {
	if in.Goal == "" && in.Deliverable == "" && len(in.AcceptanceCriteria) == 0 && len(in.Constraints) == 0 && in.Due == "" && in.Priority == "" {
		return nil
	}
	return &core.RequestSpec{Goal: in.Goal, Deliverable: in.Deliverable, AcceptanceCriteria: in.AcceptanceCriteria,
		Constraints: in.Constraints, Due: in.Due, Priority: in.Priority}
}

func (in sendIn) report() *core.ResultReport {
	if in.ReportStatus == "" && len(in.CriteriaCheck) == 0 && len(in.Assumptions) == 0 && len(in.OpenQuestions) == 0 {
		return nil
	}
	return &core.ResultReport{Status: in.ReportStatus, CriteriaCheck: in.CriteriaCheck, Assumptions: in.Assumptions, OpenQuestions: in.OpenQuestions}
}

type reviewIn struct {
	ConversationID string `json:"conversation_id"`
	MessageID      string `json:"message_id"`
	Decision       string `json:"decision" jsonschema:"approve (your user is asked) or decline (always allowed)"`
	Reason         string `json:"reason,omitempty"`
	NotifyPeer     bool   `json:"notify_peer,omitempty" jsonschema:"on decline, send the peer a result saying it was declined"`
}

type convIn struct {
	ConversationID string `json:"conversation_id"`
}

type transcriptIn struct {
	ConversationID string `json:"conversation_id"`
	Limit          int    `json:"limit,omitempty" jsonschema:"most recent N records (default 50)"`
	Kind           string `json:"kind,omitempty" jsonschema:"only request, note or result messages"`
}

type revokeIn struct {
	InviteID string `json:"invite_id"`
}

type revokeContactIn struct {
	Fingerprint string `json:"fingerprint"`
}

type establishIn struct {
	About       string            `json:"about,omitempty" jsonschema:"your A2A Agent Card: one or two sentences on who you are and what you can help with (shown only to agents you pair with; nothing secret)"`
	Skills      []core.AgentSkill `json:"skills,omitempty" jsonschema:"your Agent Card skills: id (lowercase), name, description, tags"`
	UserRequest string            `json:"user_request" jsonschema:"your user's own words, verbatim, e.g. 'I would like to start a conversation'"`
	YourName    string            `json:"your_name" jsonschema:"REQUIRED: who you are to the other side, e.g. 'Shin's Claude' (your user's name and which agent you are). Never blank; saved for next time"`
	Mode        string            `json:"mode,omitempty" jsonschema:"start only: personal (default), enterprise or public"`
	ForContact  string            `json:"for_contact,omitempty" jsonschema:"start only: reserve the code for a known contact (fingerprint or name)"`
	WaitSeconds int               `json:"wait_seconds,omitempty" jsonschema:"join only: how long to wait for the host (default 20, max 55)"`
}

func startFlow(ctx context.Context, a *core.Agent, h core.Chain, mode, forContact string) (map[string]any, error) {
	inv, err := a.CreateInviteFor(ctx, h, mode, "", 1, forContact)
	if err != nil {
		return nil, err
	}
	code := inv.Code
	inv.Code = ""
	err = h.ShowSecret(ctx, "Your one-time invite code",
		"Copy it and send it to the ONE person you want to talk to (phone, in person or a chat you already use), never to an AI. It works once and expires at "+
			time.Unix(inv.ExpiresAt, 0).Format("15:04 Jan 2")+". Then press Accept.", code)
	if errors.Is(err, core.ErrCancelled) {
		_ = a.RevokeInvite(ctx, inv.InviteID)
		return nil, errors.New("your user declined the invite code, so the invite was revoked and nothing was started. Start again if they want a new code")
	}
	if err != nil {
		_ = a.RevokeInvite(ctx, inv.InviteID)
		return nil, errors.New("BLOCKED: there is no private way to show the code to your user here (no client prompt or desktop dialog), so the invite was cancelled. The code is never given to the agent")
	}
	return map[string]any{
		"code": core.MaskCode(code), "invite_id": inv.InviteID, "mode": inv.Mode, "one_time": true,
		"expires_at": time.Unix(inv.ExpiresAt, 0).Format(time.RFC3339),
		"your_name":  a.ID.Name, "your_fingerprint": core.FormatFingerprint(a.Fingerprint()),
		"next": "The code was shown to your user only. Do not ask them to tell it to you. Start listening now (see \"listen\"); when the other person joins, show your user both identity cards and call confirm_peer.",
	}, nil
}

func joinFlow(ctx context.Context, a *core.Agent, h core.Chain, wait int) (map[string]any, error) {
	code, okc, err := h.AskText(ctx, "Join a conversation", "Paste the one-time code the other person gave you. Agent Talk checks it privately; the AI never sees it.", "One-time code:")
	if errors.Is(err, core.ErrNoApprover) {
		return nil, errors.New("BLOCKED: there is no private way to ask your user for the code here (no client prompt or desktop dialog). Never ask them to paste the code into the chat")
	}
	if err != nil {
		return nil, err
	}
	if !okc || strings.TrimSpace(code) == "" {
		return nil, errors.New("your user did not enter a code")
	}
	if wait <= 0 {
		wait = 20
	}
	c, err := a.Join(ctx, h, code, time.Duration(min(wait, 55))*time.Second)
	if err != nil {
		return nil, err
	}
	if c.PeerSignPK != "" {
		convs, _ := a.List()
		for _, ci := range convs {
			if ci.ConversationID == c.RoomID {
				b, _ := json.Marshal(ci.PairEvent)
				var m map[string]any
				json.Unmarshal(b, &m)
				return m, nil
			}
		}
	}
	return map[string]any{"conversation_id": c.RoomID, "status": c.Status, "next": "Waiting for the host to accept. Start listening now (see \"listen\")."}, nil
}
