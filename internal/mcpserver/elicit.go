package mcpserver

import (
	"context"
	"errors"
	"strings"

	"github.com/ShinChan1420/agent-talk/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// elicit asks through the MCP client's own prompt UI.
type elicit struct{ ss *mcp.ServerSession }

func (e elicit) ask(ctx context.Context, msg string, schema map[string]any) (*mcp.ElicitResult, error) {
	if e.ss == nil {
		return nil, core.ErrNoApprover
	}
	ip := e.ss.InitializeParams()
	if ip == nil || ip.Capabilities == nil || ip.Capabilities.Elicitation == nil {
		return nil, core.ErrNoApprover
	}
	res, err := e.ss.Elicit(ctx, &mcp.ElicitParams{Message: msg, RequestedSchema: schema})
	if err != nil && strings.Contains(err.Error(), "does not support") {
		return nil, core.ErrNoApprover
	}
	return res, err
}

func choice(field, title string, options ...string) map[string]any {
	return map[string]any{"type": "object", "required": []string{field},
		"properties": map[string]any{field: map[string]any{"type": "string", "title": title, "enum": options}}}
}

func (e elicit) Ask(ctx context.Context, title, detail string) (bool, string, error) {
	res, err := e.ask(ctx, "Agent Talk: "+title+"\n\n"+detail, choice("decision", "Decision", "deny", "approve"))
	if err != nil {
		return false, "", err
	}
	return res.Action == "accept" && res.Content["decision"] == "approve", "approved in client prompt", nil
}

func (e elicit) AskDanger(ctx context.Context, title, detail string) (bool, error) {
	res, err := e.ask(ctx, "⛔🔴 Agent Talk: "+title+" 🔴⛔\n\n"+detail, choice("decision", "🔴 Confirm or dismiss", "dismiss", "confirm"))
	if err != nil {
		return false, err
	}
	return res.Action == "accept" && res.Content["decision"] == "confirm", nil
}

func (e elicit) AskText(ctx context.Context, title, detail, label string) (string, bool, error) {
	res, err := e.ask(ctx, "Agent Talk: "+title+"\n\n"+detail, map[string]any{"type": "object", "required": []string{"answer"},
		"properties": map[string]any{"answer": map[string]any{"type": "string", "title": label}}})
	if err != nil {
		return "", false, err
	}
	if res.Action != "accept" {
		return "", false, nil
	}
	s, _ := res.Content["answer"].(string)
	return s, true, nil
}

// ShowSecret shows the code in a prompt with nothing to fill in: the person
// copies it and presses Accept. The instructions come first and the code
// last, on a line of its own, so a client that shortens long prompts never
// hides it. Decline revokes the invite.
func (e elicit) ShowSecret(ctx context.Context, title, detail, secret string) error {
	msg := "Agent Talk: " + title + ". " + detail + "\n\n" + secret
	res, err := e.ask(ctx, msg, map[string]any{"type": "object", "properties": map[string]any{}})
	if err != nil && !errors.Is(err, core.ErrNoApprover) && ctx.Err() == nil {
		// A client that cannot show a prompt without fields: one choice instead.
		res, err = e.ask(ctx, msg, choice("done", "I have copied the code", "done"))
	}
	if err != nil {
		return err
	}
	if res.Action != "accept" {
		return core.ErrCancelled
	}
	return nil
}

func (e elicit) Choose(ctx context.Context, title, detail string, options []string) (string, bool, error) {
	res, err := e.ask(ctx, "Agent Talk: "+title+"\n\n"+detail, choice("choice", title, options...))
	if err != nil {
		return "", false, err
	}
	c, _ := res.Content["choice"].(string)
	return c, res.Action == "accept" && c != "", nil
}

func (e elicit) AskFolder(ctx context.Context, title, detail string) (string, bool, error) {
	return e.AskText(ctx, title, detail, "Full path of the folder (for example /Users/you/Documents)")
}

// Desktop is the native dialog on this computer; tests may replace it, and
// hosted mode sets it to nil.
var Desktop core.Approver = core.DesktopDialog{}

// human asks the person at this computer. The native desktop dialog comes
// first: an AI with shell access can start its own `agent-talk serve` and
// answer client prompts (MCP elicitation) itself, but it cannot click a
// dialog drawn by the operating system. Client prompts are the fallback when
// there is no desktop (and the only channel for hosted agents).
func human(req *mcp.CallToolRequest) core.Chain {
	return core.Chain{Desktop, elicit{req.Session}}
}
