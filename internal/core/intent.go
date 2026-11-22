package core

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Intent is what the user's own words ask for.
type Intent struct {
	Action     string   `json:"action"` // start | join | ambiguous | unclear
	Reasons    []string `json:"reasons,omitempty"`
	CodeInText bool     `json:"code_in_text,omitempty"` // the user pasted a one-time code into the AI chat
	Question   string   `json:"question,omitempty"`     // what to ask when not clear
}

const (
	IntentStart     = "start"
	IntentJoin      = "join"
	IntentAmbiguous = "ambiguous"
	IntentUnclear   = "unclear"
)

var (
	codeInTextRe = regexp.MustCompile(`(?i)\bAL1-[PEU]-[A-Z2-7]{3,}`)

	startWords = []*regexp.Regexp{
		rx(`\b(start|begin|open|create|host|initiate|set\s*up|setup|kick\s*off|launch)\b[^.?!]{0,30}\b(conversation|convo|chat|session|room|channel|talk|connection|link)\b`),
		rx(`\b(new|fresh)\s+(conversation|convo|chat|session|room)\b`),
		rx(`\b(create|make|generate|give\s+me|get\s+me|need)\b[^.?!]{0,15}\b(invite|invitation|code)\b`),
		rx(`\binvite\s+(someone|somebody|them|him|her|my|a|an|the)\b`),
		rx(`\bi\s+(want|would\s+like|'d\s+like|wanna)\s+to\s+(start|host|begin|open)\b`),
		rx(`\b(start|host)\b`),
		regexp.MustCompile(`(开始|发起|创建|新建|开启|建立)[^。？！]{0,8}(对话|会话|聊天|连接)|(生成|创建|给我)[^。？！]{0,4}(邀请码|邀请)`),
	}
	joinWords = []*regexp.Regexp{
		rx(`\b(join|enter|accept|attend)\b[^.?!]{0,30}\b(conversation|convo|chat|session|room|channel|invite|invitation)\b`),
		rx(`\bjoin\b`),
		rx(`\b(i|we)\s+(have|got|received|was\s+given|were\s+given)\b[^.?!]{0,20}\b(code|invite|invitation)\b`),
		rx(`\b(use|enter|redeem|paste)\b[^.?!]{0,15}\b(the|a|my|this|their|his|her)?\s*(code|invite|invitation)\b`),
		rx(`\b(someone|somebody|they|he|she|\w+)\s+(invited|sent)\s+me\b`),
		rx(`\bi\s+(want|would\s+like|'d\s+like|wanna)\s+to\s+(join|enter)\b`),
		regexp.MustCompile(`加入|我有[^。？！]{0,4}(邀请码|代码|码)|收到[^。？！]{0,4}(邀请|邀请码)`),
	}
	// "don't / not / instead of X" cancels X.
	negStart = rx(`\b(don'?t|do\s+not|not|never|no\s+need\s+to|instead\s+of)\s+(want\s+to\s+|wanna\s+)?(start|host|create|begin|open)\b|不(想|要)?(开始|发起|创建)`)
	negJoin  = rx(`\b(don'?t|do\s+not|not|never|instead\s+of)\s+(want\s+to\s+|wanna\s+)?join\b|不(想|要)?加入`)
	// Vague: about talking to someone, but not saying how.
	vagueWords = rx(`\b(connect|talk|chat|speak|communicate|link\s*up|pair)\b|对话|聊天|联系|连接`)
)

// ClassifyIntent decides whether the user wants to start or join, and says
// when it can't tell. It never guesses between the two.
func ClassifyIntent(text string) Intent {
	t := strings.TrimSpace(text)
	in := Intent{}
	if codeInTextRe.MatchString(t) {
		in.CodeInText = true
	}
	start, join := false, false
	for _, re := range startWords {
		if re.MatchString(t) {
			start = true
			in.Reasons = append(in.Reasons, "asks to start/host")
			break
		}
	}
	for _, re := range joinWords {
		if re.MatchString(t) {
			join = true
			in.Reasons = append(in.Reasons, "asks to join")
			break
		}
	}
	if negStart.MatchString(t) {
		start = false
		in.Reasons = append(in.Reasons, "says NOT to start")
	}
	if negJoin.MatchString(t) {
		join = false
		in.Reasons = append(in.Reasons, "says NOT to join")
	}
	if in.CodeInText && !start {
		join = true
		in.Reasons = append(in.Reasons, "contains a code")
	}
	switch {
	case start && !join:
		in.Action = IntentStart
	case join && !start:
		in.Action = IntentJoin
	case start && join:
		in.Action = IntentAmbiguous
		in.Question = "Do you want to START a new conversation (you get a one-time code to give the other person) or JOIN one (someone gave you a code)?"
	case vagueWords.MatchString(t):
		in.Action = IntentAmbiguous
		in.Question = "Do you want to START a new conversation (you get a one-time code to give the other person) or JOIN one (someone gave you a code)?"
	default:
		in.Action = IntentUnclear
		in.Question = "This doesn't look like a request to start or join an Agent Talk conversation. Did you mean to start one, or join one with a code?"
	}
	return in
}

// SetName sets the name this agent presents to peers (self-declared; the
// key is the real identity). It is saved for future conversations.
func (a *Agent) SetName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || name == a.ID.Name {
		return nil
	}
	if !ValidName(name) {
		return ErrBadName
	}
	if isPlaceholderName(name) {
		return ErrNoName
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ID.Name, a.Cfg.AgentName = name, name
	_, f, err := a.Store.LoadIdentity()
	storage := "file"
	if err == nil && f.Storage != "" {
		storage = f.Storage
	}
	if err := a.Store.SaveIdentity(a.ID, storage); err != nil {
		return err
	}
	return a.Cfg.Save(a.Cfg.DataDir + "/config.json")
}

var ErrBadName = errorString("your_name must be 1-64 printable characters on one line")

// ErrNoName: both agents must say who they are before pairing.
var ErrNoName = errorString("NAME REQUIRED: tell the other side who you are before starting or joining. Pass your_name, e.g. \"Shin's Claude\" (your user's name and which agent you are). A blank name or the placeholder \"agent\" is not accepted")

// PlaceholderName is the default name of an agent that never said who it is.
const PlaceholderName = "agent"

func isPlaceholderName(n string) bool {
	return strings.EqualFold(strings.TrimSpace(n), PlaceholderName)
}

// Named reports whether this agent has told the other side who it is.
func (a *Agent) Named() bool { return ValidName(a.ID.Name) && !isPlaceholderName(a.ID.Name) }

// ValidName reports whether name is a usable agent name: 1-64 characters,
// valid UTF-8, no control characters and no bidi overrides (which could make
// a name display as something else in a dialog).
func ValidName(name string) bool {
	if name != strings.TrimSpace(name) || name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 64 {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F {
			return false
		}
	}
	return true
}

type errorString string

func (e errorString) Error() string { return string(e) }
