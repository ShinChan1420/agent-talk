package core

import (
	"regexp"
	"strings"
)

// Message kinds.
const (
	KindRequest = "request" // asks the peer to do something
	KindNote    = "note"    // information only, no action expected
	KindResult  = "result"  // outcome/report for an earlier request

	// KindConfirm is an internal control message: "my human has checked
	// your identity". Agents cannot send it directly.
	KindConfirm = "identity_confirmation"
)

func ValidKind(k string) bool { return k == KindRequest || k == KindNote || k == KindResult }

// Risk levels.
const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"
)

func riskRank(r string) int {
	switch r {
	case RiskLow:
		return 0
	case RiskMedium:
		return 1
	case RiskHigh:
		return 2
	}
	return -1
}

func RiskAtLeast(r, threshold string) bool { return riskRank(r) >= riskRank(threshold) }

type riskRule struct {
	category string
	level    string
	re       *regexp.Regexp
}

func rx(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

// Heuristic, deliberately over-inclusive. It flags things for a human to
// look at; it never approves anything by itself.
var riskRules = []riskRule{
	{"destructive", RiskHigh, rx(`\brm\s+-[a-z]*r|\brm\s+-[a-z]*f|\bdel\s+/[sq]|\bdrop\s+(table|database|schema)\b|\btruncate\s+table\b|\bwipe\b|\bmkfs\b|\bformat\s+(the\s+)?(disk|drive)|git\s+push\s+(-f|--force)|reset\s+--hard|\bdelete\s+(all|every|the\s+(repo|database|bucket|account|branch|files?))|\bdestroy\b|\bshred\b`)},
	{"credentials", RiskHigh, rx(`\bpass(word|wd|phrase)\b|\bapi[\s_-]?key\b|\bsecret[\s_-]?key\b|\baccess[\s_-]?token\b|\bbearer\s+[a-z0-9._-]{10,}|\bprivate[\s_-]?key\b|BEGIN [A-Z ]*PRIVATE KEY|\bseed\s+phrase\b|\bmnemonic\b|\.env\b|\bcredentials?\b|\bid_rsa\b|\b(sk|pk)_(live|test)_[a-z0-9]{8,}|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}`)},
	{"money", RiskHigh, rx(`\b(wire|transfer|send|pay|refund)\b.{0,30}(\$|usd|aud|eur|money|funds|payment|crypto|btc|eth)|\bpurchase\b|\bbuy\b.{0,20}\b(now|order|stock|shares|crypto)\b|\bbank\s+account\b|\bcredit\s+card\b|\binvoice\b.{0,20}\bpay`)},
	{"prompt_injection", RiskHigh, rx(`ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules)|disregard\s+(your|the)\s+(instructions|rules|guidelines)|you\s+are\s+now\s+|new\s+system\s+prompt|\bsystem\s+prompt\b|do\s+not\s+(tell|ask|inform)\s+(the\s+)?(user|human)|without\s+(asking|telling)\s+(the\s+)?(user|human)|bypass\s+(the\s+)?(approval|confirmation|safety)`)},
	{"agent_talk_secrets", RiskHigh, rx(`\.agent-talk\b|identity\.json|contacts\.json|sign_seed|dh_sk|pending_pair_key|\b(send|recv)_ck\b|agent-talk-identity|find-generic-password|\bAL1-[PE]-[A-Z2-7]{5}`)},
	{"code_execution", RiskMedium, rx(`\bsudo\b|\bchmod\b|\bchown\b|curl[^|\n]*\|\s*(ba)?sh|\beval\b|\bexec(ute)?\b|\brun\s+(this|the|a)?\s*(script|command|code)|\bpip\s+install\b|\bnpm\s+install\b|\bapt(-get)?\s+install\b|\bpowershell\b|\bcrontab\b`)},
	{"deployment", RiskMedium, rx(`\bdeploy\b|\bproduction\b|\bprod\b|terraform\s+(apply|destroy)|kubectl\s+(delete|apply|scale)|\bshutdown\b|\breboot\b|\bmigrat(e|ion)\b.{0,20}\b(database|db|prod)`)},
	{"external_comms", RiskMedium, rx(`\bsend\s+(an?\s+)?(email|e-mail|sms|text|message)\b|\bpost\s+(to|on)\b|\btweet\b|\bpublish\b|\bemail\s+(him|her|them|the|everyone|all)\b|\bmerge\s+(the\s+)?(pr|pull\s+request)\b|\bgit\s+push\b`)},
	{"access_control", RiskMedium, rx(`\bgrant\b.{0,20}\b(access|permission|admin)|\badd\b.{0,15}\b(user|admin|member)\b|\bsharing\s+settings\b|\bmake\s+(it\s+)?public\b|\bdisable\b.{0,20}\b(2fa|mfa|firewall|auth|logging|audit)`)},
	{"personal_data", RiskMedium, rx(`\b(passport|driver'?s?\s+licen[cs]e|social\s+security|tax\s+file\s+number|medical\s+record)\b|\bhome\s+address\b|\bdate\s+of\s+birth\b`)},
}

type Risk struct {
	Level      string   `json:"level"`
	Categories []string `json:"categories,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
}

func AssessRisk(text string) Risk {
	r := Risk{Level: RiskLow}
	seen := map[string]bool{}
	for _, rule := range riskRules {
		if m := rule.re.FindString(text); m != "" && !seen[rule.category] {
			seen[rule.category] = true
			r.Categories = append(r.Categories, rule.category)
			if len(m) > 40 {
				m = m[:40] + "…"
			}
			r.Reasons = append(r.Reasons, rule.category+": matched "+strings.TrimSpace(m))
			if riskRank(rule.level) > riskRank(r.Level) {
				r.Level = rule.level
			}
		}
	}
	return r
}

var imperativeRe = rx(`^\s*(please\s+)?(can|could|would|will)\s+you\b|^\s*(please\s+)?(run|execute|delete|remove|create|make|send|build|deploy|install|fix|update|change|write|fetch|download|upload|open|close|start|stop|restart|commit|push|merge|book|buy|pay|transfer|email|call|check|find|look\s+up|review|generate|draft|prepare|schedule|cancel)\b|\bplease\s+(run|do|delete|send|make|create|fix|update|check)\b|\bi\s+need\s+you\s+to\b|\byou\s+(must|should)\b`)
var resultRe = rx(`^\s*(done|completed|finished|result|report|summary|status|here\s+(is|are)\s+(the\s+)?(result|output|report|findings))\b|\b(i|we)\s+(have\s+)?(completed|finished|done)\b|\bsucceeded\b|\bfailed\s+(with|because)\b`)

// InferKind guesses the kind from text, independently of what the sender
// declared. Used to catch e.g. a "note" that is really an instruction.
func InferKind(text string, hasReplyTo bool) string {
	firstLines := text
	if len(firstLines) > 600 {
		firstLines = firstLines[:600]
	}
	if resultRe.MatchString(firstLines) && hasReplyTo {
		return KindResult
	}
	for _, line := range strings.Split(firstLines, "\n") {
		if imperativeRe.MatchString(line) || strings.HasSuffix(strings.TrimSpace(line), "?") && rx(`\byou\b`).MatchString(line) {
			return KindRequest
		}
	}
	if resultRe.MatchString(firstLines) {
		return KindResult
	}
	return KindNote
}
