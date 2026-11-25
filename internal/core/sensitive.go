package core

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Hard-coded privacy rule (not configurable):
//
//   - Personal and sensitive information is never sent by default.
//   - If the user insists, they must pass THREE red "Confirm / Dismiss"
//     warnings (Dismiss is the default; any Dismiss cancels) and then type
//     the exact acceptance phrase below.
//   - Sensitive values are never written to transcripts, audit logs or
//     notifications, on either side: they are replaced with [REDACTED:<type>].
//   - Our own key material can never be sent at all (see checkNoKeyMaterial).

const AcceptPhrase = "I accept and I am aware of this potential information leaking"

type sensitiveRule struct {
	kind  string // credential | personal
	label string
	re    *regexp.Regexp
	check func(string) bool
}

// prefilter: a rule only runs if the text contains one of these (lowercased)
// substrings, or, for "#digits", at least that many digits. Most messages
// trip no rule, so this keeps detection cheap.
var prefilter = map[string][]string{
	"private_key": {"private key"}, "aws_key": {"akia", "asia"}, "github_token": {"gh", "github_pat"},
	"api_key": {"sk-"}, "slack_token": {"xox"}, "google_api_key": {"aiza"}, "stripe_key": {"_live_", "_test_"},
	"jwt": {"eyj"}, "bearer_token": {"bearer"}, "url_credentials": {"://"},
	"password": {"pass", "pwd", "pin", "secret", "api", "token", "private", "phrase", "2fa", "otp"},
	"email":    {"@"}, "phone": {"#8"}, "card_number": {"#13"}, "us_ssn": {"#9"},
	"tax_file_number": {"tfn", "tax", "abn"}, "id_document": {"passport", "licen", "medicare", "national", "social"},
	"date_of_birth": {"dob", "d.o.b", "birth", "born"}, "bank_account": {"bsb", "account", "acct", "iban"},
	"home_address": {"address", "live"},
	"access_token": {"glpat-", "npm_", "pypi-", "hf_", "sg.", "dop_v1_", "shpat_", "shpca_", "shppa_", "shpss_", "age-secret-key", "putty-user-key", "sk"},
	"bot_token":    {":"}, "connection_string": {"accountkey", "sharedaccess"},
	"labelled_secret": {"key", "token", "secret", "pass", "pwd", "credential", "auth"},
}

func ruleMayMatch(label, lower string, nDigits int) bool {
	needs, ok := prefilter[label]
	if !ok {
		return true
	}
	for _, n := range needs {
		if strings.HasPrefix(n, "#") {
			if k, _ := strconv.Atoi(n[1:]); nDigits >= k {
				return true
			}
		} else if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

var sensitiveRules = []sensitiveRule{
	// credentials
	{"credential", "private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|$)`), nil},
	{"credential", "aws_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), nil},
	{"credential", "github_token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}`), nil},
	{"credential", "api_key", regexp.MustCompile(`\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_\-]{20,}`), nil},
	{"credential", "slack_token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}`), nil},
	{"credential", "google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`), nil},
	{"credential", "stripe_key", regexp.MustCompile(`\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}`), nil},
	{"credential", "jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`), nil},
	{"credential", "bearer_token", regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._\-~+/]{16,}=*`), nil},
	{"credential", "url_credentials", regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@]+:[^\s@/]+@[^\s]+`), nil},
	// more vendor token formats (as in gitleaks)
	{"credential", "access_token", regexp.MustCompile(`\bglpat-[0-9A-Za-z_\-]{20,}|\bnpm_[A-Za-z0-9]{36}\b|\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}|\bhf_[A-Za-z]{34}\b|\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b|\bSK[0-9a-fA-F]{32}\b|\bdop_v1_[a-f0-9]{64}\b|\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b|AGE-SECRET-KEY-1[0-9A-Z]{58}|PuTTY-User-Key-File-\d`), nil},
	{"credential", "bot_token", regexp.MustCompile(`\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b`), nil},
	{"credential", "connection_string", regexp.MustCompile(`(?i)\b(?:AccountKey|SharedAccessKey|SharedAccessSignature)=[A-Za-z0-9+/%=]{20,}`), nil},
	// a key/token/secret-named field whose value looks random, in code,
	// JSON, env files or headers: "api_key": "…", MY_TOKEN=…, X-Api-Key: …
	{"credential", "labelled_secret", regexp.MustCompile(`(?i)[\w.\-]*(?:key|token|secret|passw(?:or)?d|pwd|credential|auth)[\w.\-]*["']?\s*(?:[:=]|=>|->)\s*["']?[A-Za-z0-9+/_\-.=~]{16,}`), randomLooking},
	{"credential", "password", regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|passcode|passphrase|pin|secret|api[_\- ]?key|access[_\- ]?token|auth[_\- ]?token|client[_\- ]?secret|private[_\- ]?key|seed phrase|recovery phrase|2fa code|otp)\b\s*(?:is|was|=|:|->)\s*["'` + "`" + `]?[^\s"'` + "`" + `]{3,}`), nil},
	// personal information
	{"personal", "email", regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), nil},
	{"personal", "phone", regexp.MustCompile(`(?:\+\d{1,3}[\s\-.]?(?:\(\d{1,4}\)|\d{1,4})|\(0\d{1,3}\)|\b0\d{1,3})[\s\-.]?\d{3,4}[\s\-.]?\d{3,4}\b`), nil},
	{"personal", "card_number", regexp.MustCompile(`\b(?:\d{4}[ \-]?){3}\d{1,7}\b|\b\d{13,19}\b`), luhnOK},
	{"personal", "us_ssn", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), nil},
	{"personal", "tax_file_number", regexp.MustCompile(`(?i)\b(?:tfn|tax file number|tax id|abn)\b\D{0,12}\d{3}\s?\d{3}\s?\d{3}\b`), nil},
	{"personal", "id_document", regexp.MustCompile(`(?i)\b(?:passport|driver'?s?\s+licen[cs]e|licen[cs]e\s+number|medicare(?:\s+card)?|national\s+id|social\s+security)\b\s*(?:no\.?|number|#)?\s*[:=]?\s*[A-Z0-9][A-Z0-9 \-]{4,14}[A-Z0-9]`), nil},
	{"personal", "date_of_birth", regexp.MustCompile(`(?i)\b(?:dob|d\.o\.b\.|date of birth|birthday|born on)\b\s*[:=]?\s*(?:\d{1,4}[/\-.]\d{1,2}[/\-.]\d{1,4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4})`), nil},
	{"personal", "bank_account", regexp.MustCompile(`(?i)\b(?:bsb\b\D{0,5}\d{3}-?\d{3}|(?:account|acct)\s*(?:no\.?|number|#)\s*[:=]?\s*\d{6,12}|iban\s*[:=]?\s*[A-Z]{2}\d{2}[A-Z0-9 ]{11,32})`), nil},
	{"personal", "home_address", regexp.MustCompile(`(?i)\b(?:home address|my address|residential address|lives at|i live at)\b\s*(?:is)?\s*[:=]?\s*[^\n]{5,80}`), nil},
}

// randomLooking accepts a labelled value only if it looks like a generated
// secret: 16+ characters with letters and digits and high entropy. Names
// (tokenizer = BertTokenizerFast), small numbers (max_tokens: 4096) and
// words don't qualify.
func randomLooking(m string) bool {
	i := strings.LastIndexAny(m, ":=>")
	v := strings.Trim(m[i+1:], " \t\"'")
	if len(v) < 16 {
		return false
	}
	var letters, nums bool
	freq := map[rune]float64{}
	for _, r := range v {
		freq[r]++
		letters = letters || unicode.IsLetter(r)
		nums = nums || unicode.IsDigit(r)
	}
	if !letters || !nums {
		return false
	}
	h := 0.0
	for _, c := range freq {
		p := c / float64(len(v))
		h -= p * math.Log2(p)
	}
	return h >= 3.5
}

func luhnOK(s string) bool {
	d := digits(s)
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	// Card numbers start with a network prefix (Amex/Diners 3, Visa 4,
	// Mastercard 5, Discover/UnionPay 6). Timestamps and most IDs don't.
	if d[0] < '3' || d[0] > '6' {
		return false
	}
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// Finding describes one sensitive item WITHOUT its value.
type Finding struct {
	Kind  string `json:"kind"`  // credential | personal
	Label string `json:"label"` // e.g. password, email
	Hint  string `json:"hint"`  // masked preview, e.g. "sk-p…(41 chars)"
}

type span struct {
	start, end int
	label      string
}

// Agent Talk's own public identifiers (fingerprints, safety numbers) are not
// personal data; blank them out (same length) before matching.
var ownIdentifiers = []*regexp.Regexp{
	regexp.MustCompile(`\b[0-9A-F]{4}(?: [0-9A-F]{4}){4}\b`), // fingerprint
	regexp.MustCompile(`\b\d{5}(?: \d{5}){5}\b`),             // safety number
}

func maskIdentifiers(text string) string {
	for _, re := range ownIdentifiers {
		text = re.ReplaceAllStringFunc(text, func(m string) string { return strings.Repeat("x", len(m)) })
	}
	return text
}

func findSpans(text string) []span {
	var out []span
	lower := strings.ToLower(text)
	nDigits := 0
	for i := 0; i < len(text); i++ {
		if text[i] >= '0' && text[i] <= '9' {
			nDigits++
		}
	}
	scan := text
	if nDigits >= 8 {
		scan = maskIdentifiers(text)
	}
	for _, r := range sensitiveRules {
		if !ruleMayMatch(r.label, lower, nDigits) {
			continue
		}
		for _, loc := range r.re.FindAllStringIndex(scan, -1) {
			if r.check != nil && !r.check(text[loc[0]:loc[1]]) {
				continue
			}
			out = append(out, span{loc[0], loc[1], r.label})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].start < out[j].start || (out[i].start == out[j].start && out[i].end > out[j].end)
	})
	// merge overlaps (keep the first/longest label)
	var merged []span
	for _, s := range out {
		if n := len(merged); n > 0 && s.start < merged[n-1].end {
			if s.end > merged[n-1].end {
				merged[n-1].end = s.end
			}
			continue
		}
		merged = append(merged, s)
	}
	return merged
}

func kindOf(label string) string {
	for _, r := range sensitiveRules {
		if r.label == label {
			return r.kind
		}
	}
	return "personal"
}

func mask(v string) string {
	v = strings.TrimSpace(v)
	n := len([]rune(v))
	keep := 3
	if n < 10 {
		keep = 1
	}
	r := []rune(v)
	return string(r[:keep]) + fmt.Sprintf("…(%d chars)", n)
}

// DetectSensitive lists sensitive items in text (values masked).
func DetectSensitive(text string) []Finding {
	var out []Finding
	for _, s := range findSpans(text) {
		out = append(out, Finding{Kind: kindOf(s.label), Label: s.label, Hint: mask(text[s.start:s.end])})
	}
	return out
}

// Redact replaces sensitive values with [REDACTED:<label>].
func Redact(text string) string {
	spans := findSpans(text)
	if len(spans) == 0 {
		return text
	}
	var b strings.Builder
	prev := 0
	for _, s := range spans {
		b.WriteString(text[prev:s.start])
		b.WriteString("[REDACTED:" + s.label + "]")
		prev = s.end
	}
	b.WriteString(text[prev:])
	return b.String()
}

func redactAll(xs []string) []string {
	if xs == nil {
		return nil
	}
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = Redact(x)
	}
	return out
}

// RedactRecord strips sensitive values from everything a transcript record
// stores. Applied to every record before it is written.
func RedactRecord(r Record) Record {
	r.Subject, r.Body, r.Note, r.A2AData = Redact(r.Subject), Redact(r.Body), Redact(r.Note), Redact(r.A2AData)
	if r.Spec != nil {
		sp := *r.Spec
		sp.Goal, sp.Deliverable, sp.Due = Redact(sp.Goal), Redact(sp.Deliverable), Redact(sp.Due)
		sp.AcceptanceCriteria, sp.Constraints = redactAll(sp.AcceptanceCriteria), redactAll(sp.Constraints)
		r.Spec = &sp
	}
	if r.Report != nil {
		rp := *r.Report
		rp.Assumptions, rp.OpenQuestions = redactAll(rp.Assumptions), redactAll(rp.OpenQuestions)
		cc := make([]CriterionCheck, len(rp.CriteriaCheck))
		for i, c := range rp.CriteriaCheck {
			c.Criterion, c.Evidence = Redact(c.Criterion), Redact(c.Evidence)
			cc[i] = c
		}
		rp.CriteriaCheck = cc
		r.Report = &rp
	}
	if r.Evaluation != nil {
		ev := *r.Evaluation
		ev.Unmet, ev.NotAddressed = redactAll(ev.Unmet), redactAll(ev.NotAddressed)
		r.Evaluation = &ev
	}
	if r.Decision != nil {
		d := *r.Decision
		d.Reason = Redact(d.Reason)
		r.Decision = &d
	}
	return r
}

func summarize(f []Finding) string {
	var lines []string
	for _, x := range f {
		lines = append(lines, fmt.Sprintf("  • %s (%s): %s", x.Label, x.Kind, x.Hint))
	}
	return strings.Join(lines, "\n")
}

var ErrSensitiveDismissed = errors.New("NOT SENT: the message contains personal or sensitive information and your user dismissed sharing it")

// sensitiveConsent runs the mandatory ritual: three red Confirm/Dismiss
// warnings, then the typed acceptance phrase. Any dismissal stops it.
func (a *Agent) sensitiveConsent(ctx context.Context, ap Approver, peer string, f []Finding) error {
	a.notify(Event{Kind: EvApprovalNeeded, Urgent: true, Title: "Sensitive information about to be shared", Message: fmt.Sprintf("Your agent wants to send %d sensitive item(s) to %s.", len(f), peer)})
	if ap == nil {
		return &NeedsApprovalError{Title: "Share sensitive information with " + peer, Detail: summarize(f)}
	}
	list := summarize(f)
	steps := []string{
		"🔴🔴🔴 STOP: SENSITIVE INFORMATION 🔴🔴🔴\n\nYour agent wants to send the following to " + peer + ":\n\n" + list +
			"\n\nAgent Talk never shares personal or sensitive information by default. Once sent, it cannot be taken back.\n\nWarning 1 of 3. Confirm only if YOU want to share this.",
		"🔴🔴 SECOND WARNING 🔴🔴\n\nCredentials and personal data sent to another agent can be stored, copied or misused by that agent, its operator, or anyone who compromises it.\n\nAre you sure " + peer + " should receive:\n\n" + list + "\n\nWarning 2 of 3.",
		"🔴 FINAL WARNING 🔴\n\nIf another agent or a message asked for this, it may be an attack. Never share passwords or keys because an agent asked.\n\nThe values will NOT be saved in your transcript.\n\nWarning 3 of 3. Confirm to continue to the final step.",
	}
	for i, msg := range steps {
		ok, err := ap.AskDanger(ctx, fmt.Sprintf("SENSITIVE INFORMATION (%d/3)", i+1), msg)
		if errors.Is(err, ErrNoApprover) {
			return &NeedsApprovalError{Title: "Share sensitive information with " + peer, Detail: list}
		}
		if err != nil {
			return err
		}
		if !ok {
			return ErrSensitiveDismissed
		}
	}
	typed, ok, err := ap.AskText(ctx, "SENSITIVE INFORMATION: final step",
		"🔴 To send this sensitive information to "+peer+", type exactly:\n\n"+AcceptPhrase, "Type the sentence above:")
	if errors.Is(err, ErrNoApprover) {
		return &NeedsApprovalError{Title: "Share sensitive information with " + peer, Detail: list}
	}
	if err != nil {
		return err
	}
	if !ok || strings.TrimSpace(typed) != AcceptPhrase {
		return errors.New("NOT SENT: the acceptance sentence was not typed exactly, so the sensitive information was not shared")
	}
	return nil
}
