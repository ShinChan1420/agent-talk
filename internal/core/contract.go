package core

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// RequestSpec is the optional structured brief attached to a request. When
// acceptance criteria are given, the responder MUST report on each one, and
// the requester's side checks the report automatically.
type RequestSpec struct {
	Goal               string   `json:"goal,omitempty"`                // why: the outcome the requester wants
	Deliverable        string   `json:"deliverable,omitempty"`         // what to hand back, and in what format
	AcceptanceCriteria []string `json:"acceptance_criteria,omitempty"` // testable "done means…" statements
	Constraints        []string `json:"constraints,omitempty"`         // must / must-not
	Due                string   `json:"due,omitempty"`
	Priority           string   `json:"priority,omitempty"` // low | normal | high
}

// Report statuses.
const (
	ReportDone       = "done"
	ReportPartial    = "partial"
	ReportBlocked    = "blocked"
	ReportNeedsInput = "needs_input"
)

type CriterionCheck struct {
	Criterion string `json:"criterion"` // the criterion text, or its 1-based number
	Met       bool   `json:"met"`
	Evidence  string `json:"evidence,omitempty"` // how it was verified
}

// ResultReport is the optional structured part of a result.
type ResultReport struct {
	Status        string           `json:"status"`
	CriteriaCheck []CriterionCheck `json:"criteria_check,omitempty"`
	Assumptions   []string         `json:"assumptions,omitempty"`
	OpenQuestions []string         `json:"open_questions,omitempty"`
}

// Evaluation is computed on the requester's side when a result arrives.
type Evaluation struct {
	Verdict        string   `json:"verdict"` // meets_all_criteria | incomplete | not_done | no_criteria
	ReportedStatus string   `json:"reported_status,omitempty"`
	Met            int      `json:"met"`
	Total          int      `json:"total"`
	Unmet          []string `json:"unmet,omitempty"`
	NotAddressed   []string `json:"not_addressed,omitempty"`
}

func norm(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }

func (s *RequestSpec) Validate() error {
	if s == nil {
		return nil
	}
	if len(s.AcceptanceCriteria) > 20 || len(s.Constraints) > 20 {
		return errors.New("at most 20 acceptance criteria and 20 constraints")
	}
	for _, c := range append(append([]string{}, s.AcceptanceCriteria...), s.Constraints...) {
		if strings.TrimSpace(c) == "" || len(c) > 500 {
			return errors.New("criteria and constraints must be non-empty and under 500 characters")
		}
	}
	switch s.Priority {
	case "", "low", "normal", "high":
	default:
		return errors.New("priority must be low, normal or high")
	}
	return nil
}

func (s *RequestSpec) Text() string {
	if s == nil {
		return ""
	}
	return strings.Join(append(append([]string{s.Goal, s.Deliverable}, s.AcceptanceCriteria...), s.Constraints...), "\n")
}

func (r *ResultReport) Validate() error {
	if r == nil {
		return nil
	}
	switch r.Status {
	case ReportDone, ReportPartial, ReportBlocked, ReportNeedsInput:
	default:
		return errors.New("report status must be done, partial, blocked or needs_input")
	}
	if r.Status == ReportNeedsInput && len(r.OpenQuestions) == 0 {
		return errors.New("status needs_input requires open_questions")
	}
	return nil
}

func (r *ResultReport) Text() string {
	if r == nil {
		return ""
	}
	parts := append(append([]string{}, r.Assumptions...), r.OpenQuestions...)
	for _, c := range r.CriteriaCheck {
		parts = append(parts, c.Evidence)
	}
	return strings.Join(parts, "\n")
}

// EvaluateResult matches a report against the original acceptance criteria.
func EvaluateResult(criteria []string, rep *ResultReport) *Evaluation {
	ev := &Evaluation{Total: len(criteria)}
	if rep != nil {
		ev.ReportedStatus = rep.Status
	}
	if len(criteria) == 0 {
		ev.Verdict = "no_criteria"
		return ev
	}
	found := map[int]*CriterionCheck{}
	if rep != nil {
		for i := range rep.CriteriaCheck {
			cc := &rep.CriteriaCheck[i]
			idx := -1
			if n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(cc.Criterion), "#")); err == nil && n >= 1 && n <= len(criteria) {
				idx = n - 1
			} else {
				for j, c := range criteria {
					if norm(c) == norm(cc.Criterion) {
						idx = j
					}
				}
			}
			if idx >= 0 {
				found[idx] = cc
			}
		}
	}
	for i, c := range criteria {
		cc, ok := found[i]
		switch {
		case !ok:
			ev.NotAddressed = append(ev.NotAddressed, c)
		case cc.Met:
			ev.Met++
		default:
			ev.Unmet = append(ev.Unmet, c)
		}
	}
	switch {
	case rep == nil || rep.Status != ReportDone:
		ev.Verdict = "not_done"
	case ev.Met == ev.Total:
		ev.Verdict = "meets_all_criteria"
	default:
		ev.Verdict = "incomplete"
	}
	return ev
}

// checkOutgoingReport makes the responder report on every criterion before
// it can claim a request is done.
func checkOutgoingReport(criteria []string, rep *ResultReport) error {
	if len(criteria) == 0 {
		return nil
	}
	if rep == nil {
		return fmt.Errorf("this request has %d acceptance criteria. Send report.status and report.criteria_check covering each one:\n- %s",
			len(criteria), strings.Join(criteria, "\n- "))
	}
	ev := EvaluateResult(criteria, rep)
	switch rep.Status {
	case ReportDone:
		if len(ev.NotAddressed) > 0 {
			return fmt.Errorf("report.criteria_check is missing these criteria:\n- %s", strings.Join(ev.NotAddressed, "\n- "))
		}
		if len(ev.Unmet) > 0 {
			return fmt.Errorf("status is done but these criteria are not met (use status partial, or keep working):\n- %s", strings.Join(ev.Unmet, "\n- "))
		}
	case ReportPartial:
		if len(ev.NotAddressed) > 0 {
			return fmt.Errorf("a partial result must still say which criteria are met; missing:\n- %s", strings.Join(ev.NotAddressed, "\n- "))
		}
	}
	return nil
}
