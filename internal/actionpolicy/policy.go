// Package actionpolicy defines the fail-on policy shared by the CLI and the
// GitHub Action.
package actionpolicy

import (
	"fmt"
	"strings"
)

var supported = map[string]struct{}{
	"any":          {},
	"invalid":      {},
	"unsigned":     {},
	"cannot_check": {},
	"unknown":      {},
	"verified":     {},
}

var verdicts = map[string]struct{}{
	"invalid":      {},
	"unsigned":     {},
	"cannot_check": {},
	"unknown":      {},
	"verified":     {},
}

// Policy selects the verifier findings that make a check fail.
type Policy struct {
	failOn           map[string]struct{}
	allowUnsigned    bool
	allowCannotCheck bool
}

// Parse validates a comma-separated fail-on list and returns its policy.
func Parse(failOn string, allowUnsigned, allowCannotCheck bool) (Policy, error) {
	if strings.TrimSpace(failOn) == "" {
		failOn = "any"
	}

	conditions := strings.Split(failOn, ",")
	selected := make(map[string]struct{}, len(conditions))
	for _, condition := range conditions {
		condition = strings.ToLower(strings.TrimSpace(condition))
		if condition == "cannot-check" {
			condition = "cannot_check"
		}
		if _, ok := supported[condition]; !ok {
			return Policy{}, fmt.Errorf("unknown fail-on condition %q", condition)
		}
		selected[condition] = struct{}{}
	}
	if len(selected) == 0 {
		return Policy{}, fmt.Errorf("fail-on must name at least one condition")
	}

	return Policy{
		failOn:           selected,
		allowUnsigned:    allowUnsigned,
		allowCannotCheck: allowCannotCheck,
	}, nil
}

// Fails reports whether a recognized verifier verdict must fail the check.
// Unknown verdicts always fail because the caller cannot make a safe decision.
func (p Policy) Fails(verdict string) bool {
	if _, ok := verdicts[verdict]; !ok {
		return true
	}
	if verdict == "unknown" {
		return true
	}
	if verdict == "cannot_check" {
		return !p.allowCannotCheck
	}
	if verdict == "unsigned" && p.allowUnsigned {
		return false
	}
	if _, ok := p.failOn["any"]; ok {
		return verdict != "verified"
	}
	_, ok := p.failOn[verdict]
	return ok
}
