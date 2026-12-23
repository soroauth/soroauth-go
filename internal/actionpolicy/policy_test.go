package actionpolicy

import "testing"

func TestParseAndApplyFailOnPolicy(t *testing.T) {
	tests := []struct {
		name             string
		failOn           string
		allowUnsigned    bool
		allowCannotCheck bool
		verdict          string
		wantFail         bool
		wantParseError   bool
	}{
		{name: "default any rejects invalid", failOn: "any", verdict: "invalid", wantFail: true},
		{name: "default any accepts verified", failOn: "any", verdict: "verified"},
		{name: "invalid selector rejects invalid", failOn: "invalid", verdict: "invalid", wantFail: true},
		{name: "invalid selector does not reject unsigned", failOn: "invalid", verdict: "unsigned"},
		{name: "unsigned selector rejects unsigned", failOn: "unsigned", verdict: "unsigned", wantFail: true},
		{name: "allow unsigned overrides selector", failOn: "unsigned", allowUnsigned: true, verdict: "unsigned"},
		{name: "cannot-check selector rejects custom account", failOn: "cannot-check", verdict: "cannot_check", wantFail: true},
		{name: "cannot-check remains closed under another selector", failOn: "invalid", verdict: "cannot_check", wantFail: true},
		{name: "explicit cannot-check allowance accepts it", failOn: "any", allowCannotCheck: true, verdict: "cannot_check"},
		{name: "unknown selector rejects unknown", failOn: "unknown", verdict: "unknown", wantFail: true},
		{name: "unknown remains closed under another selector", failOn: "invalid", verdict: "unknown", wantFail: true},
		{name: "verified selector rejects verified", failOn: "verified", verdict: "verified", wantFail: true},
		{name: "unrecognized verdict fails closed", failOn: "any", verdict: "future-verdict", wantFail: true},
		{name: "cannot-check alias is case insensitive", failOn: " CANNOT-CHECK ", verdict: "cannot_check", wantFail: true},
		{name: "empty condition is rejected", failOn: "invalid,,unsigned", wantParseError: true},
		{name: "unsupported condition is rejected", failOn: "typo", wantParseError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy, err := Parse(tt.failOn, tt.allowUnsigned, tt.allowCannotCheck)
			if (err != nil) != tt.wantParseError {
				t.Fatalf("Parse() error = %v, wantParseError %v", err, tt.wantParseError)
			}
			if err != nil {
				return
			}
			if got := policy.Fails(tt.verdict); got != tt.wantFail {
				t.Errorf("Fails(%q) = %v, want %v", tt.verdict, got, tt.wantFail)
			}
		})
	}
}
