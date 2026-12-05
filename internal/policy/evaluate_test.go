package policy

import (
	"testing"

	"github.com/jobnestor/aigcp/internal/detect"
)

func testLoader(policies ...Policy) *Loader {
	l := &Loader{policies: policies}
	return l
}

func boolPtr(b bool) *bool { return &b }

func TestEvaluateDenyOnSecret(t *testing.T) {
	l := testLoader(Policy{
		ID: "block-secrets", Priority: 10, Enabled: boolPtr(true),
		Rules: []Rule{{
			ID: "no-secrets",
			Conditions: []Condition{{Field: "detection.type", Operator: "eq", Value: "secret"}},
			Action: ActionDeny,
		}},
	}, Policy{
		ID: "default", Priority: 100, Enabled: boolPtr(true),
		Rules: []Rule{{ID: "allow", Conditions: nil, Action: ActionAllow}},
	})

	result := l.Evaluate(EvalContext{
		Detections: []detect.Detection{{Type: detect.TypeSecret, Name: "aws_access_key"}},
	})
	if result.Decision != ActionDeny {
		t.Fatalf("expected deny, got %s", result.Decision)
	}
	if len(result.AppliedRules) == 0 {
		t.Fatal("expected applied rules")
	}
}

func TestEvaluateAllowWhenClean(t *testing.T) {
	l := testLoader(Policy{
		ID: "block-secrets", Priority: 10, Enabled: boolPtr(true),
		Rules: []Rule{{
			ID: "no-secrets",
			Conditions: []Condition{{Field: "detection.type", Operator: "eq", Value: "secret"}},
			Action: ActionDeny,
		}},
	}, Policy{
		ID: "default", Priority: 100, Enabled: boolPtr(true),
		Rules: []Rule{{ID: "allow", Action: ActionAllow}},
	})
	result := l.Evaluate(EvalContext{Content: "hello"})
	if result.Decision != ActionAllow {
		t.Fatalf("expected allow, got %s", result.Decision)
	}
}

func TestEvaluateRedactPII(t *testing.T) {
	l := testLoader(Policy{
		ID: "redact-pii", Priority: 20, Enabled: boolPtr(true),
		Rules: []Rule{{
			ID: "r",
			Conditions: []Condition{{Field: "detection.type", Operator: "eq", Value: "pii"}},
			Action: ActionRedact,
		}},
	})
	result := l.Evaluate(EvalContext{
		Detections: []detect.Detection{{Type: detect.TypePII, Name: "email"}},
	})
	if result.Decision != ActionRedact || !result.ShouldRedact {
		t.Fatalf("expected redact+ShouldRedact, got %s/%v", result.Decision, result.ShouldRedact)
	}
}

func TestPrecedenceDenyOverApproval(t *testing.T) {
	l := testLoader(
		Policy{ID: "p1", Priority: 10, Enabled: boolPtr(true), Rules: []Rule{
			{ID: "r1", Conditions: []Condition{{Field: "model", Operator: "eq", Value: "gpt-4"}}, Action: ActionRequireApproval},
		}},
		Policy{ID: "p2", Priority: 20, Enabled: boolPtr(true), Rules: []Rule{
			{ID: "r2", Conditions: []Condition{{Field: "detection.type", Operator: "eq", Value: "secret"}}, Action: ActionDeny},
		}},
	)
	result := l.Evaluate(EvalContext{
		Model:      "gpt-4",
		Detections: []detect.Detection{{Type: detect.TypeSecret, Name: "openai_key"}},
	})
	if result.Decision != ActionDeny {
		t.Fatalf("deny should win over require_approval, got %s", result.Decision)
	}
}

func TestDisabledPolicySkipped(t *testing.T) {
	l := testLoader(Policy{
		ID: "off", Priority: 1, Enabled: boolPtr(false),
		Rules: []Rule{{ID: "r", Action: ActionDeny}},
	}, Policy{
		ID: "on", Priority: 100, Enabled: boolPtr(true),
		Rules: []Rule{{ID: "r", Action: ActionAllow}},
	})
	result := l.Evaluate(EvalContext{})
	if result.Decision != ActionAllow {
		t.Fatalf("disabled policy should be skipped, got %s", result.Decision)
	}
}

func TestOperators(t *testing.T) {
	l := testLoader(Policy{
		ID: "p", Priority: 1, Enabled: boolPtr(true),
		Rules: []Rule{{
			ID: "r",
			Conditions: []Condition{
				{Field: "model", Operator: "in", Values: []string{"gpt-4", "gpt-3.5"}},
				{Field: "principal.type", Operator: "neq", Value: "user"},
				{Field: "endpoint", Operator: "contains", Value: "/chat"},
			},
			Action: ActionDeny,
		}},
	})
	result := l.Evaluate(EvalContext{
		Model:         "gpt-4",
		PrincipalType: "agent",
		Endpoint:      "/v1/chat/completions",
	})
	if result.Decision != ActionDeny {
		t.Fatalf("expected deny with in/neq/contains, got %s", result.Decision)
	}

	// neq should fail when principal.type == "user"
	result2 := l.Evaluate(EvalContext{
		Model:         "gpt-4",
		PrincipalType: "user",
		Endpoint:      "/v1/chat/completions",
	})
	if result2.Decision == ActionDeny {
		t.Fatal("neq should not match when value equals")
	}
}

func TestFirstMatchingRulePerPolicy(t *testing.T) {
	l := testLoader(Policy{
		ID: "p", Priority: 1, Enabled: boolPtr(true),
		Rules: []Rule{
			{ID: "deny-rule", Conditions: []Condition{{Field: "model", Operator: "exists"}}, Action: ActionDeny},
			{ID: "allow-rule", Action: ActionAllow},
		},
	})
	result := l.Evaluate(EvalContext{Model: "gpt-4"})
	if len(result.AppliedRules) != 1 || result.AppliedRules[0].RuleID != "deny-rule" {
		t.Fatalf("first matching rule should win, got %+v", result.AppliedRules)
	}
}
