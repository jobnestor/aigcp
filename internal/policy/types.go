// Package policy implements a deterministic, YAML-driven policy evaluation engine.
package policy

import (
	"github.com/jobnestor/aigcp/internal/detect"
)

// Action is the result a policy rule can produce.
type Action string

const (
	ActionAllow           Action = "allow"
	ActionDeny            Action = "deny"
	ActionRedact          Action = "redact"
	ActionRequireApproval Action = "require_approval"
)

// Policy is a named, prioritized set of rules.
type Policy struct {
	ID          string `yaml:"id"          json:"id"`
	Name        string `yaml:"name"        json:"name"`
	Description string `yaml:"description" json:"description,omitempty"`
	Priority    int    `yaml:"priority"    json:"priority"`
	Enabled     *bool  `yaml:"enabled"     json:"enabled"`
	Rules       []Rule `yaml:"rules"       json:"rules"`
}

// IsEnabled returns true if the policy is enabled (default true if nil).
func (p *Policy) IsEnabled() bool {
	if p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

// Rule is a single evaluation rule within a policy.
type Rule struct {
	ID         string      `yaml:"id"         json:"id"`
	Conditions []Condition `yaml:"conditions" json:"conditions"`
	Action     Action      `yaml:"action"     json:"action"`
}

// Condition specifies a matching criterion.
type Condition struct {
	Field    string   `yaml:"field"    json:"field"`    // e.g., principal.type, detection.type, model, tool_action
	Operator string   `yaml:"operator" json:"operator"` // eq, neq, in, not_in, contains, exists
	Value    string   `yaml:"value"    json:"value,omitempty"`
	Values   []string `yaml:"values"   json:"values,omitempty"`
}

// EvalContext provides all information needed for policy evaluation.
type EvalContext struct {
	PrincipalType string
	PrincipalID   string
	PrincipalName string
	Model         string
	Provider      string
	ToolAction    string
	Endpoint      string
	Detections    []detect.Detection
	Content       string // the raw content being evaluated
}

// EvaluationResult is the output of the policy engine.
type EvaluationResult struct {
	Decision     Action        `json:"decision"`
	AppliedRules []AppliedRule `json:"applied_rules"`
	ShouldRedact bool          `json:"should_redact"`
}

// AppliedRule records a single rule's contribution to the decision.
type AppliedRule struct {
	RuleID            string   `json:"rule_id"`
	PolicyID          string   `json:"policy_id"`
	Decision          Action   `json:"decision"`
	Reasons           []string `json:"reasons"`
	MatchedConditions []string `json:"matched_conditions"`
}
