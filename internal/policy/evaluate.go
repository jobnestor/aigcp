package policy

import (
	"fmt"
	"strings"
)

// Evaluate runs all enabled policies against the given context and returns
// the combined decision. Lower priority = evaluated first.
// Decision precedence: deny > require_approval > redact > allow.
func (l *Loader) Evaluate(ctx EvalContext) *EvaluationResult {
	l.mu.RLock()
	policies := make([]Policy, len(l.policies))
	copy(policies, l.policies)
	l.mu.RUnlock()

	result := &EvaluationResult{
		Decision:     ActionAllow,
		AppliedRules: []AppliedRule{},
	}

	severity := map[Action]int{
		ActionDeny:            4,
		ActionRequireApproval: 3,
		ActionRedact:          2,
		ActionAllow:           1,
	}

	for _, p := range policies {
		if !p.IsEnabled() {
			continue
		}
		for _, rule := range p.Rules {
			matched, reasons, matchedConds := evalRule(rule, ctx)
			if !matched {
				continue
			}
			result.AppliedRules = append(result.AppliedRules, AppliedRule{
				RuleID:            rule.ID,
				PolicyID:          p.ID,
				Decision:          rule.Action,
				Reasons:           reasons,
				MatchedConditions: matchedConds,
			})
			if severity[rule.Action] > severity[result.Decision] {
				result.Decision = rule.Action
			}
			if rule.Action == ActionRedact {
				result.ShouldRedact = true
			}
			break // first matching rule per policy wins
		}
	}

	return result
}

func evalRule(rule Rule, ctx EvalContext) (bool, []string, []string) {
	if len(rule.Conditions) == 0 {
		return true, []string{"no conditions (always matches)"}, nil
	}
	matchedConds := []string{}
	for _, cond := range rule.Conditions {
		ok, desc := evalCondition(cond, ctx)
		if !ok {
			return false, nil, nil
		}
		matchedConds = append(matchedConds, desc)
	}
	return true, []string{fmt.Sprintf("all %d conditions matched", len(rule.Conditions))}, matchedConds
}

func evalCondition(cond Condition, ctx EvalContext) (bool, string) {
	// Detection fields need special handling — check across all detections.
	if cond.Field == "detection.type" || cond.Field == "detection.name" {
		return evalDetectionCondition(cond, ctx)
	}

	fv := fieldValue(cond.Field, ctx)
	desc := fmt.Sprintf("%s %s %q (got %q)", cond.Field, cond.Operator, cond.Value, fv)

	switch cond.Operator {
	case "eq":
		return fv == cond.Value, desc
	case "neq":
		return fv != cond.Value, desc
	case "in":
		for _, v := range cond.Values {
			if fv == v {
				return true, desc
			}
		}
		return false, desc
	case "not_in":
		for _, v := range cond.Values {
			if fv == v {
				return false, desc
			}
		}
		return true, desc
	case "contains":
		return strings.Contains(fv, cond.Value), desc
	case "exists":
		return fv != "", desc
	default:
		return false, fmt.Sprintf("unknown operator %q", cond.Operator)
	}
}

// evalDetectionCondition checks detection fields across all detections.
func evalDetectionCondition(cond Condition, ctx EvalContext) (bool, string) {
	match := func(dVal string) bool {
		switch cond.Operator {
		case "eq":
			return dVal == cond.Value
		case "neq":
			return dVal != cond.Value
		case "in":
			for _, v := range cond.Values {
				if dVal == v {
					return true
				}
			}
			return false
		case "not_in":
			for _, v := range cond.Values {
				if dVal == v {
					return false
				}
			}
			return true
		case "exists":
			return dVal != ""
		}
		return false
	}

	for _, d := range ctx.Detections {
		var dv string
		if cond.Field == "detection.type" {
			dv = string(d.Type)
		} else {
			dv = d.Name
		}
		if match(dv) {
			return true, fmt.Sprintf("%s %s %q matched detection %s=%q", cond.Field, cond.Operator, cond.Value, cond.Field, dv)
		}
	}
	return false, fmt.Sprintf("%s %s %q — no matching detection", cond.Field, cond.Operator, cond.Value)
}

func fieldValue(field string, ctx EvalContext) string {
	switch field {
	case "principal.type":
		return ctx.PrincipalType
	case "principal.id":
		return ctx.PrincipalID
	case "principal.name":
		return ctx.PrincipalName
	case "model":
		return ctx.Model
	case "provider":
		return ctx.Provider
	case "tool_action":
		return ctx.ToolAction
	case "endpoint":
		return ctx.Endpoint
	case "content":
		return ctx.Content
	default:
		return ""
	}
}
