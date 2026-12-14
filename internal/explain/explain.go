// Package explain checks predicted or decoded OIDC claims against a trust
// policy and says, per job context, which claim fails and why. Rules: EXP and
// KEY rules in docs/rules.md.
package explain

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

// MaxWork bounds evaluated contexts × policy weight. It is checked before any
// evaluation, with overflow-safe arithmetic (EXP-003).
const MaxWork = 100000

// ErrTooMuchWork is returned when the inputs exceed MaxWork. It quotes no input.
var ErrTooMuchWork = fmt.Errorf("the workflows and policy would need more than %d condition checks; "+
	"pass fewer workflows or a smaller policy", MaxWork)

// MaxCompareSteps bounds the total comparison cost (iam.Policy.Cost) of one
// run, summed over all evaluated contexts, checked before any evaluation
// (EXP-003). Long patterns against long claim values cost len×len each.
const MaxCompareSteps = 50_000_000

// ErrTooCostly is returned, wrapped in a *CostError, when the comparison cost
// exceeds MaxCompareSteps. The budget fails closed: nothing is evaluated and
// the exit code is 2 (EXP-003).
var ErrTooCostly = errors.New("comparison budget exceeded")

// CostError says how far the run got before the comparison budget ran out.
// Its message holds counts only, never input.
type CostError struct {
	// Contexts is the number of contexts that would be evaluated, or 0 for
	// --claims. Fit is how many of them fit in the budget, in input order.
	Contexts, Fit int
}

func (e *CostError) Error() string {
	if e.Contexts == 0 {
		return fmt.Sprintf("comparing these decoded claims with the policy could take more than %s steps, "+
			"the comparison limit (EXP-003); shorten the longest policy values or claim values", thousands(MaxCompareSteps))
	}
	return fmt.Sprintf("comparing the policy with %s job contexts could take more than %s steps, the comparison "+
		"limit (EXP-003); only the first %s contexts fit. Pass fewer --workflow files, or split the run so each "+
		"covers fewer jobs, triggers, branches or environments; shortening the longest policy values also helps",
		thousands(e.Contexts), thousands(MaxCompareSteps), thousands(e.Fit))
}

// Is makes errors.Is(err, ErrTooCostly) true.
func (e *CostError) Is(target error) bool { return target == ErrTooCostly }

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Outcome of one context.
type Outcome struct {
	Context claims.Context `json:"context"`
	// Skipped says why the context was not evaluated (EXP-001); empty if it was.
	Skipped string      `json:"skipped,omitempty"`
	Result  *iam.Result `json:"result,omitempty"`
}

// Contexts evaluates each context against the policy.
func Contexts(p iam.Policy, ctxs []claims.Context) ([]Outcome, error) {
	n := 0
	out := make([]Outcome, len(ctxs))
	for i, c := range ctxs {
		out[i].Context = c
		out[i].Skipped = skipReason(c)
		if out[i].Skipped == "" {
			n++
		}
	}
	if w := p.Weight(); w > 0 && n > MaxWork/w {
		return nil, ErrTooMuchWork
	}
	steps, fit := 0, 0
	for i := range out {
		if out[i].Skipped != "" {
			continue
		}
		steps += p.Cost(contextRequest{out[i].Context}, MaxCompareSteps-steps)
		if steps > MaxCompareSteps {
			return nil, &CostError{Contexts: n, Fit: fit}
		}
		fit++
	}
	budget := iam.NewBudget(iam.DefaultGlobSteps) // one for the whole run
	for i := range out {
		if out[i].Skipped != "" {
			continue
		}
		r := iam.EvaluateWithBudget(p, contextRequest{out[i].Context}, budget)
		out[i].Result = &r
	}
	return out, nil
}

// skipReason implements EXP-001.
func skipReason(c claims.Context) string {
	switch {
	case c.IDToken == workflow.IDTokenNone:
		return "id-token is none, so the job cannot request an OIDC token"
	case !c.AWSStep && c.Uses == "" && !c.UsesInvalid:
		return "no aws-actions/configure-aws-credentials step"
	}
	return ""
}

// contextRequest maps predicted claims to condition keys (KEY-004).
type contextRequest struct{ c claims.Context }

func (r contextRequest) Key(name string) iam.KeyValue {
	claim := name
	switch name {
	case "aud", "oaud":
		// GitHub tokens have no azp claim, so AWS maps aud (and oaud) to the aud claim.
		claim = "aud"
	case "sub", "ref", "environment", "repository", "repository_id", "repository_owner_id", "workflow", "job_workflow_ref":
	default:
		return iam.KeyValue{Kind: iam.NotKnown, Claim: name, Rules: []string{"KEY-004"},
			Notes: []string{"oidcwhy does not predict the " + name + " claim from workflow files"}}
	}
	v, ok := r.c.Claims[claim]
	if !ok {
		return iam.KeyValue{Kind: iam.NotKnown, Claim: claim}
	}
	kv := iam.KeyValue{Claim: claim, Rules: v.Rules, Notes: v.Notes, Reason: v.Reason}
	switch v.Status {
	case claims.Predicted:
		kv.Kind, kv.Values = iam.Present, v.Values
	case claims.Ambiguous:
		kv.Kind, kv.Values = iam.Ambiguous, v.Values
	case claims.Absent:
		kv.Kind = iam.Absent
	default:
		kv.Kind = iam.NotKnown
	}
	return kv
}

// Claims evaluates decoded claims (never a token) against the policy, after
// the same cost check as Contexts.
func Claims(p iam.Policy, c input.Claims) (iam.Result, error) {
	req := claimsRequest{c}
	if p.Cost(req, MaxCompareSteps) > MaxCompareSteps {
		return iam.Result{}, &CostError{}
	}
	return iam.EvaluateWithBudget(p, req, iam.NewBudget(iam.DefaultGlobSteps)), nil
}

// claimsRequest maps decoded claims to condition keys (KEY-005).
type claimsRequest struct{ c input.Claims }

func (r claimsRequest) Key(name string) iam.KeyValue {
	claim := name
	switch name {
	case "aud":
		// AWS: "If no value is set for azp, the aud condition key maps to the aud claim."
		if _, ok := r.c["azp"]; ok {
			claim = "azp"
		}
	case "oaud":
		claim = "aud"
	}
	raw, ok := r.c[claim]
	if !ok {
		return iam.KeyValue{Kind: iam.Absent, Claim: claim, Rules: []string{"KEY-005"}}
	}
	kv := iam.KeyValue{Claim: claim, Rules: []string{"KEY-005"}}
	if iam.GitHubKeys[name].Multi {
		list, ok := raw.([]any)
		if !ok {
			kv.Kind, kv.Notes = iam.NotKnown, []string{claim + " is not a list"}
			return kv
		}
		for _, e := range list {
			s, ok := e.(string)
			if !ok {
				kv.Kind, kv.Values, kv.Notes = iam.NotKnown, nil, []string{claim + " has a value that is not a string"}
				return kv
			}
			kv.Values = append(kv.Values, s)
		}
		kv.Kind = iam.Present
		return kv
	}
	s, ok := raw.(string)
	if !ok {
		kv.Kind = iam.NotKnown
		if _, isList := raw.([]any); isList {
			kv.Notes = []string{claim + " is a list; how STS maps several values to this key is not documented"}
		} else {
			kv.Notes = []string{claim + " is not a string"}
		}
		return kv
	}
	kv.Kind, kv.Values = iam.Present, []string{s}
	return kv
}

// Summary counts outcomes.
type Summary struct {
	Allow, Deny, Unknown, Skipped int
	// BudgetExhausted counts results left UNKNOWN by the glob step budget.
	BudgetExhausted int
}

// Summarize counts outcomes.
func Summarize(outs []Outcome) Summary {
	var s Summary
	for _, o := range outs {
		switch {
		case o.Result == nil:
			s.Skipped++
		case o.Result.Verdict == iam.Allow:
			s.Allow++
		case o.Result.Verdict == iam.Deny:
			s.Deny++
		default:
			s.Unknown++
			if o.Result.BudgetExhausted {
				s.BudgetExhausted++
			}
		}
	}
	return s
}

var immutableSub = regexp.MustCompile(`^repo:([A-Za-z0-9_-]+)@[0-9]+/([A-Za-z0-9._-]+)@[0-9]+:`)

func legacyForm(s string) string { return immutableSub.ReplaceAllString(s, "repo:$1/$2:") }

// SubFormatHint explains a failed sub condition that would pass if the policy
// and the claim used the same sub format (legacy vs immutable, SUB rules).
// It returns "" when the formats are not the cause.
func SubFormatHint(p iam.Policy, c iam.CondResult) string {
	if c.Result != iam.False || c.Value.Claim != "sub" || len(c.Value.Values) == 0 {
		return ""
	}
	claim := c.Value.Values[0]
	var legacyVals []string
	policyImmutable := false
	for _, v := range c.Values {
		if immutableSub.MatchString(v) {
			policyImmutable = true
		}
		legacyVals = append(legacyVals, legacyForm(v))
	}
	claimImmutable := immutableSub.MatchString(claim)
	if claimImmutable == policyImmutable {
		return ""
	}
	if iam.Compare(p, c.Operator, legacyVals, legacyForm(claim)) != iam.True {
		return ""
	}
	if claimImmutable {
		return "the policy uses the legacy sub format but the claim uses the immutable format; otherwise the values match [EXP-004]"
	}
	return "the policy uses the immutable sub format but the claim uses the legacy format; otherwise the values match [EXP-004]"
}
