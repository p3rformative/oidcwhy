package lint

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

// Session tag rules (lint --session-tags). Sources: docs/rules.md, "Session
// tags". The behavior of aws-actions/configure-aws-credentials is the one of
// its v6.3.2 README and source.
const (
	RuleTagSession = "TAG-001"
	RuleTagLimits  = "TAG-002"
)

// Limits used by TAG-002.
const (
	// MaxSessionTags is the STS limit, which configure-aws-credentials also
	// checks before calling STS.
	MaxSessionTags = 50
	// minActionTags is how many tags configure-aws-credentials v6.3.2 always
	// adds: GitHub, plus Repository, Workflow, Action, Actor and Commit, whose
	// variables it requires. Branch and the droppable tags depend on
	// variables that may be unset, so they are not counted.
	minActionTags      = 6
	MaxTagKeyLen       = 128
	MaxTagValueLen     = 256
	MaxSessionPolicy   = 2048
	MaxManagedPolicies = 10
)

type tagState int

const (
	noTags tagState = iota
	sendsTags
	maySendTags
)

func isCAC(st workflow.Step) bool {
	return strings.HasPrefix(strings.ToLower(st.Uses), "aws-actions/configure-aws-credentials@")
}

// set reports whether an input is provided: a non-empty value after trimming
// (the action reads inputs with core.getInput, which trims), or a value that
// is not a string. An expression counts as provided (Design).
func set(st workflow.Step, k string) bool {
	if v, ok := st.With[k]; ok {
		return strings.TrimSpace(v) != ""
	}
	return st.WithNonString[k]
}

// boolInput reads a boolean input the way the action's getBooleanInput does:
// true|True|TRUE, false|False|FALSE, and empty as false. known is false for an
// expression or any other value.
func boolInput(st workflow.Step, k string) (val, known bool) {
	if b, ok := st.WithBool[k]; ok {
		return b, true
	}
	if st.WithNonString[k] {
		return false, false
	}
	switch strings.TrimSpace(st.With[k]) {
	case "", "false", "False", "FALSE":
		return false, true
	case "true", "True", "TRUE":
		return true, true
	}
	return false, false
}

// literal returns the trimmed value of a string input that has no
// expression.
func literal(st workflow.Step, k string) (string, bool) {
	v, ok := st.With[k]
	if !ok || strings.Contains(v, "${{") {
		return "", false
	}
	return strings.TrimSpace(v), true
}

// sessionTags implements the path part of TAG-001: whether the step's role
// assumption carries session tags, and why.
func sessionTags(st workflow.Step, idt workflow.IDToken) (tagState, string) {
	if !set(st, "role-to-assume") {
		return noTags, ""
	}
	if set(st, "force-skip-oidc") {
		if v, known := boolInput(st, "force-skip-oidc"); !known || v {
			return maySendTags, "force-skip-oidc is set, and oidcwhy does not model it"
		}
	}
	var state tagState
	var why string
	chain, chainKnown := boolInput(st, "role-chaining")
	switch {
	case set(st, "web-identity-token-file"):
		return noTags, ""
	case set(st, "aws-access-key-id"):
		state, why = sendsTags, "the step assumes the role with sts:AssumeRole and the access key it is given"
	case chainKnown && chain:
		state, why = sendsTags, "role-chaining is true: the step assumes the role with sts:AssumeRole and the credentials already in the job"
	case idt == workflow.IDTokenNone:
		state, why = sendsTags, "the job has id-token: none, so the step cannot use OIDC and assumes the role with sts:AssumeRole and the credentials already in the job"
	case !chainKnown:
		state, why = maySendTags, "role-chaining is an expression or an unrecognized value, so the step may use OIDC (no session tags) or sts:AssumeRole (session tags)"
	case idt == workflow.IDTokenWrite:
		return noTags, ""
	default:
		state, why = maySendTags, "oidcwhy cannot tell whether the job has id-token: write, so the step may use OIDC (no session tags) or sts:AssumeRole with the credentials already in the job (session tags)"
	}
	skip, known := boolInput(st, "role-skip-session-tagging")
	switch {
	case known && skip:
		return noTags, ""
	case !known:
		state, why = maySendTags, why+"; role-skip-session-tagging is an expression or an unrecognized value"
	}
	return state, why
}

const tagSessionDoc = "AWS requires sts:TagSession, in addition to the action of the API operation, to pass session tags."

// tagSessionFinding implements the policy part of TAG-001. It returns an
// empty message when there is nothing to report.
func tagSessionFinding(st workflow.Step, state tagState, why string, pol *iam.Policy) string {
	sends := "The step sends session tags (" + why + "). "
	if state == maySendTags {
		sends = "The step may send session tags (" + why + "). "
	}
	unknown := func(reason string) string {
		return sends + tagSessionDoc + " UNKNOWN: " + reason + ", so oidcwhy cannot check that the role's trust policy allows sts:TagSession."
	}
	if pol == nil || pol.RoleARN == "" {
		return unknown("no trust policy with the role's ARN was passed (--policy with get-role or Terraform output)")
	}
	role, ok := literal(st, "role-to-assume")
	switch {
	case !ok:
		return unknown("role-to-assume uses an expression or is not a string")
	case !strings.HasPrefix(role, "arn:"):
		return unknown("role-to-assume is a role name; the action completes it with an account ID that is not known offline")
	case role != pol.RoleARN:
		return unknown("the trust policy passed with --policy belongs to another role")
	}
	allow, deny := iam.ActionCovers(*pol, "sts:TagSession")
	switch {
	case allow == iam.False && state == sendsTags:
		return sends + tagSessionDoc + " No Allow statement of this role's trust policy has an Action that covers sts:TagSession, so the role assumption fails."
	case allow == iam.False:
		return sends + tagSessionDoc + " No Allow statement of this role's trust policy has an Action that covers sts:TagSession, so the role assumption fails if the step sends them."
	case allow == iam.Unknown:
		return unknown("a statement of the trust policy has an Action oidcwhy cannot read (NotAction, a value that is not a string, or a value that is too long)")
	case deny != iam.False:
		return unknown("a Deny statement of the trust policy may cover sts:TagSession, and oidcwhy does not evaluate its principal or conditions")
	}
	return ""
}

// utf16Len counts characters the way JavaScript strings do, as the action
// does when it checks lengths.
func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

// limitFindings implements TAG-002 for a step that assumes a role. Only
// literal values are measured, and only limits that are certainly exceeded
// are reported.
func limitFindings(st workflow.Step) []string {
	if !set(st, "role-to-assume") {
		return nil
	}
	var out []string
	if v, ok := literal(st, "custom-tags"); ok && v != "" {
		var m map[string]any
		if json.Unmarshal([]byte(v), &m) == nil && m != nil {
			if n := len(m); n > MaxSessionTags-minActionTags {
				out = append(out, fmt.Sprintf("custom-tags has %d tags. With the %d tags the action always adds, that is more than "+
					"the %d session tags AWS allows, and the action rejects the input before calling STS.", n, minActionTags, MaxSessionTags))
			}
			longKeys, longValues := 0, 0
			for k, val := range m {
				if utf16Len(k) > MaxTagKeyLen {
					longKeys++
				}
				if s, ok := val.(string); ok && utf16Len(s) > MaxTagValueLen {
					longValues++
				}
			}
			if longKeys > 0 {
				out = append(out, fmt.Sprintf("custom-tags has %d key(s) longer than %d characters, the AWS limit for a session tag key; "+
					"the action rejects the input before calling STS.", longKeys, MaxTagKeyLen))
			}
			if longValues > 0 {
				out = append(out, fmt.Sprintf("custom-tags has %d value(s) longer than %d characters, the AWS limit for a session tag value; "+
					"the action rejects the input before calling STS.", longValues, MaxTagValueLen))
			}
		}
	}
	if v, ok := literal(st, "inline-session-policy"); ok {
		if n := utf16Len(v); n > MaxSessionPolicy {
			out = append(out, fmt.Sprintf("inline-session-policy has %d characters; STS accepts at most %d.", n, MaxSessionPolicy))
		}
	}
	if v, ok := literal(st, "managed-session-policies"); ok && v != "" {
		n := 0
		for _, line := range strings.Split(v, "\n") {
			if line != "" {
				n++
			}
		}
		if n > MaxManagedPolicies {
			out = append(out, fmt.Sprintf("managed-session-policies lists %d policies; STS accepts at most %d.", n, MaxManagedPolicies))
		}
	}
	return out
}

const packedNote = " Session tags and session policies together can still exceed the packed size limit (PackedPolicyTooLarge) " +
	"below each of these limits; oidcwhy cannot compute that size offline."

// SessionTags lints the configure-aws-credentials steps of the predicted job
// contexts (TAG-001, TAG-002). pol is the trust policy passed with --policy,
// or nil. Each step is reported once, from the first context of its job.
func SessionTags(ctxs []claims.Context, pol *iam.Policy) []Finding {
	var out []Finding
	seen := map[[4]string]bool{}
	for _, c := range ctxs {
		for _, st := range c.Steps {
			if !isCAC(st) {
				continue
			}
			key := [4]string{c.Workflow, c.Job, c.CalledJob, fmt.Sprint(st.Index)}
			if seen[key] {
				continue
			}
			seen[key] = true
			where := "workflow " + c.Workflow + ", job " + show(safeJobID, c.Job, "job ID")
			if c.CalledJob != "" {
				where += " (called job " + show(safeJobID, c.CalledJob, "job ID") + ")"
			}
			subject := fmt.Sprintf("step #%d: aws-actions/configure-aws-credentials", st.Index)
			if state, why := sessionTags(st, c.IDToken); state != noTags {
				if msg := tagSessionFinding(st, state, why, pol); msg != "" {
					out = append(out, Finding{Rule: RuleTagSession, Where: where, Subject: subject, Message: msg})
				}
			}
			for _, msg := range limitFindings(st) {
				out = append(out, Finding{Rule: RuleTagLimits, Where: where, Subject: subject, Message: msg + packedNote})
			}
		}
	}
	return out
}
