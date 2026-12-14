// Package lint reports inputs oidcwhy cannot evaluate, or that GitHub changes,
// in a trust policy or in workflows. A finding is a warning: it never changes
// a verdict, and never turns UNKNOWN into ALLOW or DENY. Rules and their
// sources are in docs/rules.md (LINT rules).
package lint

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

// Rule IDs.
const (
	RuleWorkflowRef  = "LINT-001"
	RuleRepoProperty = "LINT-002"
	RuleUnlistedKey  = "LINT-003"
	RulePRTarget     = "LINT-004"
)

// Finding is one warning. Message is fixed text; Where and Subject come from
// the input (Subject is the part the CLI clips).
type Finding struct {
	Rule    string `json:"rule"`
	Where   string `json:"where"`
	Subject string `json:"subject"`
	Message string `json:"message"`
}

const (
	workflowRefMsg = "GitHub emits workflow_ref, but AWS's list of condition keys for GitHub does not include it. " +
		"What STS does with an unlisted key is not documented, so oidcwhy treats this condition as UNKNOWN [KEY-003]. " +
		"job_workflow_ref and workflow are different claims and are in AWS's list: job_workflow_ref is the " +
		"reference path of the reusable workflow for jobs that call one, and workflow is the workflow's name."

	repoPropertyMsg = "GitHub emits repo_property_* claims for the repository custom properties an administrator adds to " +
		"the OIDC token, but AWS's list of condition keys for GitHub does not include them. " +
		"What STS does with an unlisted key is not documented, so oidcwhy treats this condition as UNKNOWN [KEY-003]. " +
		"GitHub's OIDC page shows one way to filter on a property: add its claim name to the sub claim with " +
		"include_claim_keys and match sub, which AWS lists. That changes the sub format, and oidcwhy does not " +
		"predict a customized sub."

	unlistedKeyMsg = "AWS's list of condition keys for GitHub does not include this claim. " +
		"What STS does with an unlisted key is not documented, so oidcwhy treats this condition as UNKNOWN [KEY-003]."
)

// Names copied from the input are printed only when they have a shape that
// cannot hold a token the JWT guard misses (IN-001): at most 64 characters,
// no dot, no percent sign. A compact JWS needs two dots, and the other forms
// in the IN-001 list are longer or contain '%'. Anything else is replaced by
// a fixed description (LINT, "Echo").
var (
	safeClaim    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	safeOperator = regexp.MustCompile(`^[A-Za-z]{1,40}(:[A-Za-z]{1,40})?$`)
	safeSid      = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	safeJobID    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
)

func show(re *regexp.Regexp, s, what string) string {
	if re.MatchString(s) {
		return s
	}
	return "(" + what + " not shown: not a plain name of at most 64 characters)"
}

// Policy lints the conditions of a trust policy (LINT-001..003). Findings
// follow the order of the statements and conditions.
func Policy(p iam.Policy) []Finding {
	var out []Finding
	for _, s := range p.Statements {
		where := fmt.Sprintf("policy statement #%d", s.Index)
		if s.Sid != "" {
			where += " " + show(safeSid, s.Sid, "Sid")
		}
		for _, c := range s.Conditions {
			name, listed, ok := iam.ProviderClaim(c.Key)
			if !ok || listed {
				continue
			}
			f := Finding{Where: where, Subject: show(safeOperator, c.Operator, "operator") + " " +
				iam.Provider + ":" + show(safeClaim, name, "claim name")}
			switch {
			case name == "workflow_ref":
				f.Rule, f.Message = RuleWorkflowRef, workflowRefMsg
			case strings.HasPrefix(name, "repo_property_"):
				f.Rule, f.Message = RuleRepoProperty, repoPropertyMsg
			default:
				f.Rule, f.Message = RuleUnlistedKey, unlistedKeyMsg
			}
			out = append(out, f)
		}
	}
	return out
}

const prTargetMsg = "From 2 December 2026, according to GitHub's changelog of 2 November 2026, GitHub Actions blocks " +
	"pull_request_target by default in public repositories, unless an Actions event policy allows it. Private and " +
	"internal repositories and GitHub Enterprise Server are not affected. oidcwhy does not know whether the " +
	"repository is public, so it reports every such job."

// Contexts lints the predicted job contexts (LINT-004): a job that runs on
// pull_request_target and has, or may have, id-token: write. Each job is
// reported once.
func Contexts(ctxs []claims.Context) []Finding {
	var out []Finding
	seen := map[[3]string]bool{}
	for _, c := range ctxs {
		if c.Event != "pull_request_target" || c.IDToken == workflow.IDTokenNone {
			continue
		}
		key := [3]string{c.Workflow, c.Job, c.CalledJob}
		if seen[key] {
			continue
		}
		seen[key] = true
		where := "workflow " + c.Workflow + ", job " + show(safeJobID, c.Job, "job ID")
		if c.CalledJob != "" {
			where += " (called job " + show(safeJobID, c.CalledJob, "job ID") + ")"
		}
		msg := prTargetMsg
		if c.IDToken == workflow.IDTokenUnknown {
			msg = "The job may have id-token: write: oidcwhy cannot tell from the workflow that it is none [" + c.IDTokenRule + "]. " + msg
		} else {
			msg = "The job has id-token: write [" + c.IDTokenRule + "]. " + msg
		}
		out = append(out, Finding{Rule: RulePRTarget, Where: where, Subject: "on: pull_request_target", Message: msg})
	}
	return out
}
