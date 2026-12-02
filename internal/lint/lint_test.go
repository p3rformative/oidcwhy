package lint

import (
	"strings"
	"testing"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

func policyWith(effect string, keys ...string) iam.Policy {
	cond := make([]string, len(keys))
	for i, k := range keys {
		cond[i] = `"` + k + `":"x"`
	}
	doc := `{"Version":"2012-10-17","Statement":{"Sid":"S","Effect":"` + effect +
		`","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},` +
		`"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{` + strings.Join(cond, ",") + `}}}}`
	p, err := iam.ParsePolicy([]byte(doc))
	if err != nil {
		panic(err)
	}
	return p
}

func TestPolicyRules(t *testing.T) {
	const pfx = "token.actions.githubusercontent.com:"
	for _, c := range []struct {
		effect, key, rule string
	}{
		{"Allow", pfx + "workflow_ref", RuleWorkflowRef},
		{"Deny", pfx + "workflow_ref", RuleWorkflowRef},
		{"Allow", "TOKEN.actions.githubusercontent.com:WORKFLOW_REF", RuleWorkflowRef}, // KEY-001
		{"Allow", pfx + "repo_property_team", RuleRepoProperty},
		{"Allow", pfx + "repo_property_", RuleRepoProperty},
		{"Allow", pfx + "event_name", RuleUnlistedKey},
		{"Allow", pfx + "repository_owner", RuleUnlistedKey},
	} {
		got := Policy(policyWith(c.effect, c.key))
		if len(got) != 1 || got[0].Rule != c.rule {
			t.Errorf("%s %s: got %+v, want one %s", c.effect, c.key, got, c.rule)
			continue
		}
		if got[0].Where != "policy statement #1 S" || !strings.Contains(got[0].Message, "[KEY-003]") {
			t.Errorf("%s %s: %+v", c.effect, c.key, got[0])
		}
	}
}

func TestPolicyNoFinding(t *testing.T) {
	const pfx = "token.actions.githubusercontent.com:"
	// Listed keys, job_workflow_ref (not workflow_ref), other providers, and aws: keys.
	for _, k := range []string{pfx + "sub", pfx + "aud", pfx + "job_workflow_ref", pfx + "workflow", pfx + "repository_owner_id",
		"accounts.google.com:sub", "aws:PrincipalOrgID", "sts:RoleSessionName", pfx + "ref"} {
		if got := Policy(policyWith("Allow", k)); len(got) != 0 {
			t.Errorf("%s: got %+v", k, got)
		}
	}
}

func contexts(t *testing.T, wf string) []claims.Context {
	t.Helper()
	w, err := workflow.Parse([]byte(wf), "w.yml")
	if err != nil {
		t.Fatal(err)
	}
	ctxs, err := claims.Predict(input.RepoFacts{Owner: "example-org", Repo: "new-service", DefaultBranch: "main"}, []workflow.Workflow{w}, claims.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return ctxs
}

func TestContextsPullRequestTarget(t *testing.T) {
	const wf = `on:
  pull_request_target:
    types: [opened]
  push:
    branches: [main]
jobs:
  write:
    runs-on: x
    permissions: {id-token: write}
    steps: [{run: a}]
  none:
    runs-on: x
    permissions: {contents: read}
    steps: [{run: a}]
  default:
    runs-on: x
    steps: [{run: a}]
`
	got := Contexts(contexts(t, wf))
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	// Jobs are in alphabetical order: default (unknown), then write.
	if !strings.HasSuffix(got[0].Where, "job default") || !strings.Contains(got[0].Message, "may have id-token: write") {
		t.Errorf("default: %+v", got[0])
	}
	if !strings.HasSuffix(got[1].Where, "job write") || !strings.HasPrefix(got[1].Message, "The job has id-token: write [PERM-001]") {
		t.Errorf("write: %+v", got[1])
	}
	for _, f := range got {
		if f.Rule != RulePRTarget || !strings.Contains(f.Message, "2 December 2026") ||
			!strings.Contains(f.Message, "does not know whether the repository is public") {
			t.Errorf("message: %+v", f)
		}
	}
}

func TestContextsOtherEventsAreNotReported(t *testing.T) {
	const wf = `on: [push, pull_request, workflow_dispatch, schedule]
permissions: {id-token: write}
jobs:
  j: {runs-on: x, steps: [{run: a}]}
`
	if got := Contexts(contexts(t, wf)); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
