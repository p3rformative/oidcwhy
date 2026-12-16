package claims

import (
	"reflect"
	"strings"
	"testing"

	"github.com/p3rformative/oidcwhy/internal/workflow"
)

const forksWF = "../../testdata/workflows/forks/.github/workflows/pr.yml"

func forkContexts(t *testing.T, fork bool) []Context {
	t.Helper()
	called := map[string]workflow.Workflow{sharedV2: load(t, libDir+"/aws-deploy.yml")}
	cs, err := Predict(facts(t), []workflow.Workflow{load(t, forksWF)}, Options{Called: called, PRFromFork: fork})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func hasNote(c Context, part string) bool {
	for _, n := range c.Notes {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

// FORK-002: on pull_request from a fork, write (or unknown) becomes UNKNOWN,
// none stays none, and the note keeps the id-token the workflow gives.
func TestForkPullRequestIDToken(t *testing.T) {
	cs := forkContexts(t, true)
	plan := find(t, cs, "plan", "", "pull_request", "")
	if !plan.PRFromFork || plan.IDToken != workflow.IDTokenUnknown || plan.IDTokenRule != "FORK-002" {
		t.Errorf("plan: fork=%v id-token=%s [%s]", plan.PRFromFork, plan.IDToken, plan.IDTokenRule)
	}
	if !hasNote(plan, "the workflow gives id-token write [PERM-001]") || !hasNote(plan, "Send write tokens to workflows from pull requests") {
		t.Errorf("plan notes: %q", plan.Notes)
	}
	if hasNote(plan, "applies to pull requests from branches of the same repository") {
		t.Errorf("plan keeps the same-repository note: %q", plan.Notes)
	}
	lint := find(t, cs, "lint", "", "pull_request", "")
	if !lint.PRFromFork || lint.IDToken != workflow.IDTokenNone || lint.IDTokenRule != "PERM-001" || hasNote(lint, "[FORK-") || hasNote(lint, "pull request from a fork") {
		t.Errorf("lint: fork=%v id-token=%s [%s] notes %q", lint.PRFromFork, lint.IDToken, lint.IDTokenRule, lint.Notes)
	}
	// A reusable workflow called from the pull request: the whole run is
	// from the fork (PERM-004 first, then FORK-002).
	dep := find(t, cs, "shared", "deploy", "pull_request", "")
	if dep.IDToken != workflow.IDTokenUnknown || dep.IDTokenRule != "FORK-002" || !hasNote(dep, "id-token write [PERM-004]") {
		t.Errorf("shared -> deploy: %s [%s] %q", dep.IDToken, dep.IDTokenRule, dep.Notes)
	}
	if n := find(t, cs, "shared", "notify", "pull_request", ""); n.IDToken != workflow.IDTokenNone {
		t.Errorf("shared -> notify: %s [%s]", n.IDToken, n.IDTokenRule)
	}
}

// FORK-002 for pull_request_review: same result, and the note says the docs
// do not list the event.
func TestForkReviewEventIDToken(t *testing.T) {
	c := find(t, forkContexts(t, true), "plan", "", "pull_request_review", "")
	if !c.PRFromFork || c.IDToken != workflow.IDTokenUnknown || c.IDTokenRule != "FORK-002" ||
		!hasNote(c, "do not list pull_request_review among the pull request events") {
		t.Errorf("%v %s [%s] %q", c.PRFromFork, c.IDToken, c.IDTokenRule, c.Notes)
	}
}

// FORK-003: pull_request_target keeps the workflow's id-token.
func TestForkPullRequestTarget(t *testing.T) {
	c := find(t, forkContexts(t, true), "plan", "", "pull_request_target", "refs/heads/main")
	if !c.PRFromFork || c.IDToken != workflow.IDTokenWrite || c.IDTokenRule != "PERM-001" || !hasNote(c, "[FORK-003]") {
		t.Errorf("%v %s [%s] %q", c.PRFromFork, c.IDToken, c.IDTokenRule, c.Notes)
	}
}

// FORK-001: claims do not change, other events do not change, and without
// the option nothing changes at all.
func TestForkClaimsAndOtherEventsUnchanged(t *testing.T) {
	same, fork := forkContexts(t, false), forkContexts(t, true)
	if len(same) != len(fork) {
		t.Fatalf("%d contexts without the option, %d with it", len(same), len(fork))
	}
	for i := range same {
		s, f := same[i], fork[i]
		if s.PRFromFork {
			t.Errorf("%s/%s: pr_from_fork without the option", s.Job, s.Event)
		}
		if !reflect.DeepEqual(s.Claims, f.Claims) {
			t.Errorf("%s/%s/%s: claims differ", s.Job, s.CalledJob, s.Event)
		}
		switch s.Event {
		case "push":
			if !reflect.DeepEqual(s, f) {
				t.Errorf("%s/%s: push context changed", s.Job, s.CalledJob)
			}
		default:
			if !f.PRFromFork {
				t.Errorf("%s/%s/%s: not marked", f.Job, f.CalledJob, f.Event)
			}
		}
	}
	plan := find(t, same, "plan", "", "pull_request", "")
	if plan.IDToken != workflow.IDTokenWrite || !hasNote(plan, "applies to pull requests from branches of the same repository") {
		t.Errorf("without the option: %s %q", plan.IDToken, plan.Notes)
	}
	want(t, find(t, fork, "plan", "", "pull_request", ""), "sub", Predicted, "repo:example-org@1001/new-service@3003:pull_request")
}
