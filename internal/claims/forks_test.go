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

// FORK-002 for the review events: same result as pull_request, and the note
// says the permissions rule does not list the events it applies to while this
// event's own section does say the GITHUB_TOKEN is read-only (B8-1, B8-3).
func TestForkReviewEventIDToken(t *testing.T) {
	cs := forkContexts(t, true)
	for _, event := range []string{"pull_request_review", "pull_request_review_comment"} {
		c := find(t, cs, "plan", "", event, "")
		if !c.PRFromFork || c.IDToken != workflow.IDTokenUnknown || c.IDTokenRule != "FORK-002" {
			t.Errorf("%s: %v %s [%s]", event, c.PRFromFork, c.IDToken, c.IDTokenRule)
		}
		if !hasNote(c, "the permissions rule does not list the pull request events it applies to") ||
			!hasNote(c, "the section of "+event+" says the GITHUB_TOKEN has read-only permissions in pull requests from forked repositories") {
			t.Errorf("%s notes: %q", event, c.Notes)
		}
		// B8-2: the setting is named as a private-repository setting.
		if !hasNote(c, `"Send write tokens to workflows from pull requests" (private repositories only)`) {
			t.Errorf("%s: the setting is not named as private-only: %q", event, c.Notes)
		}
	}
	// pull_request itself does not get the per-event clause: [SYNTAX] names
	// that event.
	if pr := find(t, cs, "plan", "", "pull_request", ""); hasNote(pr, "the permissions rule does not list") {
		t.Errorf("pull_request notes: %q", pr.Notes)
	}
}

// B8-3: FORK-002 also applies when the id-token was already UNKNOWN before
// the fork rule (PERM-004, a calling job with no permissions key). The rule
// becomes FORK-002 and the note keeps the value and rule the workflow gave.
func TestForkIDTokenAlreadyUnknown(t *testing.T) {
	for _, event := range []string{"pull_request", "pull_request_review", "pull_request_review_comment"} {
		// Without the flag the grant is already unknown [PERM-004].
		before := find(t, forkContexts(t, false), "shared-default", "deploy", event, "")
		if before.IDToken != workflow.IDTokenUnknown || before.IDTokenRule != "PERM-004" {
			t.Fatalf("%s before: %s [%s]", event, before.IDToken, before.IDTokenRule)
		}
		c := find(t, forkContexts(t, true), "shared-default", "deploy", event, "")
		if !c.PRFromFork || c.IDToken != workflow.IDTokenUnknown || c.IDTokenRule != "FORK-002" {
			t.Errorf("%s: %v %s [%s]", event, c.PRFromFork, c.IDToken, c.IDTokenRule)
		}
		if !hasNote(c, "the workflow gives id-token unknown [PERM-004]") {
			t.Errorf("%s: the note does not keep the earlier value and rule: %q", event, c.Notes)
		}
	}
	// pull_request_target keeps PERM-004 unknown: FORK-003, not FORK-002.
	c := find(t, forkContexts(t, true), "shared-default", "deploy", "pull_request_target", "refs/heads/main")
	if c.IDToken != workflow.IDTokenUnknown || c.IDTokenRule != "PERM-004" {
		t.Errorf("pull_request_target: %s [%s]", c.IDToken, c.IDTokenRule)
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
