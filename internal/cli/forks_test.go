package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

var forksWF = filepath.Join("..", "..", "testdata", "workflows", "forks", ".github", "workflows", "pr.yml")

func TestClaimsPRFromFork(t *testing.T) {
	facts := fixture("new-service-full.yaml")
	code, out, errs := run("claims", "--workflow", forksWF, "--repo-facts", facts, "--pr-from-fork")
	if code != 0 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, s := range []string{
		"job plan  event pull_request  pull request from a fork\n  id-token             unknown [FORK-002]\n",
		// B8-3: pull_request_review_comment is covered like the other two.
		"job plan  event pull_request_review  pull request from a fork\n  id-token             unknown [FORK-002]\n",
		"job plan  event pull_request_review_comment  pull request from a fork\n  id-token             unknown [FORK-002]\n",
		"job plan  event pull_request_target  pull request from a fork\n  id-token             write [PERM-001]\n",
		"job lint  event pull_request  pull request from a fork\n  id-token             none [PERM-001]\n",
		"job plan  event push\n",
		"note: pull request from a fork: the workflow gives id-token write [PERM-001]",
		// B8-3: an id-token that was already unknown (PERM-004) before the
		// fork rule; the note keeps that value and rule.
		"note: pull request from a fork: the workflow gives id-token unknown [PERM-004]",
		// B8-2: the setting applies to private repositories only.
		`"Send write tokens to workflows from pull requests" (private repositories only)`,
		// B8-1: the event's own section documents the read-only token.
		"the section of pull_request_review_comment says the GITHUB_TOKEN has read-only permissions in pull requests from forked repositories",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in:\n%s", s, out)
		}
	}
	// Without the flag the output has no fork label and no pr_from_fork key.
	_, plain, _ := run("claims", "--workflow", forksWF, "--repo-facts", facts)
	_, plainJSON, _ := run("claims", "--workflow", forksWF, "--repo-facts", facts, "--format", "json")
	if strings.Contains(plain, "from a fork") || strings.Contains(plainJSON, "pr_from_fork") {
		t.Errorf("fork output without --pr-from-fork")
	}
	code, js, _ := run("claims", "--workflow", forksWF, "--repo-facts", facts, "--pr-from-fork", "--format", "json")
	var v struct {
		Contexts []struct {
			Job        string `json:"job"`
			Event      string `json:"event"`
			PRFromFork bool   `json:"pr_from_fork"`
		} `json:"contexts"`
	}
	if code != 0 || json.Unmarshal([]byte(js), &v) != nil || len(v.Contexts) == 0 {
		t.Fatalf("json: exit %d", code)
	}
	for _, c := range v.Contexts {
		if c.PRFromFork != (c.Event != "push") {
			t.Errorf("%s/%s: pr_from_fork %v", c.Job, c.Event, c.PRFromFork)
		}
	}
}

func TestExplainPRFromFork(t *testing.T) {
	facts := fixture("new-service-full.yaml")
	pol := policyFixture("immutable-any-ref.json")
	args := []string{"explain", "--workflow", forksWF, "--policy", pol, "--role-arn", roleARN, "--repo-facts", facts}
	with := func(extra ...string) []string { return append(append([]string{}, args...), extra...) }
	code, out, errs := run(with("--pr-from-fork")...)
	if code > 1 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	if !strings.Contains(out, "job plan  event pull_request  pull request from a fork\n  id-token   unknown [FORK-002]\n") {
		t.Errorf("text:\n%s", out)
	}
	_, js, _ := run(with("--pr-from-fork", "--format", "json")...)
	if !strings.Contains(js, "\"pr_from_fork\": true") || !strings.Contains(js, "\"id_token_rule\": \"FORK-002\"") {
		t.Errorf("json without pr_from_fork or FORK-002")
	}
	_, plainJSON, _ := run(with("--format", "json")...)
	if strings.Contains(plainJSON, "pr_from_fork") {
		t.Errorf("pr_from_fork without the flag")
	}
	// The verdict covers the trust policy only: the flag changes id-token, not
	// the claims, so every context gets the same verdict with and without it.
	type verdicts struct {
		Contexts []struct {
			Verdict string `json:"verdict"`
		} `json:"contexts"`
	}
	var a, b verdicts
	if json.Unmarshal([]byte(js), &a) != nil || json.Unmarshal([]byte(plainJSON), &b) != nil || len(a.Contexts) != len(b.Contexts) || len(a.Contexts) == 0 {
		t.Fatalf("cannot compare verdicts")
	}
	for i := range a.Contexts {
		if a.Contexts[i].Verdict != b.Contexts[i].Verdict {
			t.Errorf("context %d: %s with the flag, %s without", i, a.Contexts[i].Verdict, b.Contexts[i].Verdict)
		}
	}
	_, sarif, _ := run(with("--pr-from-fork", "--format", "sarif")...)
	if !strings.Contains(sarif, "event pull_request, pull request from a fork") {
		t.Errorf("sarif message without the fork label")
	}
	claimsFile := filepath.Join("..", "..", "testdata", "claims", "decoded.json")
	if code, out, errs := run("explain", "--policy", pol, "--claims", claimsFile, "--pr-from-fork"); code != 2 || out != "" || !strings.HasPrefix(errs, "oidcwhy explain:") {
		t.Errorf("--claims with --pr-from-fork: exit %d stdout %q stderr %q", code, out, errs)
	}
}
