package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLintSessionTags(t *testing.T) {
	wf := filepath.Join("..", "..", "testdata", "workflows", "tags", ".github", "workflows", "chain.yml")
	facts := fixture("new-service-full.yaml")
	base := []string{"lint", "--workflow", wf, "--repo-facts", facts}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	code, out, errs := run(with("--session-tags", "--policy", policyFixture("chained-role-no-tagsession.json"))...)
	if code != 1 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, s := range []string{
		"TAG-001 warning: workflow " + wf + ", job deploy\n  at       step #3: aws-actions/configure-aws-credentials\n",
		"covers sts:TagSession, so the role\n           assumption fails.",
		"summary: 1 warning\n",
		"[LINT-001 to LINT-004, TAG-001, TAG-002]",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in:\n%s", s, out)
		}
	}
	if code, out, _ := run(with("--session-tags", "--policy", policyFixture("chained-role-tagsession.json"))...); code != 0 || !strings.Contains(out, "summary: 0 warnings") {
		t.Errorf("TagSession allowed: exit %d\n%s", code, out)
	}
	if code, out, _ := run(with("--session-tags")...); code != 1 || !strings.Contains(out, "UNKNOWN: no trust") {
		t.Errorf("no policy: exit %d\n%s", code, out)
	}
	// Without the flag: no TAG rule, and the scope line is the old one.
	if code, out, _ := run(base...); code != 0 || strings.Contains(out, "TAG-") || !strings.HasSuffix(out, "[LINT-001 to LINT-004]\n") {
		t.Errorf("without --session-tags: exit %d\n%s", code, out)
	}
	if code, out, errs := run("lint", "--session-tags", "--policy", policyFixture("chained-role-tagsession.json")); code != 2 || out != "" || !strings.HasPrefix(errs, "oidcwhy lint: --session-tags needs --workflow") {
		t.Errorf("--session-tags without --workflow: exit %d stdout %q stderr %q", code, out, errs)
	}
}

// B10-4: a configure-aws-credentials step inside a reusable workflow passed
// with --called is linted too, and the finding names the called job.
func TestLintSessionTagsCalledWorkflow(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "workflows", "tags", ".github", "workflows")
	caller := filepath.Join(dir, "call-chain.yml")
	called := "example-platform/shared-workflows/.github/workflows/chain.yml@v3=" + filepath.Join(dir, "reusable-chain.yml")
	code, out, errs := run("lint", "--workflow", caller, "--called", called,
		"--repo-facts", fixture("new-service-full.yaml"), "--session-tags",
		"--policy", policyFixture("chained-role-no-tagsession.json"))
	if code != 1 || errs != "" {
		t.Fatalf("exit %d stderr %q\n%s", code, errs, out)
	}
	for _, s := range []string{
		"TAG-001 warning: workflow " + caller + ", job deploy (called job chained)\n  at       step #1: aws-actions/configure-aws-credentials\n",
		"The step sends session tags (role-chaining is true",
		"TAG-002 warning: workflow " + caller + ", job deploy (called job chained)\n",
		"managed-session-policies lists 11 policies",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in:\n%s", s, out)
		}
	}
	// Without --called the step is not visible, so there is nothing to lint.
	// The scope line still names the TAG rules, so the check is on warnings.
	if code, out, _ := run("lint", "--workflow", caller, "--repo-facts", fixture("new-service-full.yaml"),
		"--session-tags", "--policy", policyFixture("chained-role-no-tagsession.json")); code != 0 ||
		strings.Contains(out, "TAG-001 warning") || strings.Contains(out, "TAG-002 warning") {
		t.Errorf("without --called: exit %d\n%s", code, out)
	}
}
