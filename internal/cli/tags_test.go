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
