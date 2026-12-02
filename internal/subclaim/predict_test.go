package subclaim

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/p3rformative/oidcwhy/internal/input"
)

func facts(t *testing.T, name string) input.RepoFacts {
	t.Helper()
	f, err := input.LoadRepoFacts(filepath.Join("..", "..", "testdata", "repofacts", name))
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	return f
}

// Golden cases copied from the examples in the GitHub OIDC reference,
// "Example subject claims" and "Immutable subject claims"
// (https://docs.github.com/en/actions/reference/security/oidc). The names
// octo-org/octo-repo and IDs 123456/456789 are GitHub's own placeholders.
func TestGitHubDocExamples(t *testing.T) {
	legacy := input.RepoFacts{Owner: "octo-org", Repo: "octo-repo", CreatedAt: "2020-01-01", UseImmutableSubject: boolp(false)}
	immutable := input.RepoFacts{Owner: "octo-org", Repo: "octo-repo", OwnerID: 123456, RepoID: 456789, UseImmutableSubject: boolp(true)}
	cases := []struct {
		name  string
		facts input.RepoFacts
		ctx   Context
		want  string
	}{
		{"environment", legacy, Context{Event: "push", Ref: "refs/heads/main", Environment: "Production"}, "repo:octo-org/octo-repo:environment:Production"},
		{"pull_request", legacy, Context{Event: "pull_request", Ref: "refs/pull/1/merge"}, "repo:octo-org/octo-repo:pull_request"},
		{"branch", legacy, Context{Event: "push", Ref: "refs/heads/demo-branch"}, "repo:octo-org/octo-repo:ref:refs/heads/demo-branch"},
		{"tag", legacy, Context{Event: "push", Ref: "refs/tags/demo-tag"}, "repo:octo-org/octo-repo:ref:refs/tags/demo-tag"},
		{"colon escaped", legacy, Context{Event: "push", Environment: "Production:V1"}, "repo:octo-org/octo-repo:environment:Production%3AV1"},
		{"immutable branch", immutable, Context{Event: "push", Ref: "refs/heads/main"}, "repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main"},
		{"environment beats pull_request", legacy, Context{Event: "pull_request", Environment: "Production"}, "repo:octo-org/octo-repo:environment:Production"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Predict(tc.facts, tc.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if p.Status != Predicted || len(p.Candidates) != 1 || p.Candidates[0] != tc.want {
				t.Fatalf("got %s %v, want %q", p.Status, p.Candidates, tc.want)
			}
		})
	}
}

func TestFormatDecisionFixtures(t *testing.T) {
	main := Context{Event: "push", Ref: "refs/heads/main"}
	cases := []struct {
		fixture    string
		rule       string
		status     Status
		candidates []string
		noteHas    string
	}{
		{"legacy-2024.yaml", "SUB-004", Predicted, []string{"repo:example-org/example-repo:ref:refs/heads/main"}, "assumes no rename"},
		{"new-repo-after-cutoff.yaml", "SUB-002", Predicted, []string{"repo:example-org@1001/new-service@3003:ref:refs/heads/main"}, ""},
		{"renamed-after-cutoff.yaml", "SUB-002", Predicted, []string{"repo:example-org@1001/renamed-service@4004:ref:refs/heads/main"}, ""},
		{"prefix-immutable-optin-false.json", "SUB-001", Predicted, []string{"repo:example-org@1001/new-service@3003:ref:refs/heads/main"}, "only records an opt-in"},
		{"optin-true.yaml", "SUB-003", Predicted, []string{"repo:example-org@1001/example-repo@2002:ref:refs/heads/main"}, ""},
		{"on-cutoff.yaml", "SUB-006", Ambiguous, []string{
			"repo:example-org/boundary-repo:ref:refs/heads/main",
			"repo:example-org@OWNER-ID/boundary-repo@REPO-ID:ref:refs/heads/main"}, "placeholders"},
		{"no-facts.yaml", "SUB-005", Ambiguous, []string{
			"repo:example-org/example-repo:ref:refs/heads/main",
			"repo:example-org@OWNER-ID/example-repo@REPO-ID:ref:refs/heads/main"}, ""},
		{"custom-template.yaml", "SUB-004", Unsupported, nil, "custom sub template"},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			p, err := Predict(facts(t, tc.fixture), main)
			if err != nil {
				t.Fatal(err)
			}
			if p.Decision.Rule != tc.rule {
				t.Errorf("rule = %s (%s), want %s", p.Decision.Rule, p.Decision.Reason, tc.rule)
			}
			if p.Status != tc.status {
				t.Errorf("status = %s, want %s", p.Status, tc.status)
			}
			if !reflect.DeepEqual(p.Candidates, tc.candidates) {
				t.Errorf("candidates = %v, want %v", p.Candidates, tc.candidates)
			}
			if tc.noteHas != "" {
				all := strings.Join(append(p.Decision.Notes, p.Notes...), "\n")
				if !strings.Contains(all, tc.noteHas) {
					t.Errorf("notes %q do not mention %q", all, tc.noteHas)
				}
			}
		})
	}
}

// use_immutable_subject=false must never force the legacy format.
func TestOptInFalseDoesNotMeanLegacy(t *testing.T) {
	f := input.RepoFacts{Owner: "example-org", Repo: "r", OwnerID: 1, RepoID: 2, CreatedAt: "2026-09-01", UseImmutableSubject: boolp(false)}
	d := DecideFormat(f)
	if d.Format != Immutable || d.Rule != "SUB-002" {
		t.Fatalf("got %s %s", d.Format, d.Rule)
	}
}

func TestPrefixBeatsDatesAndReportsConflict(t *testing.T) {
	f := input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2026-09-01", SubClaimPrefix: "repo:example-org/r"}
	d := DecideFormat(f)
	if d.Format != Legacy || d.Rule != "SUB-001" {
		t.Fatalf("got %s %s", d.Format, d.Rule)
	}
	if len(d.Notes) == 0 || !strings.Contains(d.Notes[0], "dates suggest immutable") {
		t.Fatalf("missing conflict note: %v", d.Notes)
	}
}

func TestPrefixMismatchAndUnrecognized(t *testing.T) {
	f := input.RepoFacts{Owner: "example-org", Repo: "r", OwnerID: 9, SubClaimPrefix: "repo:other-org@1/r@2:"}
	d := DecideFormat(f)
	if d.Format != Immutable || len(d.Notes) != 2 {
		t.Fatalf("got %s notes=%v", d.Format, d.Notes)
	}
	u := DecideFormat(input.RepoFacts{Owner: "example-org", Repo: "r", SubClaimPrefix: "repository_owner:example-org"})
	if u.Format != Unknown || u.Rule != "SUB-005" {
		t.Fatalf("got %s %s", u.Format, u.Rule)
	}
}

func TestRenameBeforeCutoffStaysLegacy(t *testing.T) {
	f := input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2022-01-01", RenamedAt: "2026-07-13", UseImmutableSubject: boolp(false)}
	if d := DecideFormat(f); d.Format != Legacy {
		t.Fatalf("got %s", d.Format)
	}
}

func TestRFC3339UsesUTCDate(t *testing.T) {
	// 2026-07-16T23:30-06:00 is 2026-07-17 in UTC, outside the ±1 day window.
	// Read as a local date (2026-07-16) it would be inside the window.
	f := input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2026-07-16T23:30:00-06:00"}
	if d := DecideFormat(f); d.Format != Immutable {
		t.Fatalf("got %s (%s)", d.Format, d.Reason)
	}
}

func TestUndocumentedPREventsAreNotGuessed(t *testing.T) {
	f := input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2024-01-01"}
	for _, ev := range []string{"pull_request_target", "pull_request_review", "pull_request_review_comment"} {
		p, err := Predict(f, Context{Event: ev, Ref: "refs/heads/main"})
		if err != nil {
			t.Fatal(err)
		}
		if p.Status != Unsupported || p.Candidates != nil {
			t.Fatalf("%s: got %s %v", ev, p.Status, p.Candidates)
		}
	}
	// With an environment the documented rule applies.
	p, _ := Predict(f, Context{Event: "pull_request_target", Environment: "ci"})
	if p.Status != Predicted || p.Candidates[0] != "repo:example-org/r:environment:ci" {
		t.Fatalf("got %s %v", p.Status, p.Candidates)
	}
}

func TestInputErrors(t *testing.T) {
	f := input.RepoFacts{Owner: "example-org", Repo: "r"}
	for name, c := range map[string]Context{
		"no event":  {Ref: "refs/heads/main"},
		"no ref":    {Event: "push"},
		"short ref": {Event: "push", Ref: "main"},
	} {
		if _, err := Predict(f, c); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := Predict(input.RepoFacts{Owner: "a@b", Repo: "r"}, Context{Event: "pull_request"}); err == nil {
		t.Error("owner with @: want error")
	}
}

func TestCutoffWindowAndOtherDates(t *testing.T) {
	cases := []struct {
		name   string
		facts  input.RepoFacts
		format Format
		rule   string
	}{
		{"transferred after cutoff", input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2021-01-01", TransferredAt: "2026-09-10"}, Immutable, "SUB-002"},
		{"created 2026-07-16 is inside the window", input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2026-07-16"}, Unknown, "SUB-006"},
		{"created 2026-07-14 is inside the window", input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2026-07-14"}, Unknown, "SUB-006"},
		{"created 2026-07-17 is after the window", input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2026-07-17"}, Immutable, "SUB-002"},
		{"created 2026-07-13 is before the window", input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2026-07-13"}, Legacy, "SUB-004"},
		{"opt-in on the cutoff day", input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2026-07-15", UseImmutableSubject: boolp(true)}, Immutable, "SUB-003"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := DecideFormat(tc.facts)
			if d.Format != tc.format || d.Rule != tc.rule {
				t.Fatalf("got %s %s (%s), want %s %s", d.Format, d.Rule, d.Reason, tc.format, tc.rule)
			}
		})
	}
}

func TestLegacyReasonSaysOptInUnknown(t *testing.T) {
	d := DecideFormat(input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2024-01-01"})
	if d.Format != Legacy || !strings.Contains(d.Reason, "opt-in status unknown") || strings.Contains(d.Reason, "no opt-in") {
		t.Fatalf("reason = %q", d.Reason)
	}
	d = DecideFormat(input.RepoFacts{Owner: "example-org", Repo: "r", CreatedAt: "2024-01-01", UseImmutableSubject: boolp(false)})
	if !strings.Contains(d.Reason, "use_immutable_subject is false") {
		t.Fatalf("reason = %q", d.Reason)
	}
}

func TestPrefixRejectsDots(t *testing.T) {
	for _, p := range []string{"repo:example.org/r", "repo:example-org/..", "repo:example-org@1/.@2", "repo:ex.org@1/r@2"} {
		if d := DecideFormat(input.RepoFacts{Owner: "example-org", Repo: "r", SubClaimPrefix: p}); d.Format != Unknown {
			t.Errorf("%s: got %s", p, d.Format)
		}
	}
	// Repository names may contain dots.
	if d := DecideFormat(input.RepoFacts{Owner: "example-org", Repo: "site.io", SubClaimPrefix: "repo:example-org/site.io"}); d.Format != Legacy {
		t.Errorf("dotted repo: got %s", d.Format)
	}
}

func boolp(b bool) *bool { return &b }
