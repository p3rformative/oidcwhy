package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// blockquote marks a line of a Markdown blockquote: "> " before text, ">"
// alone on an empty line.
var blockquote = regexp.MustCompile(`(?m)^> ?`)

// The drafts in docs/outreach.md quote oidcwhy output. They go to issues of
// another project, where output that oidcwhy does not actually print would be
// worse than no comment at all, so every block is the real output of the
// current build on the fixtures in testdata/outreach.
func TestOutreachDraftsMatchRealOutput(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "outreach.md"))
	if err != nil {
		t.Fatal(err)
	}
	// The blocks sit inside blockquotes; compare them without the quote.
	unquoted := blockquote.ReplaceAllString(strings.ReplaceAll(string(doc), "\r\n", "\n"), "")

	root := filepath.Join("..", "..")
	out := func(parts ...string) string {
		return filepath.Join(append([]string{root, "testdata", "outreach"}, parts...)...)
	}
	const role = "arn:aws:iam::123456789012:role/octo-deploy"
	envWF := out("workflows", ".github", "workflows", "environment-deploy.yml")
	branchWF := out("workflows", ".github", "workflows", "branch-deploy.yml")

	for _, r := range []struct {
		name, shown string
		args        []string
		code        int
	}{
		{
			"454 environment sub against a ref policy",
			"$ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/environment-deploy.yml --policy testdata/outreach/policy-454-ref-branch.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-454.yaml",
			[]string{"explain", "--workflow", envWF, "--policy", out("policy-454-ref-branch.json"), "--role-arn", role, "--repo-facts", out("facts-454.yaml")},
			1,
		},
		{
			"454 the ref condition key",
			"$ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/environment-deploy.yml --policy testdata/outreach/policy-454-ref-claim.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-454.yaml",
			[]string{"explain", "--workflow", envWF, "--policy", out("policy-454-ref-claim.json"), "--role-arn", role, "--repo-facts", out("facts-454.yaml")},
			0,
		},
		{
			"1888 sub",
			"$ oidcwhy sub --repo-facts testdata/outreach/facts-1888.yaml --event push --ref refs/heads/main",
			[]string{"sub", "--repo-facts", out("facts-1888.yaml"), "--event", "push", "--ref", "refs/heads/main"},
			0,
		},
		{
			"1888 explain",
			"$ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/branch-deploy.yml --policy testdata/outreach/policy-1888.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-1888.yaml",
			[]string{"explain", "--workflow", branchWF, "--policy", out("policy-1888.json"), "--role-arn", role, "--repo-facts", out("facts-1888.yaml")},
			1,
		},
		{
			"1938 explain",
			"$ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/branch-deploy.yml --policy testdata/outreach/policy-1938.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-1938.yaml",
			[]string{"explain", "--workflow", branchWF, "--policy", out("policy-1938.json"), "--role-arn", role, "--repo-facts", out("facts-1938.yaml")},
			1,
		},
	} {
		code, got, errs := run(r.args...)
		if code != r.code {
			t.Fatalf("%s: exit %d, want %d, stderr %q", r.name, code, r.code, errs)
		}
		if errs != "" {
			t.Fatalf("%s: stderr %q", r.name, errs)
		}
		// The paths in the output are the ones the test passed in, with the
		// separator of this machine; the drafts show them as they would be
		// typed at the root of the repository.
		got = strings.ReplaceAll(got, `\`, "/")
		got = strings.ReplaceAll(got, filepath.ToSlash(root)+"/", "")
		block := "```text\n" + r.shown + "\n\n" + got + "```\n"
		if !strings.Contains(unquoted, block) {
			t.Errorf("%s: docs/outreach.md does not hold the real output block:\n%s", r.name, block)
		}
	}
}

// The drafts are for issues of another project, so each one must say who
// wrote the tool and must not read as if it had already been posted.
func TestOutreachDraftsDeclareAuthorship(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "outreach.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(doc)
	if !strings.Contains(s, "**Nothing here has been posted.**") {
		t.Error("the file does not open by saying that nothing was posted")
	}
	// One draft per issue, each declaring authorship after its output.
	drafts := strings.Split(s, "\n## Draft ")
	if len(drafts) != 4 {
		t.Fatalf("%d drafts, want 3", len(drafts)-1)
	}
	for _, issue := range []string{"454", "1888", "1938"} {
		found := false
		for _, d := range drafts[1:] {
			if !strings.Contains(strings.SplitN(d, "\n", 2)[0], "#"+issue) {
				continue
			}
			found = true
			if !strings.Contains(d, "https://github.com/p3rformative/oidcwhy") {
				t.Errorf("draft for #%s does not link the repository", issue)
			}
			said := strings.Contains(d, "I wrote") || strings.Contains(d, "Being the author")
			if !said {
				t.Errorf("draft for #%s does not say who wrote the tool", issue)
			}
			// The tool comes last: the first mention of oidcwhy by name must
			// be after the first block of real output.
			out := strings.Index(d, "```text")
			name := strings.Index(d, "oidcwhy, ")
			if out < 0 || name < 0 || name < out {
				t.Errorf("draft for #%s introduces the tool before the diagnosis (output at %d, tool at %d)", issue, out, name)
			}
		}
		if !found {
			t.Errorf("no draft for #%s", issue)
		}
	}
}
