package lint

import (
	"fmt"
	"strings"
	"testing"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

const (
	cacStep     = "aws-actions/configure-aws-credentials@0123456789abcdef0123456789abcdef01234567"
	chainedRole = "arn:aws:iam::123456789012:role/example-chained"
)

// tagContexts predicts the contexts of a one-job workflow, on two triggers,
// whose second step is configure-aws-credentials with the given with: lines.
func tagContexts(t *testing.T, perms string, with ...string) []claims.Context {
	t.Helper()
	doc := "on:\n  push:\n    branches: [main]\n  workflow_dispatch:\n" + perms +
		"jobs:\n  deploy:\n    runs-on: x\n    steps:\n      - run: echo\n      - uses: " + cacStep + "\n        with:\n"
	for _, w := range with {
		doc += "          " + w + "\n"
	}
	wf, err := workflow.Parse([]byte(doc), "w.yml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := input.LoadRepoFacts("../../testdata/repofacts/new-service-full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := claims.Predict(f, []workflow.Workflow{wf}, claims.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func rolePolicy(t *testing.T, statements string) *iam.Policy {
	t.Helper()
	doc := `{"Role":{"Arn":"` + chainedRole + `","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[` + statements + `]}}}`
	p, err := iam.ParsePolicy([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

const (
	writePerm = "permissions:\n  id-token: write\n"
	nonePerm  = "permissions:\n  contents: read\n"
	allowTag  = `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/ci"},"Action":["sts:AssumeRole","sts:TagSession"]}`
	allowOnly = `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/ci"},"Action":"sts:AssumeRole"}`
)

func only(fs []Finding, rule string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func TestSessionTagsPath(t *testing.T) {
	role := "role-to-assume: " + chainedRole
	pol := rolePolicy(t, allowOnly)
	for _, c := range []struct {
		name, perms string
		with        []string
		want        string // "" for no TAG-001 finding
	}{
		{"oidc", writePerm, []string{role}, ""},
		{"token file", nonePerm, []string{role, "web-identity-token-file: /tmp/t"}, ""},
		{"no role", nonePerm, []string{"aws-region: us-east-1"}, ""},
		{"chaining", writePerm, []string{role, "role-chaining: true"}, "The step sends session tags (role-chaining is true"},
		{"chaining string", writePerm, []string{role, "role-chaining: 'TRUE'"}, "The step sends session tags (role-chaining is true"},
		{"chaining skipped", writePerm, []string{role, "role-chaining: true", "role-skip-session-tagging: true"}, ""},
		{"chaining false", writePerm, []string{role, "role-chaining: false"}, ""},
		{"access key", writePerm, []string{role, "aws-access-key-id: ${{ secrets.K }}"}, "The step sends session tags (the step assumes the role with sts:AssumeRole and the access key"},
		{"id-token none", nonePerm, []string{role}, "The step sends session tags (the job has id-token: none"},
		{"id-token unknown", "", []string{role}, "The step may send session tags (oidcwhy cannot tell whether the job has id-token: write"},
		{"chaining expression", writePerm, []string{role, "role-chaining: ${{ inputs.chain }}"}, "The step may send session tags (role-chaining is an expression"},
		{"skip expression", writePerm, []string{role, "role-chaining: true", "role-skip-session-tagging: ${{ inputs.skip }}"}, "role-skip-session-tagging is an expression"},
		{"force-skip-oidc", writePerm, []string{role, "force-skip-oidc: true"}, "force-skip-oidc is set"},
	} {
		fs := only(SessionTags(tagContexts(t, c.perms, c.with...), pol), RuleTagSession)
		switch {
		case c.want == "" && len(fs) != 0:
			t.Errorf("%s: unexpected %q", c.name, fs[0].Message)
		case c.want != "" && (len(fs) != 1 || !strings.Contains(fs[0].Message, c.want)):
			t.Errorf("%s: want one finding with %q, got %+v", c.name, c.want, fs)
		case c.want != "" && fs[0].Subject != "step #2: aws-actions/configure-aws-credentials":
			t.Errorf("%s: subject %q", c.name, fs[0].Subject)
		}
	}
}

func TestSessionTagsPolicy(t *testing.T) {
	chain := []string{"role-to-assume: " + chainedRole, "role-chaining: true"}
	for _, c := range []struct {
		name, perms string
		pol         *iam.Policy
		with        []string
		want        string
	}{
		{"no policy", writePerm, nil, chain, "UNKNOWN: no trust policy with the role's ARN was passed"},
		{"no TagSession", writePerm, rolePolicy(t, allowOnly), chain, "No Allow statement of this role's trust policy has an Action that covers sts:TagSession, so the role assumption fails."},
		{"TagSession", writePerm, rolePolicy(t, allowTag), chain, ""},
		{"wildcard", writePerm, rolePolicy(t, `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:role/ci"},"Action":"STS:*"}`), chain, ""},
		{"deny", writePerm, rolePolicy(t, allowTag+`,{"Effect":"Deny","Principal":"*","Action":"sts:Tag*"}`), chain, "UNKNOWN: a Deny statement"},
		{"not action", writePerm, rolePolicy(t, allowOnly+`,{"Effect":"Allow","Principal":{"AWS":"x"},"NotAction":"s3:*"}`), chain, "UNKNOWN: a statement of the trust policy has an Action oidcwhy cannot read"},
		{"other role", writePerm, rolePolicy(t, allowOnly), []string{"role-to-assume: arn:aws:iam::123456789012:role/other", "role-chaining: true"}, "belongs to another role"},
		{"role name", writePerm, rolePolicy(t, allowOnly), []string{"role-to-assume: example-chained", "role-chaining: true"}, "is a role name"},
		{"role expression", writePerm, rolePolicy(t, allowOnly), []string{"role-to-assume: ${{ vars.ROLE }}", "role-chaining: true"}, "role-to-assume uses an expression"},
		{"may, no TagSession", "", rolePolicy(t, allowOnly), []string{"role-to-assume: " + chainedRole}, "so the role assumption fails if the step sends them."},
	} {
		fs := only(SessionTags(tagContexts(t, c.perms, c.with...), c.pol), RuleTagSession)
		switch {
		case c.want == "" && len(fs) != 0:
			t.Errorf("%s: unexpected %q", c.name, fs[0].Message)
		case c.want != "" && (len(fs) != 1 || !strings.Contains(fs[0].Message, c.want)):
			t.Errorf("%s: want %q, got %+v", c.name, c.want, fs)
		}
	}
}

// customTags builds a custom-tags input with n tags; the first one has a key
// of keyLen and a value of valueLen characters.
func customTags(n, keyLen, valueLen int) string {
	parts := make([]string, n)
	for i := range parts {
		k, v := fmt.Sprintf("k%d", i), "v"
		if i == 0 {
			k, v = strings.Repeat("k", keyLen), strings.Repeat("v", valueLen)
		}
		parts[i] = fmt.Sprintf("%q:%q", k, v)
	}
	return "custom-tags: '{" + strings.Join(parts, ",") + "}'"
}

func TestSessionTagLimits(t *testing.T) {
	role := "role-to-assume: " + chainedRole
	arns := func(n int) string {
		s := "managed-session-policies: |"
		for i := 0; i < n; i++ {
			s += fmt.Sprintf("\n            arn:aws:iam::123456789012:policy/p%d", i)
		}
		return s
	}
	inline := func(n int) string {
		body := `"Version":"2012-10-17"`
		return "inline-session-policy: '{" + body + strings.Repeat(" ", n-len(body)-2) + "}'"
	}
	for _, c := range []struct {
		name string
		with []string
		want []string
	}{
		{"44 tags", []string{role, customTags(44, 3, 1)}, nil},
		{"45 tags", []string{role, customTags(45, 3, 1)}, []string{"custom-tags has 45 tags"}},
		{"long key", []string{role, customTags(1, 129, 1)}, []string{"1 key(s) longer than 128"}},
		{"key 128, value 256", []string{role, customTags(1, 128, 256)}, nil},
		{"long value", []string{role, customTags(1, 3, 257)}, []string{"1 value(s) longer than 256"}},
		{"inline 2048", []string{role, inline(2048)}, nil},
		{"inline 2049", []string{role, inline(2049)}, []string{"inline-session-policy has 2049 characters"}},
		{"10 arns", []string{role, arns(10)}, nil},
		{"11 arns", []string{role, arns(11)}, []string{"managed-session-policies lists 11 policies"}},
		{"expression", []string{role, "custom-tags: ${{ vars.TAGS }}"}, nil},
		{"no role", []string{customTags(45, 3, 1), inline(2049)}, nil},
	} {
		fs := only(SessionTags(tagContexts(t, writePerm, c.with...), nil), RuleTagLimits)
		if len(fs) != len(c.want) {
			t.Errorf("%s: %d findings, want %d: %+v", c.name, len(fs), len(c.want), fs)
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(fs[i].Message, w) || !strings.Contains(fs[i].Message, "PackedPolicyTooLarge") {
				t.Errorf("%s: %q does not contain %q", c.name, fs[i].Message, w)
			}
		}
	}
}

// Each step is reported once, although the job runs on two triggers.
func TestSessionTagsOncePerStep(t *testing.T) {
	cs := tagContexts(t, nonePerm, "role-to-assume: "+chainedRole, customTags(45, 3, 1))
	if len(cs) != 2 {
		t.Fatalf("%d contexts", len(cs))
	}
	if fs := SessionTags(cs, nil); len(fs) != 2 || fs[0].Rule != RuleTagSession || fs[1].Rule != RuleTagLimits {
		t.Errorf("%+v", fs)
	}
}
