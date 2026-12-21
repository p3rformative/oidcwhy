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
		// B10-1: the token-file call removes the tags whatever
		// force-skip-oidc says, so the token file is checked first.
		{"token file and force-skip-oidc", nonePerm, []string{role, "web-identity-token-file: /tmp/t", "force-skip-oidc: true"}, ""},
		{"token file and force-skip-oidc expression", nonePerm, []string{role, "web-identity-token-file: /tmp/t", "force-skip-oidc: ${{ inputs.f }}"}, ""},
		// B10-1: with use-existing-credentials the action can assume no role
		// at all, so a step that would send tags only may send them.
		{"use-existing-credentials true", writePerm, []string{role, "role-chaining: true", "use-existing-credentials: true"},
			"The step may send session tags (role-chaining is true"},
		{"use-existing-credentials expression", writePerm, []string{role, "role-chaining: true", "use-existing-credentials: ${{ inputs.u }}"},
			"use-existing-credentials is set, so the step may keep the credentials already in the job and assume no role"},
		{"use-existing-credentials false", writePerm, []string{role, "role-chaining: true", "use-existing-credentials: false"},
			"The step sends session tags (role-chaining is true"},
		// It does not make a step that sends no tags report anything.
		{"use-existing-credentials on the oidc path", writePerm, []string{role, "use-existing-credentials: true"}, ""},
		{"use-existing-credentials and skip tagging", writePerm, []string{role, "role-chaining: true", "role-skip-session-tagging: true", "use-existing-credentials: true"}, ""},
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
		// B10-1: with use-existing-credentials the finding no longer says
		// the role assumption fails, because the step may assume no role.
		{"use-existing-credentials, no TagSession", writePerm, rolePolicy(t, allowOnly),
			append(append([]string{}, chain...), "use-existing-credentials: true"), "so the role assumption fails if the step sends them."},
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

// emojiTag builds a custom-tags input with one tag whose key is keyEmoji and
// whose value is valueEmoji copies of U+1F600. That character is one rune,
// four UTF-8 bytes and two UTF-16 code units, so it tells the three counts
// apart (B10-4).
func emojiTag(keyEmoji, valueEmoji int) string {
	const grin = "\U0001F600"
	return "custom-tags: '{\"" + strings.Repeat(grin, keyEmoji) + "\":\"" + strings.Repeat(grin, valueEmoji) + "\"}'"
}

// arnLen is the length of the ARNs that arns builds.
const arnLen = len("arn:aws:iam::123456789012:policy/p0")

// crlfARNs builds a managed-session-policies input whose lines end with CRLF,
// written as a double-quoted YAML scalar so the carriage returns survive
// parsing (B10-4). Each ARN is arnLen characters.
func crlfARNs(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf("arn:aws:iam::123456789012:policy/p%d", i)
	}
	return `managed-session-policies: "` + strings.Join(parts, `\r\n`) + `"`
}

// longARNs builds n managed policy ARNs of length each, padding the policy
// name with a path, as IAM allows.
func longARNs(n, length int) string {
	s := "managed-session-policies: |"
	for i := 0; i < n; i++ {
		head := fmt.Sprintf("arn:aws:iam::123456789012:policy/p%d/", i)
		s += "\n            " + head + strings.Repeat("x", length-len(head))
	}
	return s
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

		// B10-4: characters are counted as JavaScript counts them, in UTF-16
		// code units. U+1F600 is one rune, four UTF-8 bytes and two code
		// units, so 64 of them are exactly a 128-character key.
		{"emoji key 128 units", []string{role, emojiTag(64, 1)}, nil},
		{"emoji key 130 units", []string{role, emojiTag(65, 1)}, []string{"1 key(s) longer than 128"}},
		{"emoji value 256 units", []string{role, emojiTag(1, 128)}, nil},
		{"emoji value 258 units", []string{role, emojiTag(1, 129)}, []string{"1 value(s) longer than 256"}},

		// B10-4: custom-tags that is not a JSON object is not measured. The
		// action rejects it itself; TAG-002 reports only limits it can count.
		{"custom-tags not json", []string{role, "custom-tags: 'not json'"}, nil},
		{"custom-tags null", []string{role, "custom-tags: 'null'"}, nil},
		{"custom-tags array", []string{role, "custom-tags: '[\"a\"]'"}, nil},
		{"custom-tags string", []string{role, "custom-tags: '\"a\"'"}, nil},
		{"custom-tags empty object", []string{role, "custom-tags: '{}'"}, nil},
		// A value that is not a string has no length limit to count.
		{"custom-tags non-string value", []string{role, "custom-tags: '{\"k\":12345}'"}, nil},

		// B10-4: CRLF in managed-session-policies. getMultilineInput splits
		// on "\n" only, so each line keeps its "\r" and is trimmed after;
		// the count is the number of entries.
		{"10 crlf arns", []string{role, crlfARNs(10)}, nil},
		{"11 crlf arns", []string{role, crlfARNs(11)}, []string{"managed-session-policies lists 11 policies"}},

		// B10-2: the inline policy and the managed policy ARNs share one
		// 2,048-character limit.
		{"combined 2048", []string{role, inline(MaxSessionPolicy - arnLen), arns(1)}, nil},
		{"combined 2049", []string{role, inline(MaxSessionPolicy - arnLen + 1), arns(1)},
			[]string{fmt.Sprintf("inline-session-policy (%d characters) and the 1 managed policy ARN(s) (%d characters) "+
				"are 2049 characters together; STS accepts at most 2048 for both combined.", MaxSessionPolicy-arnLen+1, arnLen)}},
		// The ARNs alone can reach it, with no inline policy at all.
		{"arns alone 2048", []string{role, longARNs(8, 256)}, nil},
		{"arns alone over", []string{role, longARNs(9, 256)},
			[]string{"the 9 managed policy ARN(s) (2304 characters) are 2304 characters together"}},
		// Already reported for the inline policy alone: not reported twice.
		{"inline over with arns", []string{role, inline(2049), arns(1)}, []string{"inline-session-policy has 2049 characters"}},
		// An expression on the inline policy leaves the sum unknown.
		{"combined with expression", []string{role, "inline-session-policy: ${{ vars.P }}", arns(1)}, nil},
		// CRLF: the "\r" of each line is trimmed, so it is not counted.
		{"combined crlf", []string{role, inline(MaxSessionPolicy - 2*arnLen + 1), crlfARNs(2)},
			[]string{fmt.Sprintf("the 2 managed policy ARN(s) (%d characters) are 2049 characters together", 2*arnLen)}},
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
