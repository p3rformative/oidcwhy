package explain

import (
	"errors"
	"strings"
	"testing"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

const ghARN = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"

func policy(t *testing.T, cond string) iam.Policy {
	t.Helper()
	p, err := iam.ParsePolicy([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` +
		ghARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + cond + `}]}`))
	if err != nil {
		t.Fatal(err)
	}
	p.RoleARN = "arn:aws:iam::123456789012:role/example-deploy"
	return p
}

func mustClaims(t *testing.T, p iam.Policy, c input.Claims) iam.Result {
	t.Helper()
	r, err := Claims(p, c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ctx(env claims.Value) claims.Context {
	pv := func(v string) claims.Value { return claims.Value{Status: claims.Predicted, Values: []string{v}} }
	return claims.Context{
		Workflow: "w.yml", Job: "deploy", Event: "push", IDToken: workflow.IDTokenWrite, AWSStep: true,
		Claims: map[string]claims.Value{
			"sub":         pv("repo:example-org@1001/new-service@3003:ref:refs/heads/main"),
			"aud":         pv("sts.amazonaws.com"),
			"ref":         pv("refs/heads/main"),
			"environment": env,
			"workflow":    {Status: claims.Unknown},
		},
	}
}

func verdictOf(t *testing.T, p iam.Policy, c claims.Context) iam.Verdict {
	t.Helper()
	outs, err := Contexts(p, []claims.Context{c})
	if err != nil || outs[0].Result == nil {
		t.Fatalf("err %v, skipped %q", err, outs[0].Skipped)
	}
	return outs[0].Result.Verdict
}

func TestContextKeys(t *testing.T) {
	absent := claims.Value{Status: claims.Absent}
	cases := []struct {
		name string
		cond string
		env  claims.Value
		want iam.Verdict
	}{
		{"absent environment fails equals", `{"StringEquals":{"token.actions.githubusercontent.com:environment":"production"}}`, absent, iam.Deny},
		{"absent environment passes not equals", `{"StringNotEquals":{"token.actions.githubusercontent.com:environment":"production"}}`, absent, iam.Allow},
		{"unknown environment", `{"StringEquals":{"token.actions.githubusercontent.com:environment":"production"}}`, claims.Value{Status: claims.Unknown}, iam.VerdictUnkn},
		{"oaud maps to aud", `{"StringEquals":{"token.actions.githubusercontent.com:oaud":"sts.amazonaws.com"}}`, absent, iam.Allow},
		{"actor is not predicted", `{"StringEquals":{"token.actions.githubusercontent.com:actor":"octocat"}}`, absent, iam.VerdictUnkn},
		{"enterprise_id is not predicted", `{"StringEquals":{"token.actions.githubusercontent.com:enterprise_id":"1"}}`, absent, iam.VerdictUnkn},
		{"unknown workflow name", `{"StringEquals":{"token.actions.githubusercontent.com:workflow":"Deploy"}}`, absent, iam.VerdictUnkn},
	}
	for _, c := range cases {
		if got := verdictOf(t, policy(t, c.cond), ctx(c.env)); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestSkipped(t *testing.T) {
	p := policy(t, `{"StringLike":{"token.actions.githubusercontent.com:sub":"*"}}`)
	none := ctx(claims.Value{Status: claims.Absent})
	none.IDToken = workflow.IDTokenNone
	noStep := ctx(claims.Value{Status: claims.Absent})
	noStep.AWSStep = false
	outs, err := Contexts(p, []claims.Context{none, noStep})
	if err != nil {
		t.Fatal(err)
	}
	if outs[0].Skipped == "" || outs[1].Skipped == "" || outs[0].Result != nil {
		t.Errorf("not skipped: %+v", outs)
	}
	if s := Summarize(outs); s.Skipped != 2 {
		t.Errorf("summary %+v", s)
	}
}

func TestWorkLimitBeforeEvaluation(t *testing.T) {
	p := policy(t, `{"StringLike":{"token.actions.githubusercontent.com:sub":"*"}}`)
	n := MaxWork/p.Weight() + 1
	ctxs := make([]claims.Context, n)
	for i := range ctxs {
		ctxs[i] = ctx(claims.Value{Status: claims.Absent})
	}
	if _, err := Contexts(p, ctxs); !errors.Is(err, ErrTooMuchWork) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Contexts(p, ctxs[:n-1]); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
}

func TestClaimsMapping(t *testing.T) {
	p := policy(t, `{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"*"}}`)
	cases := []struct {
		name string
		c    input.Claims
		want iam.Verdict
	}{
		{"plain", input.Claims{"sub": "x", "aud": "sts.amazonaws.com"}, iam.Allow},
		{"azp wins for the aud key", input.Claims{"sub": "x", "aud": "sts.amazonaws.com", "azp": "other"}, iam.Deny},
		{"aud list", input.Claims{"sub": "x", "aud": []any{"sts.amazonaws.com"}}, iam.VerdictUnkn},
		{"aud missing", input.Claims{"sub": "x"}, iam.Deny},
	}
	for _, c := range cases {
		if got := mustClaims(t, p, c.c).Verdict; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	idp := policy(t, `{"StringEquals":{"token.actions.githubusercontent.com:repository_id":"3003","token.actions.githubusercontent.com:sub":"x"}}`)
	if got := mustClaims(t, idp, input.Claims{"sub": "x", "repository_id": 3003}).Verdict; got != iam.VerdictUnkn {
		t.Errorf("numeric repository_id: %s", got)
	}
	amr := policy(t, `{"ForAnyValue:StringEquals":{"token.actions.githubusercontent.com:amr":"authenticated"},"StringEquals":{"token.actions.githubusercontent.com:sub":"x"}}`)
	if got := mustClaims(t, amr, input.Claims{"sub": "x", "amr": []any{"authenticated"}}).Verdict; got != iam.Allow {
		t.Errorf("amr list: %s", got)
	}
	if got := mustClaims(t, amr, input.Claims{"sub": "x", "amr": "authenticated"}).Verdict; got != iam.VerdictUnkn {
		t.Errorf("amr string: %s", got)
	}
}

func TestSubFormatHint(t *testing.T) {
	legacy := policy(t, `{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/new-service:ref:refs/heads/main"}}`)
	r := mustClaims(t, legacy, input.Claims{"sub": "repo:example-org@1001/new-service@3003:ref:refs/heads/main"})
	if h := SubFormatHint(legacy, r.Statements[0].Conditions[0]); !strings.Contains(h, "legacy sub format") {
		t.Errorf("immutable claim vs legacy policy: %q", h)
	}
	r = mustClaims(t, legacy, input.Claims{"sub": "repo:example-org@1001/new-service@3003:pull_request"})
	if h := SubFormatHint(legacy, r.Statements[0].Conditions[0]); h != "" {
		t.Errorf("different suffix must not blame the format: %q", h)
	}
	imm := policy(t, `{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org@1001/new-service@3003:*"}}`)
	r = mustClaims(t, imm, input.Claims{"sub": "repo:example-org/new-service:ref:refs/heads/main"})
	if h := SubFormatHint(imm, r.Statements[0].Conditions[0]); !strings.Contains(h, "immutable sub format") {
		t.Errorf("legacy claim vs immutable policy: %q", h)
	}
}
