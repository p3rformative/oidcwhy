package iam

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

const ghARN = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"

// mapReq is a request built from a map: missing keys are absent, a value of
// "?" is unknown, and "a|b" is ambiguous.
type mapReq map[string]string

func (m mapReq) Key(name string) KeyValue {
	v, ok := m[name]
	switch {
	case !ok:
		return KeyValue{Kind: Absent, Claim: name}
	case v == "?":
		return KeyValue{Kind: NotKnown, Claim: name}
	case strings.Contains(v, "|"):
		return KeyValue{Kind: Ambiguous, Claim: name, Values: strings.Split(v, "|")}
	case name == "amr":
		if v == "" {
			return KeyValue{Kind: Present, Claim: name}
		}
		return KeyValue{Kind: Present, Claim: name, Values: strings.Split(v, ",")}
	}
	return KeyValue{Kind: Present, Claim: name, Values: []string{v}}
}

var baseReq = mapReq{
	"aud": "sts.amazonaws.com",
	"sub": "repo:example-org/example-repo:ref:refs/heads/main",
	"ref": "refs/heads/main",
}

func mustParse(t *testing.T, doc string) Policy {
	t.Helper()
	p, err := ParsePolicy([]byte(doc))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, doc)
	}
	if p.RoleARN == "" {
		// The role lives in the provider's partition and account, as in a
		// normal single-account setup (POL-007).
		p.RoleARN = "arn:aws:iam::123456789012:role/example-deploy"
		if m := providerInDoc.FindStringSubmatch(doc); m != nil {
			p.RoleARN = "arn:" + m[1] + ":iam::" + m[2] + ":role/example-deploy"
		}
	}
	return p
}

var providerInDoc = regexp.MustCompile(`arn:(aws[a-z-]*):iam::([0-9]{12}):oidc-provider/`)

// stmt builds one GitHub statement with the given effect and condition block.
func stmt(effect, cond string) string {
	s := `{"Effect":"` + effect + `","Principal":{"Federated":"` + ghARN + `"},"Action":"sts:AssumeRoleWithWebIdentity"`
	if cond != "" {
		s += `,"Condition":` + cond
	}
	return s + "}"
}

func doc(stmts ...string) string {
	return `{"Version":"2012-10-17","Statement":[` + strings.Join(stmts, ",") + `]}`
}

const okCond = `{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:example-org/example-repo:ref:refs/heads/main"}}`

func verdict(t *testing.T, policy string, req Request) Verdict {
	t.Helper()
	return Evaluate(mustParse(t, policy), req).Verdict
}

// The AWS documentation example for GitHub (sub limited to one branch),
// with the synthetic account 123456789012.
func TestAWSDocExample(t *testing.T) {
	p := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + ghARN + `"},
	"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{
	"token.actions.githubusercontent.com:aud":"sts.amazonaws.com",
	"token.actions.githubusercontent.com:sub":"repo:org-name/repo-name:ref:refs/heads/demo"}}}]}`
	if v := verdict(t, p, mapReq{"aud": "sts.amazonaws.com", "sub": "repo:org-name/repo-name:ref:refs/heads/demo"}); v != Allow {
		t.Errorf("demo branch: %s", v)
	}
	if v := verdict(t, p, mapReq{"aud": "sts.amazonaws.com", "sub": "repo:org-name/repo-name:ref:refs/heads/main"}); v != Deny {
		t.Errorf("main branch: %s", v)
	}
}

func TestOperators(t *testing.T) {
	const sub = "token.actions.githubusercontent.com:sub"
	const env = "token.actions.githubusercontent.com:environment"
	cases := []struct {
		name string
		cond string
		req  mapReq
		want Verdict
	}{
		{"equals", `{"StringEquals":{"` + sub + `":"repo:example-org/example-repo:ref:refs/heads/main"}}`, baseReq, Allow},
		{"equals is case sensitive", `{"StringEquals":{"` + sub + `":"REPO:example-org/example-repo:ref:refs/heads/main"}}`, baseReq, Deny},
		{"equals has no wildcards", `{"StringEquals":{"` + sub + `":"repo:example-org/example-repo:*"}}`, baseReq, Deny},
		{"values are OR", `{"StringEquals":{"` + sub + `":["x","repo:example-org/example-repo:ref:refs/heads/main"]}}`, baseReq, Allow},
		{"keys are AND", `{"StringEquals":{"` + sub + `":"repo:example-org/example-repo:ref:refs/heads/main","token.actions.githubusercontent.com:aud":"other"}}`, baseReq, Deny},
		{"operators are AND", `{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"` + sub + `":"repo:other/*"}}`, baseReq, Deny},
		{"like star", `{"StringLike":{"` + sub + `":"repo:example-org/example-repo:*"}}`, baseReq, Allow},
		{"like question", `{"StringLike":{"` + sub + `":"repo:example-org/example-rep?:ref:refs/heads/main"}}`, baseReq, Allow},
		{"like whole string", `{"StringLike":{"` + sub + `":"example-org"}}`, baseReq, Deny},
		{"like needs wildcard for partial", `{"StringLike":{"` + sub + `":"repo:example-org/example-repo"}}`, baseReq, Deny},
		{"not equals is NOR", `{"StringNotEquals":{"` + sub + `":["a","repo:example-org/example-repo:ref:refs/heads/main"]}}`, baseReq, Deny},
		{"not equals none match", `{"StringNotEquals":{"` + sub + `":["a","b"]}}`, baseReq, Allow},
		{"not like", `{"StringNotLike":{"` + sub + `":"*:pull_request"}}`, baseReq, Allow},
		{"ignore case", `{"StringEqualsIgnoreCase":{"` + sub + `":"REPO:EXAMPLE-ORG/EXAMPLE-REPO:REF:REFS/HEADS/MAIN"}}`, baseReq, Allow},
		{"not equals ignore case", `{"StringNotEqualsIgnoreCase":{"` + sub + `":"REPO:EXAMPLE-ORG/EXAMPLE-REPO:REF:REFS/HEADS/MAIN"}}`, baseReq, Deny},
		{"ignore case non-ASCII", `{"StringEqualsIgnoreCase":{"` + env + `":"PRODUCCIÓN"}}`, mapReq{"environment": "producción"}, VerdictUnkn},
		{"key names ignore case", `{"StringEquals":{"Token.Actions.GitHubUserContent.com:SUB":"repo:example-org/example-repo:ref:refs/heads/main"}}`, baseReq, Allow},
		{"absent key is false", `{"StringEquals":{"` + env + `":"production"}}`, baseReq, Deny},
		{"absent key negated is true", `{"StringNotEquals":{"` + env + `":"production"}}`, baseReq, Allow},
		{"absent key IfExists is true", `{"StringEqualsIfExists":{"` + env + `":"production"}}`, baseReq, Allow},
		{"present key IfExists compares", `{"StringEqualsIfExists":{"` + env + `":"production"}}`, mapReq{"environment": "staging"}, Deny},
		{"null true on absent", `{"Null":{"` + env + `":"true"}}`, baseReq, Allow},
		{"null false on absent", `{"Null":{"` + env + `":"false"}}`, baseReq, Deny},
		{"null false on present", `{"Null":{"` + sub + `":"false"}}`, baseReq, Allow},
		{"ForAllValues absent", `{"ForAllValues:StringEquals":{"` + env + `":"production"}}`, baseReq, Allow},
		{"ForAnyValue absent", `{"ForAnyValue:StringEquals":{"` + env + `":"production"}}`, baseReq, Deny},
		{"amr ForAnyValue", `{"ForAnyValue:StringEquals":{"token.actions.githubusercontent.com:amr":"authenticated"}}`, mapReq{"amr": "authenticated,example"}, Allow},
		{"amr ForAllValues fails", `{"ForAllValues:StringEquals":{"token.actions.githubusercontent.com:amr":"authenticated"}}`, mapReq{"amr": "authenticated,example"}, Deny},
		{"amr ForAllValues not equals", `{"ForAllValues:StringNotEquals":{"token.actions.githubusercontent.com:amr":"x"}}`, mapReq{"amr": "authenticated,example"}, Allow},
		{"ambiguous all match", `{"StringLike":{"` + sub + `":"repo:example-org/*"}}`, mapReq{"sub": "repo:example-org/a:x|repo:example-org/b:y"}, Allow},
		{"ambiguous none match", `{"StringLike":{"` + sub + `":"repo:other/*"}}`, mapReq{"sub": "repo:example-org/a:x|repo:example-org/b:y"}, Deny},
		{"ambiguous mixed", `{"StringLike":{"` + sub + `":"repo:example-org/a:*"}}`, mapReq{"sub": "repo:example-org/a:x|repo:example-org/b:y"}, VerdictUnkn},
		{"unknown claim that does not decide", `{"StringEquals":{"` + sub + `":"nope","token.actions.githubusercontent.com:ref":"refs/heads/main"}}`, mapReq{"sub": "x", "ref": "?"}, Deny},
		{"unknown claim that decides", `{"StringEquals":{"token.actions.githubusercontent.com:ref":"refs/heads/main"}}`, mapReq{"ref": "?"}, VerdictUnkn},
	}
	for _, c := range cases {
		if got := verdict(t, doc(stmt("Allow", c.cond)), c.req); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestVersionAndVariables(t *testing.T) {
	cond := `{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:${aws:username}/*"}}`
	if v := verdict(t, doc(stmt("Allow", cond)), baseReq); v != VerdictUnkn {
		t.Errorf("2012-10-17 variable: %s", v)
	}
	old := `{"Version":"2008-10-17","Statement":[` + stmt("Allow", cond) + `]}`
	if v := verdict(t, old, baseReq); v != Deny {
		t.Errorf("2008-10-17 literal: %s", v)
	}
	if v := verdict(t, old, mapReq{"sub": "repo:${aws:username}/x"}); v != Allow {
		t.Errorf("2008-10-17 literal match: %s", v)
	}
}

func TestDenyLogic(t *testing.T) {
	denyMain := stmt("Deny", `{"StringEquals":{"token.actions.githubusercontent.com:ref":"refs/heads/main"}}`)
	allow := stmt("Allow", okCond)
	r := Evaluate(mustParse(t, doc(allow, denyMain)), baseReq)
	if r.Verdict != Deny || r.Rule != "EVAL-001" {
		t.Errorf("explicit deny: %+v", r)
	}
	r = Evaluate(mustParse(t, doc(allow, denyMain)), mapReq{"aud": baseReq["aud"], "sub": baseReq["sub"], "ref": "refs/heads/dev"})
	if r.Verdict != Allow || r.Rule != "EVAL-004" {
		t.Errorf("deny not applying: %+v", r)
	}
	r = Evaluate(mustParse(t, doc(allow, denyMain)), mapReq{"aud": baseReq["aud"], "sub": baseReq["sub"], "ref": "?"})
	if r.Verdict != VerdictUnkn {
		t.Errorf("deny unknown must block allow: %+v", r)
	}
	r = Evaluate(mustParse(t, doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:aud":"x"}}`), denyMain)),
		mapReq{"aud": "sts.amazonaws.com", "ref": "?"})
	if r.Verdict != Deny || r.Rule != "EVAL-002" {
		t.Errorf("unknown deny with no possible allow is still a deny: %+v", r)
	}
	r = Evaluate(mustParse(t, doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:aud":"x"}}`))), baseReq)
	if r.Verdict != Deny || r.Rule != "EVAL-002" {
		t.Errorf("implicit deny: %+v", r)
	}
}

func TestPrincipalAndAction(t *testing.T) {
	mk := func(principal, action string) string {
		return `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":` + principal + `,"Action":` + action + `,"Condition":` + okCond + `}}`
	}
	fed := `{"Federated":"` + ghARN + `"}`
	cases := []struct {
		name, principal, action string
		want                    Verdict
	}{
		{"github", fed, `"sts:AssumeRoleWithWebIdentity"`, Allow},
		{"action case", fed, `"STS:assumerolewithwebidentity"`, Allow},
		{"action wildcard", fed, `"sts:Assume*"`, Allow},
		{"action list", fed, `["sts:TagSession","sts:AssumeRoleWithWebIdentity"]`, Allow},
		{"other action", fed, `"sts:AssumeRole"`, Deny},
		{"bad action", fed, `[1]`, VerdictUnkn},
		{"gov partition", `{"Federated":"arn:aws-us-gov:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`, `"sts:AssumeRoleWithWebIdentity"`, Allow},
		{"aws principal", `{"AWS":"arn:aws:iam::123456789012:root"}`, `"sts:AssumeRoleWithWebIdentity"`, Deny},
		{"other provider", `{"Federated":"arn:aws:iam::123456789012:oidc-provider/example.com"}`, `"sts:AssumeRoleWithWebIdentity"`, Deny},
		{"custom issuer", `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com/example-enterprise"}`, `"sts:AssumeRoleWithWebIdentity"`, VerdictUnkn},
		{"bare host", `{"Federated":"token.actions.githubusercontent.com"}`, `"sts:AssumeRoleWithWebIdentity"`, VerdictUnkn},
		{"star", `"*"`, `"sts:AssumeRoleWithWebIdentity"`, VerdictUnkn},
	}
	for _, c := range cases {
		if got := verdict(t, mk(c.principal, c.action), baseReq); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

// The guarantee: anything oidcwhy does not support makes an otherwise
// allowing statement UNKNOWN, never ALLOW.
func TestUnsupportedIsNeverAllow(t *testing.T) {
	extra := []struct{ name, policy string }{
		{"unsupported operator", doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/example-repo:ref:refs/heads/main"},"NumericEquals":{"token.actions.githubusercontent.com:repository_id":"3003"}}`))},
		{"operator wrong case", doc(stmt("Allow", `{"stringequals":{"token.actions.githubusercontent.com:sub":"repo:example-org/example-repo:ref:refs/heads/main"}}`))},
		{"StringLikeIgnoreCase is not an operator", doc(stmt("Allow", `{"StringLikeIgnoreCase":{"token.actions.githubusercontent.com:sub":"*"}}`))},
		{"set operator with IfExists", doc(stmt("Allow", `{"ForAnyValue:StringEqualsIfExists":{"token.actions.githubusercontent.com:sub":"repo:example-org/example-repo:ref:refs/heads/main"}}`))},
		{"Null with IfExists", doc(stmt("Allow", `{"NullIfExists":{"token.actions.githubusercontent.com:sub":"false"}}`))},
		{"unlisted github key", doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:workflow_ref":"x"}}`))},
		{"unlisted github key negated", doc(stmt("Allow", `{"StringNotEquals":{"token.actions.githubusercontent.com:repo_property_team":"x"}}`))},
		{"global key", doc(stmt("Allow", `{"StringEquals":{"aws:SourceIp":"192.0.2.1"}}`))},
		{"sts key", doc(stmt("Allow", `{"StringLike":{"sts:RoleSessionName":"*"}}`))},
		{"set operator on single-valued key", doc(stmt("Allow", `{"ForAllValues:StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/*"}}`))},
		{"multivalued key without set operator", doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:amr":"authenticated"}}`))},
		{"policy variable", doc(stmt("Allow", `{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:${aws:PrincipalTag/org}/*"}}`))},
		{"numeric value", doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:repository_id":3003}}`))},
		{"empty values", doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:sub":[]}}`))},
		{"null value other than true/false", doc(stmt("Allow", `{"Null":{"token.actions.githubusercontent.com:sub":"yes"}}`))},
		{"key twice with different case", doc(stmt("Allow", `{"StringLike":{"token.actions.githubusercontent.com:sub":"*","TOKEN.actions.githubusercontent.com:sub":"*"}}`))},
		{"condition not an object", doc(stmt("Allow", `"StringEquals"`))},
		{"NotAction", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"` + ghARN + `"},"NotAction":"sts:AssumeRole","Condition":` + okCond + `}}`},
		{"Action and Resource", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"` + ghARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Resource":"*","Condition":` + okCond + `}}`},
		{"NotPrincipal", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + okCond + `}}`},
		{"no Principal", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Condition":` + okCond + `}}`},
		{"no Action", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"` + ghARN + `"},"Condition":` + okCond + `}}`},
		{"lowercase effect", `{"Version":"2012-10-17","Statement":{"Effect":"allow","Principal":{"Federated":"` + ghARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + okCond + `}}`},
		{"unrecognized effect next to allow", doc(stmt("Allow", okCond), stmt("deny", okCond))},
		{"long value", doc(stmt("Allow", `{"StringLike":{"token.actions.githubusercontent.com:sub":"`+strings.Repeat("*", MaxCompareLen+1)+`"}}`))},
		// Review round 1, F1: a Deny whose principal is "*" or not modeled
		// cannot be ruled out, and {"Federated":"*"} in an Allow is not a
		// GitHub provider ARN.
		{"Deny Federated star", doc(stmt("Allow", okCond), denyWith(`{"Federated":"*"}`))},
		{"Deny AWS account", doc(stmt("Allow", okCond), denyWith(`{"AWS":"arn:aws:iam::123456789012:root"}`))},
		{"Deny Service", doc(stmt("Allow", okCond), denyWith(`{"Service":"sts.amazonaws.com"}`))},
		{"Deny other provider", doc(stmt("Allow", okCond), denyWith(`{"Federated":"arn:aws:iam::123456789012:oidc-provider/example.com"}`))},
		{"Deny CanonicalUser", doc(stmt("Allow", okCond), denyWith(`{"CanonicalUser":"0123abcd"}`))},
		{"Allow Federated star", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"*"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + okCond + `}}`},
		{"Allow Federated star in list", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":["arn:aws:iam::123456789012:oidc-provider/example.com","*"]},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + okCond + `}}`},
		// Review round 1, F2: every spelling of a repeated key is marked, so
		// the order of the spellings cannot hide a Deny.
		{"Deny key twice, upper case first", doc(stmt("Allow", okCond), stmt("Deny", `{"StringEquals":{"TOKEN.actions.githubusercontent.com:sub":"zzz","token.actions.githubusercontent.com:sub":"repo:example-org/example-repo:ref:refs/heads/main"}}`))},
		{"Deny key twice, lower case first", doc(stmt("Allow", okCond), stmt("Deny", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"zzz","TOKEN.actions.githubusercontent.com:sub":"repo:example-org/example-repo:ref:refs/heads/main"}}`))},
	}
	withAMR := mapReq{"amr": "authenticated"}
	for k, v := range baseReq {
		withAMR[k] = v
	}
	for _, c := range extra {
		r := Evaluate(mustParse(t, c.policy), withAMR)
		if r.Verdict != VerdictUnkn {
			t.Errorf("%s: got %s, want UNKNOWN (%s)", c.name, r.Verdict, r.Reason)
		}
	}
	// "*" and {"AWS":"*"} cover all principals: in a Deny they make it apply
	// (DENY), never ALLOW (POL-003).
	for _, pr := range []string{`"*"`, `{"AWS":"*"}`, `{"AWS":["*"]}`} {
		if r := Evaluate(mustParse(t, doc(stmt("Allow", okCond), denyWith(pr))), withAMR); r.Verdict != Deny {
			t.Errorf("Deny %s: got %s, want DENY (%s)", pr, r.Verdict, r.Reason)
		}
	}
	// Unknown claim values in a deciding condition.
	for _, key := range []string{"actor", "actor_id", "enterprise_id", "email", "sub", "workflow"} {
		p := doc(stmt("Allow", `{"StringLike":{"token.actions.githubusercontent.com:`+key+`":"*"}}`))
		if v := verdict(t, p, mapReq{key: "?"}); v != VerdictUnkn {
			t.Errorf("unknown %s: %s", key, v)
		}
	}
}

// Soundness: a verdict reached with unknown claim values must hold for every
// concrete value those claims could take. Randomized with a fixed seed.
// denyWith is a Deny statement with the given principal and no condition.
func denyWith(principal string) string {
	return `{"Effect":"Deny","Principal":` + principal + `,"Action":"sts:AssumeRoleWithWebIdentity"}`
}

// Review round 1, F3: the provider ARN must be in the role's account.
func TestProviderAccount(t *testing.T) {
	other := strings.Replace(ghARN, "123456789012", "999999999999", 1)
	pol := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"` + other +
		`"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + okCond + `}}`
	getRole := func(roleARN string) Policy {
		t.Helper()
		p, err := ParsePolicy([]byte(`{"Role":{"Arn":"` + roleARN + `","AssumeRolePolicyDocument":` + pol + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		p    Policy
		want Verdict
	}{
		{"other account", getRole("arn:aws:iam::123456789012:role/example-deploy"), VerdictUnkn},
		{"same account", getRole("arn:aws:iam::999999999999:role/example-deploy"), Allow},
		{"other partition", getRole("arn:aws-us-gov:iam::999999999999:role/example-deploy"), VerdictUnkn},
	}
	plain, err := ParsePolicy([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, struct {
		name string
		p    Policy
		want Verdict
	}{"no role ARN", plain, VerdictUnkn})
	for _, c := range cases {
		r := Evaluate(c.p, baseReq)
		if r.Verdict != c.want {
			t.Errorf("%s: got %s, want %s (%s)", c.name, r.Verdict, c.want, r.Reason)
		}
		if c.want == VerdictUnkn && !strings.Contains(r.Statements[0].PrincipalReason, "POL-007") {
			t.Errorf("%s: reason does not cite POL-007: %s", c.name, r.Statements[0].PrincipalReason)
		}
	}
	// In a Deny, an unchecked account cannot rule the Deny out.
	p := mustParse(t, doc(stmt("Allow", okCond), denyWith(`{"Federated":"`+other+`"}`)))
	if v := Evaluate(p, baseReq).Verdict; v != VerdictUnkn {
		t.Errorf("Deny with provider in another account: %s", v)
	}
	// A Role.Arn that is not a role ARN leaves the account unknown.
	bad, err := ParsePolicy([]byte(`{"Role":{"Arn":"arn:aws:iam::999999999999:user/x","AssumeRolePolicyDocument":` + pol + `}}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := Evaluate(bad, baseReq); r.Verdict != VerdictUnkn || !strings.Contains(r.Statements[0].PrincipalReason, "Role.Arn is not an IAM role ARN") {
		t.Errorf("malformed Role.Arn: %s %s", r.Verdict, r.Statements[0].PrincipalReason)
	}
}

// Review round 1, lows 3 and 4: Version and Sid.
func TestVersionAndSid(t *testing.T) {
	for _, v := range []string{`"2012-10-17"`, `"2008-10-17"`} {
		if _, err := ParsePolicy([]byte(`{"Version":` + v + `,"Statement":[` + stmt("Allow", okCond) + `]}`)); err != nil {
			t.Errorf("Version %s: %v", v, err)
		}
	}
	if _, err := ParsePolicy([]byte(`{"Statement":[` + stmt("Allow", okCond) + `]}`)); err != nil {
		t.Errorf("no Version: %v", err)
	}
	for _, v := range []string{`"2099-01-01"`, `""`, `"2012-10-17 "`, `20121017`, `null`} {
		if _, err := ParsePolicy([]byte(`{"Version":` + v + `,"Statement":[` + stmt("Allow", okCond) + `]}`)); err == nil {
			t.Errorf("Version %s accepted", v)
		}
	}
	withSid := func(sid string) string { return strings.Replace(stmt("Allow", okCond), `{`, `{"Sid":"`+sid+`",`, 1) }
	if _, err := ParsePolicy([]byte(doc(withSid("A"), withSid("B")))); err != nil {
		t.Errorf("distinct Sids: %v", err)
	}
	if _, err := ParsePolicy([]byte(doc(withSid("A"), withSid("A")))); err == nil || !strings.Contains(err.Error(), "Sid") {
		t.Errorf("repeated Sid: %v", err)
	}
}

func TestUnknownIsSound(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	ops := []string{"StringEquals", "StringNotEquals", "StringLike", "StringNotLike", "StringEqualsIgnoreCase",
		"StringEqualsIfExists", "StringNotLikeIfExists", "Null", "ForAnyValue:StringEquals", "ForAllValues:StringLike"}
	keys := []string{"sub", "aud", "ref", "environment"}
	vals := []string{"a", "A", "b", "a*", "*", "?", "true", "false"}
	concrete := []string{"a", "A", "b", "ab", "", "absent"}
	pick := func(xs []string) string { return xs[rng.Intn(len(xs))] }
	decidedWithUnknowns := 0
	for iter := 0; iter < 3000; iter++ {
		var stmts []string
		for s := 0; s < 1+rng.Intn(3); s++ {
			var conds []string
			for c := 0; c < 1+rng.Intn(3); c++ {
				conds = append(conds, fmt.Sprintf(`"%s":{"token.actions.githubusercontent.com:%s":["%s","%s"]}`,
					pick(ops), pick(keys), pick(vals), pick(vals)))
			}
			effect := "Allow"
			if rng.Intn(3) == 0 {
				effect = "Deny"
			}
			// Duplicate operators in one Condition are invalid JSON for us; keep the first.
			seen, uniq := map[string]bool{}, []string{}
			for _, c := range conds {
				op := strings.SplitN(c, `"`, 3)[1]
				if !seen[op] {
					seen[op] = true
					uniq = append(uniq, c)
				}
			}
			stmts = append(stmts, stmt(effect, "{"+strings.Join(uniq, ",")+"}"))
		}
		p := mustParse(t, doc(stmts...))
		req := mapReq{}
		var unknownKeys []string
		for _, k := range keys {
			switch rng.Intn(3) {
			case 0:
				req[k] = "?"
				unknownKeys = append(unknownKeys, k)
			case 1:
				if v := pick(concrete); v != "absent" {
					req[k] = v
				}
			}
		}
		got := Evaluate(p, req).Verdict
		if got == VerdictUnkn {
			continue
		}
		if len(unknownKeys) > 0 {
			decidedWithUnknowns++
		}
		for trial := 0; trial < 20; trial++ {
			filled := mapReq{}
			for k, v := range req {
				filled[k] = v
			}
			for _, k := range unknownKeys {
				delete(filled, k)
				if v := pick(concrete); v != "absent" {
					filled[k] = v
				}
			}
			if v := Evaluate(p, filled).Verdict; v != got && v != VerdictUnkn {
				t.Fatalf("unsound: %s with unknowns, %s with %v\npolicy %s", got, v, filled, doc(stmts...))
			}
		}
	}
	if decidedWithUnknowns < 300 {
		t.Errorf("only %d cases decided despite unknown claims; the test is too weak", decidedWithUnknowns)
	}
}

func TestParsePolicy(t *testing.T) {
	good := doc(stmt("Allow", okCond))
	if _, err := ParsePolicy([]byte(`{"Role":{"AssumeRolePolicyDocument":` + good + `}}`)); err != nil {
		t.Errorf("get-role output: %v", err)
	}
	p, err := ParsePolicy([]byte(`{"Version":"2012-10-17","Statement":` + stmt("Allow", okCond) + `}`))
	if err != nil || len(p.Statements) != 1 {
		t.Errorf("single statement object: %v", err)
	}
	bad := map[string]string{
		"duplicate key":        `{"Version":"2012-10-17","Version":"2008-10-17","Statement":[]}`,
		"duplicate operator":   doc(`{"Effect":"Allow","Condition":{"StringLike":{"a":"b"},"StringLike":{"a":"c"}}}`),
		"not JSON":             "Version: 2012-10-17\n",
		"empty":                "  ",
		"array":                `[` + good + `]`,
		"no statement":         `{"Version":"2012-10-17"}`,
		"empty statement":      `{"Version":"2012-10-17","Statement":[]}`,
		"statement not object": `{"Version":"2012-10-17","Statement":["x"]}`,
		"unknown top level":    `{"Version":"2012-10-17","Statement":[` + stmt("Allow", okCond) + `],"Extra":1}`,
		"encoded document":     `{"AssumeRolePolicyDocument":"%7B%7D"}`,
		"trailing data":        good + `{}`,
		"deep nesting":         `{"Version":"2012-10-17","Statement":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`,
	}
	for name, d := range bad {
		if _, err := ParsePolicy([]byte(d)); err == nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), "2008") {
			t.Errorf("%s: error quotes input: %v", name, err)
		}
	}
	var many []string
	for i := 0; i <= MaxStatements; i++ {
		many = append(many, stmt("Allow", ""))
	}
	if _, err := ParsePolicy([]byte(doc(many...))); err == nil {
		t.Error("too many statements accepted")
	}
}

func TestParsePolicyRejectsTokens(t *testing.T) {
	enc := base64.RawURLEncoding
	tok := enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"x"}`)) + ".c2lnbmF0dXJl"
	for _, d := range []string{
		doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"`+tok+`"}}`)),
		// Escaped in JSON, so only the decoded value contains it.
		doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"\u0065`+tok[1:]+`"}}`)),
	} {
		_, err := ParsePolicy([]byte(d))
		if err == nil || strings.Contains(err.Error(), tok[1:20]) {
			t.Errorf("token not rejected or echoed: %v", err)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"*", "", true}, {"*", "abc", true}, {"a*c", "abbbc", true}, {"a*c", "abcd", false},
		{"a?c", "abc", true}, {"a?c", "ac", false}, {"", "", true}, {"", "a", false},
		{"*:pull_request", "repo:o/r:pull_request", true}, {"a*b*c", "aXbYc", true}, {"a*b*c", "aXcYb", false},
		{"?", "ñ", true},
		// A * in the value is an ordinary character (the old matcher treated
		// it as a literal match for the pattern's *, review round 1).
		{"*b", "*xb", true}, {"a*", "a*", true}, {"*", "*", true},
	}
	for _, c := range cases {
		if got := globNoBudget(c.p, c.s); got != c.want {
			t.Errorf("glob(%q, %q) = %v", c.p, c.s, got)
		}
	}
	start := time.Now()
	globNoBudget(strings.Repeat("*a", MaxCompareLen/2), strings.Repeat("a", MaxCompareLen))
	if d := time.Since(start); d > time.Second {
		t.Errorf("pathological glob took %v", d)
	}
}

func TestSubConditionNote(t *testing.T) {
	r := Evaluate(mustParse(t, doc(stmt("Allow", `{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}`))), baseReq)
	if len(r.Statements[0].Notes) == 0 || !strings.Contains(r.Statements[0].Notes[0], "POL-006") {
		t.Errorf("missing POL-006 note: %+v", r.Statements[0])
	}
}

// globNoBudget runs glob without a step limit.
func globNoBudget(p, s string) bool {
	m, _ := (*Budget)(nil).glob(p, s)
	return m
}

// Follow-up to the review of PR 3 (POL-003): a Deny that applies through "*" is
// still DENY, and the result says the reason is an inference.
func TestDenyStarInference(t *testing.T) {
	deny := func(principal, action, cond string) string {
		s := `{"Effect":"Deny","Principal":` + principal + `,"Action":"` + action + `"`
		if cond != "" {
			s += `,"Condition":` + cond
		}
		return s + "}"
	}
	const (
		assume = "sts:AssumeRoleWithWebIdentity"
		subEq  = `{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/example-repo:ref:refs/heads/main"}}`
		orgID  = `{"StringEquals":{"aws:PrincipalOrgID":"o-example12345"}}`
	)
	allow := stmt("Allow", okCond)
	arn := `"arn:aws:iam::123456789012:role/example-other"`
	for _, c := range []struct {
		name         string
		deny         string
		want         Verdict
		wantInferred bool
	}{
		{"star", deny(`"*"`, assume, ""), Deny, true},
		{"AWS star", deny(`{"AWS":"*"}`, assume, ""), Deny, true},
		{"AWS list with an ARN first", deny(`{"AWS":[`+arn+`,"*"]}`, assume, ""), Deny, true},
		{"star with a true sub condition", deny(`"*"`, assume, subEq), Deny, true},
		// aws:PrincipalOrgID is not a key of the web identity request: the
		// condition is UNKNOWN, so the Deny may apply and the result is UNKNOWN.
		{"star with aws:PrincipalOrgID", deny(`"*"`, assume, orgID), VerdictUnkn, true},
		// An Action that does not match: the Deny does not apply.
		{"star with another action", deny(`"*"`, "s3:GetObject", ""), Allow, true},
		// The GitHub provider ARN decides before "*" is reached: documented, not inferred.
		{"provider ARN before star", deny(`{"Federated":"`+ghARN+`","AWS":"*"}`, assume, ""), Deny, false},
	} {
		r := Evaluate(mustParse(t, doc(allow, c.deny)), withAMRReq())
		if r.Verdict != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, r.Verdict, r.Reason, c.want)
		}
		if got := r.Statements[1].PrincipalInferred; got != c.wantInferred {
			t.Errorf("%s: PrincipalInferred = %v, want %v", c.name, got, c.wantInferred)
		}
	}
	// An Allow with "*" is never ALLOW and is not an inference.
	r := Evaluate(mustParse(t, doc(`{"Effect":"Allow","Principal":"*","Action":"`+assume+`","Condition":`+okCond+`}`)), withAMRReq())
	if r.Verdict == Allow || r.Statements[0].PrincipalInferred {
		t.Errorf("Allow star: %s inferred=%v", r.Verdict, r.Statements[0].PrincipalInferred)
	}
}

func withAMRReq() Request {
	r := mapReq{"amr": "authenticated"}
	for k, v := range baseReq {
		r[k] = v
	}
	return r
}
