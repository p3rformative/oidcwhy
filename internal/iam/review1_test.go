package iam

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// Tests adopted from the R&D design for review round 1 (F1 T1–T12 and its
// property, F2 T1–T9, F3 T1–T11, F4 T1–T12). Where oidcwhy is more
// conservative than the design, the test asserts oidcwhy's behavior and says
// so. CLI-level cases are in internal/cli and internal/explain.

// deny is a Deny statement with the given principal, action and condition.
func deny(principal, action, cond string) string {
	s := `{"Effect":"Deny","Principal":` + principal + `,"Action":` + action
	if cond != "" {
		s += `,"Condition":` + cond
	}
	return s + "}"
}

const act = `"sts:AssumeRoleWithWebIdentity"`

func TestReviewF1PrincipalForms(t *testing.T) {
	allow := stmt("Allow", okCond)
	otherRepo := `{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/other:ref:refs/heads/main"}}`
	unknownCond := `{"StringEquals":{"token.actions.githubusercontent.com:environment":"prod"}}`
	cases := []struct {
		name   string
		stmts  []string
		req    Request
		want   Verdict
		reason string
	}{
		{"T1 Deny AWS star", []string{allow, deny(`{"AWS":"*"}`, act, "")}, baseReq, Deny, ""},
		{"T2 Deny bare star", []string{allow, deny(`"*"`, act, "")}, baseReq, Deny, ""},
		{"T3 Deny AWS star list", []string{allow, deny(`{"AWS":["*"]}`, act, "")}, baseReq, Deny, ""},
		{"T3 Deny AWS mixed list", []string{allow, deny(`{"AWS":["arn:aws:iam::123456789012:root","*"]}`, act, "")}, baseReq, Deny, ""},
		{"T4 Deny Federated star", []string{allow, deny(`{"Federated":"*"}`, act, "")}, baseReq, VerdictUnkn, ""},
		{"T5 Deny partial wildcard ARN", []string{allow, deny(`{"Federated":"arn:aws:iam::*:oidc-provider/token.actions.githubusercontent.com"}`, act, "")}, baseReq, VerdictUnkn, ""},
		{"T6 Deny star, condition false", []string{allow, deny(`{"AWS":"*"}`, act, otherRepo)}, baseReq, Allow, ""},
		{"T7 Deny star, other action", []string{allow, deny(`{"AWS":"*"}`, `"sts:AssumeRole"`, "")}, baseReq, Allow, ""},
		{"T8 Deny star, unknown claim", []string{allow, deny(`{"AWS":"*"}`, act, unknownCond)}, mapReq{"aud": baseReq["aud"], "sub": baseReq["sub"], "environment": "?"}, VerdictUnkn, ""},
		{"T9 Allow AWS star only", []string{strings.Replace(allow, `{"Federated":"`+ghARN+`"}`, `{"AWS":"*"}`, 1)}, baseReq, VerdictUnkn, ""},
		{"T10 Deny NotPrincipal", []string{allow, `{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":` + act + `}`}, baseReq, VerdictUnkn, ""},
		{"T11 Deny unknown principal key", []string{allow, deny(`{"Foo":"bar"}`, act, "")}, baseReq, VerdictUnkn, ""},
		// More conservative than the design (which says False): an AWS or
		// Service principal, or another provider, in a Deny is UNKNOWN.
		{"Deny AWS account (oidcwhy: UNKNOWN)", []string{allow, deny(`{"AWS":"arn:aws:iam::123456789012:root"}`, act, "")}, baseReq, VerdictUnkn, ""},
		{"Deny other provider (oidcwhy: UNKNOWN)", []string{allow, deny(`{"Federated":"accounts.google.com"}`, act, "")}, baseReq, VerdictUnkn, ""},
		// More conservative than the design (False): an empty principal.
		{"Deny empty principal (oidcwhy: UNKNOWN)", []string{allow, deny(`{}`, act, "")}, baseReq, VerdictUnkn, ""},
		{"Allow empty principal (oidcwhy: UNKNOWN)", []string{strings.Replace(allow, `{"Federated":"`+ghARN+`"}`, `{}`, 1)}, baseReq, VerdictUnkn, ""},
		{"Allow Service principal", []string{strings.Replace(allow, `{"Federated":"`+ghARN+`"}`, `{"Service":"sts.amazonaws.com"}`, 1)}, baseReq, Deny, ""},
		{"Allow unknown Federated text", []string{strings.Replace(allow, `{"Federated":"`+ghARN+`"}`, `{"Federated":"example"}`, 1)}, baseReq, VerdictUnkn, ""},
		{"Allow unknown principal key", []string{strings.Replace(allow, `{"Federated":"`+ghARN+`"}`, `{"Foo":"`+ghARN+`"}`, 1)}, baseReq, VerdictUnkn, ""},
		{"Allow GitHub ARN or unknown is ALLOW", []string{strings.Replace(allow, `{"Federated":"`+ghARN+`"}`, `{"Federated":["example","`+ghARN+`"]}`, 1)}, baseReq, Allow, ""},
	}
	for _, c := range cases {
		got := Evaluate(mustParse(t, doc(c.stmts...)), c.req)
		if got.Verdict != c.want {
			t.Errorf("%s: got %s, want %s (%s)", c.name, got.Verdict, c.want, got.Reason)
		}
		// T12: the order of the statements does not change the verdict.
		rev := make([]string, len(c.stmts))
		for i, s := range c.stmts {
			rev[len(c.stmts)-1-i] = s
		}
		if r := Evaluate(mustParse(t, doc(rev...)), c.req); r.Verdict != got.Verdict {
			t.Errorf("T12 %s: reversed order gives %s, not %s", c.name, r.Verdict, got.Verdict)
		}
	}
}

// F1 property: (1) adding a Deny with an all-principals form, no Condition
// and a matching Action to a policy whose Allow applies never gives ALLOW;
// (2) for random Principal values, a Deny's principal is False only if every
// entry is on a False branch. In oidcwhy no entry is False in a Deny, so a
// Deny's principal is never False.
func TestReviewF1Property(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for _, star := range []string{`"*"`, `{"AWS":"*"}`, `{"AWS":["*"]}`} {
		for i := 0; i < 50; i++ {
			allowCond := okCond
			if rng.Intn(2) == 0 {
				allowCond = `{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/*"}}`
			}
			stmts := []string{stmt("Allow", allowCond), deny(star, act, "")}
			rng.Shuffle(len(stmts), func(a, b int) { stmts[a], stmts[b] = stmts[b], stmts[a] })
			if v := Evaluate(mustParse(t, doc(stmts...)), baseReq).Verdict; v == Allow {
				t.Fatalf("ALLOW with a Deny for %s", star)
			}
		}
	}
	alphabet := []string{"*", "?", ":", "a", "AWS", "Federated", "Foo"}
	word := func() string {
		var b strings.Builder
		for n := rng.Intn(4); n >= 0; n-- {
			b.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		return b.String()
	}
	for i := 0; i < 3000; i++ {
		entries := map[string][]string{}
		for n := rng.Intn(3); n >= 0; n-- {
			k := []string{"AWS", "Federated", "Service", "CanonicalUser", "Foo", word()}[rng.Intn(6)]
			entries[k] = append(entries[k], word())
		}
		pb, _ := json.Marshal(entries)
		var v any
		if err := json.Unmarshal(pb, &v); err != nil {
			t.Fatal(err)
		}
		for _, effect := range []string{"Deny", "Allow"} {
			st := Statement{Effect: effect, Principal: parsePrincipal(v)}
			r, _ := evalPrincipal(Policy{RoleARN: "arn:aws:iam::123456789012:role/r"}, st)
			if effect == "Deny" && r == False {
				t.Fatalf("Deny principal %s is False", pb)
			}
			if effect == "Allow" && r == True {
				t.Fatalf("Allow principal %s from the random alphabet is True", pb)
			}
		}
	}
}

func TestReviewF2Spellings(t *testing.T) {
	allow := stmt("Allow", okCond)
	sub := "repo:example-org/example-repo:ref:refs/heads/main"
	two := func(op, a, b string) string {
		return `{"` + op + `":{"token.actions.githubusercontent.com:sub":"` + a + `","TOKEN.actions.githubusercontent.com:SUB":"` + b + `"}}`
	}
	reqSub := func(v string) mapReq { return mapReq{"aud": baseReq["aud"], "sub": v} }
	cases := []struct {
		name  string
		stmts []string
		req   Request
		want  Verdict
	}{
		{"T1 claim is B", []string{allow, stmt("Deny", two("StringEquals", "zzz", sub))}, reqSub(sub), VerdictUnkn},
		{"T2 claim is A", []string{allow, stmt("Deny", two("StringEquals", sub, "zzz"))}, reqSub(sub), VerdictUnkn},
		{"T3 claim is neither", []string{allow, stmt("Deny", two("StringEquals", "x", "y"))}, reqSub(sub), VerdictUnkn},
		{"T4 three spellings", []string{allow, stmt("Deny", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"x","Token.actions.githubusercontent.com:Sub":"`+sub+`","TOKEN.ACTIONS.GITHUBUSERCONTENT.COM:SUB":"y"}}`)}, reqSub(sub), VerdictUnkn},
		{"T5 Allow with two spellings", []string{stmt("Allow", two("StringEquals", sub, sub))}, reqSub(sub), VerdictUnkn},
		{"T6 other condition false", []string{allow, stmt("Deny", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"x","TOKEN.actions.githubusercontent.com:SUB":"y","token.actions.githubusercontent.com:aud":"other"}}`)}, reqSub(sub), Allow},
		{"T7 spellings under two operators", []string{allow, stmt("Deny", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"x"},"StringLike":{"TOKEN.actions.githubusercontent.com:SUB":"*"}}`)}, reqSub(sub), VerdictUnkn},
		{"T8 same spelling under two operators", []string{allow, stmt("Deny", `{"StringEquals":{"token.actions.githubusercontent.com:sub":"x"},"StringLike":{"token.actions.githubusercontent.com:sub":"*"}}`)}, reqSub(sub), Allow},
	}
	for _, c := range cases {
		if got := Evaluate(mustParse(t, doc(c.stmts...)), c.req); got.Verdict != c.want {
			t.Errorf("%s: got %s, want %s (%s)", c.name, got.Verdict, c.want, got.Reason)
		}
	}
	// T9: the Access Analyzer code is in the reason, for every spelling.
	r := Evaluate(mustParse(t, doc(allow, stmt("Deny", two("StringEquals", "zzz", sub)))), reqSub(sub))
	for _, c := range r.Statements[1].Conditions {
		if !strings.Contains(c.Reason, "DUPLICATE_KEYS_WITH_DIFFERENT_CASE") || c.Rule != "COND-009" {
			t.Errorf("T9: %s %s: %s %s", c.Operator, c.Key, c.Rule, c.Reason)
		}
	}
}

func TestReviewF3Account(t *testing.T) {
	prov := func(part, acct string) string {
		return "arn:" + part + ":iam::" + acct + ":oidc-provider/token.actions.githubusercontent.com"
	}
	allowFor := func(provider string) string {
		return strings.Replace(stmt("Allow", okCond), ghARN, provider, 1)
	}
	getRole := func(roleARN string, stmts ...string) Policy {
		t.Helper()
		p, err := ParsePolicy([]byte(`{"Role":{"Arn":"` + roleARN + `","AssumeRolePolicyDocument":` + doc(stmts...) + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := func(stmts ...string) Policy {
		t.Helper()
		p, err := ParsePolicy([]byte(doc(stmts...)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	role := "arn:aws:iam::123456789012:role/r"
	cases := []struct {
		name string
		p    Policy
		want Verdict
	}{
		{"T1 same account", getRole(role, allowFor(prov("aws", "123456789012"))), Allow},
		{"T2 other account", getRole(role, allowFor(prov("aws", "999999999999"))), VerdictUnkn},
		{"T3 policy only", plain(allowFor(prov("aws", "123456789012"))), VerdictUnkn},
		{"T4 aws-cn both", getRole("arn:aws-cn:iam::123456789012:role/r", allowFor(prov("aws-cn", "123456789012"))), Allow},
		{"T5 aws-cn provider, aws role", getRole(role, allowFor(prov("aws-cn", "123456789012"))), VerdictUnkn},
		{"T6 aws-iso provider", getRole(role, allowFor(prov("aws-iso", "123456789012"))), VerdictUnkn},
		{"T7 malformed Role.Arn (11 digits)", getRole("arn:aws:iam::12345678901:role/r", allowFor(prov("aws", "123456789012"))), VerdictUnkn},
		{"T7 malformed Role.Arn (no role/)", getRole("arn:aws:iam::123456789012:user/r", allowFor(prov("aws", "123456789012"))), VerdictUnkn},
		{"T9 Deny other account", getRole(role, allowFor(prov("aws", "123456789012")), deny(`{"Federated":"`+prov("aws", "999999999999")+`"}`, act, "")), VerdictUnkn},
		{"T10 Deny same account", getRole(role, allowFor(prov("aws", "123456789012")), deny(`{"Federated":"`+prov("aws", "123456789012")+`"}`, act, "")), Deny},
		{"T11 host with other case", getRole(role, allowFor("arn:aws:iam::123456789012:oidc-provider/Token.actions.githubusercontent.com")), VerdictUnkn},
	}
	for _, c := range cases {
		r := Evaluate(c.p, baseReq)
		if r.Verdict != c.want {
			t.Errorf("%s: got %s, want %s (%s)", c.name, r.Verdict, c.want, r.Reason)
		}
	}
	// T2 and T7 explain themselves with POL-007.
	for _, p := range []Policy{cases[1].p, cases[6].p} {
		if why := Evaluate(p, baseReq).Statements[0].PrincipalReason; !strings.Contains(why, "POL-007") {
			t.Errorf("reason without POL-007: %s", why)
		}
	}
}

// F4 T1: an exhausted budget gives "not ok", never a match, and every later
// comparison, even a trivial one, is not ok too.
func TestReviewF4BudgetExhaustion(t *testing.T) {
	b := NewBudget(10_000)
	pat := "*" + strings.Repeat("a", 1020) + "b*"
	if m, ok := b.glob(pat, strings.Repeat("a", 2048)); ok || m {
		t.Fatalf("adversarial pair: match=%v ok=%v, want not ok", m, ok)
	}
	if m, ok := b.glob("a", "a"); ok || m {
		t.Fatalf("after exhaustion: match=%v ok=%v", m, ok)
	}
}

// F4 T2: with the budget exhausted, a Deny with StringLike or StringNotLike
// never lets ALLOW through.
func TestReviewF4BudgetInDeny(t *testing.T) {
	long := strings.Repeat("a", 2000)
	req := mapReq{"aud": baseReq["aud"], "sub": baseReq["sub"], "ref": long}
	for _, op := range []string{"StringLike", "StringNotLike"} {
		p := mustParse(t, doc(stmt("Allow", okCond),
			stmt("Deny", `{"`+op+`":{"token.actions.githubusercontent.com:ref":"*`+strings.Repeat("a", 1000)+`b*"}}`)))
		r := EvaluateWithBudget(p, req, NewBudget(5_000))
		if r.Verdict == Allow || !r.BudgetExhausted {
			t.Errorf("%s: %s, budget exhausted %v", op, r.Verdict, r.BudgetExhausted)
		}
	}
}

// F4 T7: a value longer than MaxCompareLen is UNKNOWN.
func TestReviewF4LongValue(t *testing.T) {
	req := mapReq{"aud": baseReq["aud"], "sub": strings.Repeat("a", MaxCompareLen+1)}
	p := mustParse(t, doc(stmt("Allow", `{"StringLike":{"token.actions.githubusercontent.com:sub":"*"}}`)))
	if v := Evaluate(p, req).Verdict; v != VerdictUnkn {
		t.Errorf("got %s", v)
	}
}

// dpGlob is a reference matcher by dynamic programming over runes.
func dpGlob(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	prev := make([]bool, len(t)+1)
	prev[0] = true
	for i := 1; i <= len(p); i++ {
		cur := make([]bool, len(t)+1)
		if p[i-1] == '*' {
			cur[0] = prev[0]
		}
		for j := 1; j <= len(t); j++ {
			switch p[i-1] {
			case '*':
				cur[j] = prev[j] || cur[j-1]
			case '?':
				cur[j] = prev[j-1]
			default:
				cur[j] = prev[j-1] && p[i-1] == t[j-1]
			}
		}
		prev = cur
	}
	return prev[len(t)]
}

// naiveGlob is the matcher without the linear prefilters: the plain greedy
// loop that backtracks to the last *.
func naiveGlob(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && p[pi] != '*' && (p[pi] == '?' || p[pi] == t[ti]):
			pi, ti = pi+1, ti+1
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// F4 T8 and T9: the budgeted matcher agrees with the DP reference and with
// the matcher without prefilters on 200,000 random pairs, including * in the
// value and non-ASCII runes.
func TestReviewF4GlobMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	pa := []rune("ab*?é")
	ta := []rune("abé*")
	gen := func(alpha []rune, max int) string {
		r := make([]rune, rng.Intn(max+1))
		for i := range r {
			r[i] = alpha[rng.Intn(len(alpha))]
		}
		return string(r)
	}
	for i := 0; i < 200_000; i++ {
		p, s := gen(pa, 8), gen(ta, 8)
		got, ok := NewBudget(1<<40).glob(p, s)
		if !ok {
			t.Fatal("unbounded budget ran out")
		}
		if want := dpGlob(p, s); got != want {
			t.Fatalf("glob(%q, %q) = %v, DP says %v", p, s, got, want)
		}
		if n := naiveGlob(p, s); got != n {
			t.Fatalf("glob(%q, %q) = %v, without prefilters %v", p, s, got, n)
		}
	}
}

// F4 T11: ? against non-ASCII text is UNKNOWN; * alone is not affected.
func TestReviewF4QuestionMarkNonASCII(t *testing.T) {
	req := mapReq{"aud": baseReq["aud"], "sub": "repo:example-org/café:ref:refs/heads/main"}
	q := mustParse(t, doc(stmt("Allow", `{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/caf?:*"}}`)))
	if v := Evaluate(q, req).Verdict; v != VerdictUnkn {
		t.Errorf("? with non-ASCII: %s", v)
	}
	star := mustParse(t, doc(stmt("Allow", `{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/*"}}`)))
	if v := Evaluate(star, req).Verdict; v != Allow {
		t.Errorf("* with non-ASCII: %s", v)
	}
}

// F4 T12: the same input gives the same results, including where a shared
// budget runs out.
func TestReviewF4Deterministic(t *testing.T) {
	p := mustParse(t, doc(stmt("Allow", okCond),
		stmt("Deny", `{"StringLike":{"token.actions.githubusercontent.com:ref":"*`+strings.Repeat("a", 1000)+`b*"}}`)))
	run := func() []Result {
		b := NewBudget(3_000_000)
		var out []Result
		for i := 0; i < 20; i++ {
			req := mapReq{"aud": baseReq["aud"], "sub": baseReq["sub"], "ref": fmt.Sprintf("%s%d", strings.Repeat("a", 2000), i)}
			out = append(out, EvaluateWithBudget(p, req, b))
		}
		return out
	}
	a, b := run(), run()
	if !reflect.DeepEqual(a, b) {
		t.Fatal("results differ between identical runs")
	}
	exhausted := 0
	for _, r := range a {
		if r.BudgetExhausted {
			exhausted++
		}
	}
	if exhausted == 0 || exhausted == len(a) {
		t.Fatalf("expected the budget to run out part way, got %d of %d", exhausted, len(a))
	}
}

func TestPolicySizeLimit(t *testing.T) {
	big := `{"StringLike":{"token.actions.githubusercontent.com:sub":["` + strings.Repeat("a", MaxPolicyChars) + `"]}}`
	if _, err := ParsePolicy([]byte(doc(stmt("Allow", big)))); err == nil || !strings.Contains(err.Error(), "8192") {
		t.Errorf("oversized policy: %v", err)
	}
	// Whitespace does not count.
	padded := strings.Replace(doc(stmt("Allow", okCond)), ",", ",\n"+strings.Repeat(" ", 10000), -1)
	if _, err := ParsePolicy([]byte(padded)); err != nil {
		t.Errorf("whitespace counted: %v", err)
	}
}
