package iam

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// This file is an independent oracle for the documented IAM semantics,
// written for review round 1 (low 6). It shares no code with eval.go: globs
// go through regexp, logic is two-valued, and every request value is
// concrete. Whenever Evaluate decides (ALLOW or DENY), the oracle must agree.
// The rules it encodes, with their docs/rules.md IDs:
//   - an explicit Deny that applies wins; otherwise an Allow that applies
//     allows; otherwise the request is implicitly denied (EVAL-001, -002, -004);
//   - a statement applies when all its conditions are true: operators and keys
//     are ANDed, values for one key are ORed (COND-001);
//   - StringEquals is case sensitive, StringEqualsIgnoreCase is not, and both
//     compare literally (COND-002);
//   - StringLike: "*" matches any run of characters and "?" any one character
//     (COND-003);
//   - a positive operator is false and a negated one true when the key is
//     absent (COND-004); "...IfExists" is true when it is absent (COND-005);
//   - Null "true" holds when the key is absent, "false" when present (COND-006).

type oracleCond struct {
	op, key string
	values  []string
}

type oracleStmt struct {
	deny  bool
	conds []oracleCond
}

func oracleGlob(pattern, s string) bool {
	re := regexp.QuoteMeta(pattern)
	re = strings.ReplaceAll(re, `\*`, `.*`)
	re = strings.ReplaceAll(re, `\?`, `.`)
	return regexp.MustCompile(`^(?s:` + re + `)$`).MatchString(s)
}

func oracleCondTrue(c oracleCond, req map[string]string) bool {
	v, present := req[c.key]
	base := strings.TrimSuffix(c.op, "IfExists")
	if base != c.op && !present {
		return true
	}
	any := func(f func(p string) bool) bool {
		for _, p := range c.values {
			if f(p) {
				return true
			}
		}
		return false
	}
	switch base {
	case "Null":
		want := c.values[0] == "true"
		return want == !present
	case "StringEquals":
		return present && any(func(p string) bool { return p == v })
	case "StringNotEquals":
		return !present || !any(func(p string) bool { return p == v })
	case "StringEqualsIgnoreCase":
		return present && any(func(p string) bool { return strings.EqualFold(p, v) })
	case "StringNotEqualsIgnoreCase":
		return !present || !any(func(p string) bool { return strings.EqualFold(p, v) })
	case "StringLike":
		return present && any(func(p string) bool { return oracleGlob(p, v) })
	case "StringNotLike":
		return !present || !any(func(p string) bool { return oracleGlob(p, v) })
	}
	panic("oracle: unsupported operator " + c.op)
}

func oracleVerdict(stmts []oracleStmt, req map[string]string) Verdict {
	allowed := false
	for _, s := range stmts {
		applies := true
		for _, c := range s.conds {
			applies = applies && oracleCondTrue(c, req)
		}
		if applies && s.deny {
			return Deny
		}
		allowed = allowed || applies
	}
	if allowed {
		return Allow
	}
	return Deny
}

func TestDecidedVerdictsMatchOracle(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	ops := []string{"StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase",
		"StringLike", "StringNotLike", "StringEqualsIfExists", "StringNotEqualsIfExists", "StringLikeIfExists",
		"StringNotLikeIfExists", "Null"}
	keys := []string{"sub", "aud", "ref", "environment"}
	vals := []string{"a", "A", "b", "ab", "a*", "*", "?", "a?", "*b", "", "a.b", "[a]"}
	concrete := []string{"a", "A", "b", "ab", "aab", "", "a.b", "axb", "[a]", "absent"}
	pick := func(xs []string) string { return xs[rng.Intn(len(xs))] }
	decided := map[Verdict]int{}
	for iter := 0; iter < 4000; iter++ {
		var stmts []oracleStmt
		var docs []string
		for s := 0; s < 1+rng.Intn(3); s++ {
			st := oracleStmt{deny: rng.Intn(3) == 0}
			used := map[string]bool{}
			var parts []string
			for c := 0; c < 1+rng.Intn(3); c++ {
				op, key := pick(ops), pick(keys)
				if used[op] {
					continue
				}
				used[op] = true
				vs := []string{pick(vals), pick(vals)}
				if op == "Null" {
					vs = []string{[]string{"true", "false"}[rng.Intn(2)]}
				}
				st.conds = append(st.conds, oracleCond{op, key, vs})
				q := make([]string, len(vs))
				for i, v := range vs {
					q[i] = fmt.Sprintf("%q", v)
				}
				parts = append(parts, fmt.Sprintf(`"%s":{"token.actions.githubusercontent.com:%s":[%s]}`,
					op, key, strings.Join(q, ",")))
			}
			effect := "Allow"
			if st.deny {
				effect = "Deny"
			}
			stmts = append(stmts, st)
			docs = append(docs, stmt(effect, "{"+strings.Join(parts, ",")+"}"))
		}
		p := mustParse(t, doc(docs...))
		req := mapReq{}
		for _, k := range keys {
			if v := pick(concrete); v != "absent" {
				req[k] = v
			}
		}
		got := Evaluate(p, req).Verdict
		if got == VerdictUnkn {
			continue
		}
		want := oracleVerdict(stmts, req)
		if got != want {
			t.Fatalf("evaluator %s, oracle %s\nrequest %v\npolicy %s", got, want, req, doc(docs...))
		}
		decided[got]++
	}
	if decided[Allow] < 300 || decided[Deny] < 300 {
		t.Errorf("too few decided cases to compare: %v", decided)
	}
}
