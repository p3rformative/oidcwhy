package explain

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
)

// slowPatterns mirrors the review's DoS input within the IAM size limit:
// n patterns of the form "*aaaa…bNN*", each 1024 characters. The trailing *
// defeats the suffix prefilter, so each costs about len(pattern)×len(value)
// against a long claim value. Seven fit in 8,192 characters.
func slowPatterns(n int) string {
	vals := make([]string, n)
	for i := range vals {
		vals[i] = fmt.Sprintf(`"*%sb%02d*"`, strings.Repeat("a", 1020), i)
	}
	return "[" + strings.Join(vals, ",") + "]"
}

func slowSubPolicy(t *testing.T, n int) iam.Policy {
	t.Helper()
	return policy(t, `{"StringLike":{"token.actions.githubusercontent.com:sub":`+slowPatterns(n)+`}}`)
}

func slowAMRPolicy(t *testing.T, n int) iam.Policy {
	t.Helper()
	return policy(t, `{"ForAnyValue:StringLike":{"token.actions.githubusercontent.com:amr":`+slowPatterns(n)+`}}`)
}

func amrClaims(n, size int) input.Claims {
	amr := make([]any, n)
	for i := range amr {
		amr[i] = strings.Repeat("a", size)
	}
	return input.Claims{"sub": "repo:example-org/r:ref:refs/heads/main", "amr": amr}
}

// measure runs f and reports wall time and bytes allocated.
func measure(f func()) (time.Duration, uint64) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	f()
	d := time.Since(start)
	runtime.ReadMemStats(&after)
	return d, after.TotalAlloc - before.TotalAlloc
}

func TestCompareBudgetRejectsBeforeEvaluating(t *testing.T) {
	long := strings.Repeat("a", 2040)
	p := slowSubPolicy(t, 7)
	cs := make([]claims.Context, 40)
	for i := range cs {
		cs[i] = ctx(claims.Value{Status: claims.Absent})
		cs[i].Claims["sub"] = claims.Value{Status: claims.Predicted, Values: []string{long}}
	}
	var err1, err2 error
	d, mem := measure(func() {
		_, err1 = Contexts(p, cs)
		_, err2 = Claims(slowAMRPolicy(t, 7), amrClaims(30, 2000))
	})
	if !errors.Is(err1, ErrTooCostly) || !errors.Is(err2, ErrTooCostly) {
		t.Fatalf("errors %v / %v, want ErrTooCostly", err1, err2)
	}
	if d > 500*time.Millisecond || mem > 16<<20 {
		t.Fatalf("rejection took %v and %d bytes; it must not evaluate", d, mem)
	}
	if strings.Contains(ErrTooCostly.Error(), "aaaa") {
		t.Fatal("message must be generic")
	}
}

func TestCompareBudgetBoundsWorstCaseTime(t *testing.T) {
	// Just under the budget: 7 patterns against three 2040-character values.
	p := slowAMRPolicy(t, 7)
	c := amrClaims(3, 2040)
	if cost := p.Cost(claimsRequest{c}, MaxCompareSteps); cost > MaxCompareSteps || cost < MaxCompareSteps/2 {
		t.Fatalf("cost %d should be just under %d", cost, MaxCompareSteps)
	}
	var r iam.Result
	var err error
	d, mem := measure(func() { r, err = Claims(p, c) })
	if err != nil || r.Verdict != iam.Deny {
		t.Fatalf("got %v %v", r.Verdict, err)
	}
	if d > worstCaseTimeLimit || mem > 64<<20 {
		t.Fatalf("worst case under budget took %v (limit %v, race detector: %v) and %d bytes", d, worstCaseTimeLimit, raceEnabled, mem)
	}
}

func TestCostSaturates(t *testing.T) {
	p := slowSubPolicy(t, 7)
	c := claimsRequest{input.Claims{"sub": strings.Repeat("a", 2040)}}
	if got := p.Cost(c, 10); got != 11 {
		t.Fatalf("Cost with limit 10 = %d, want 11", got)
	}
}

// The glob step budget is shared by all contexts of a run, and results left
// UNKNOWN by it are counted.
func TestSharedBudgetIsCounted(t *testing.T) {
	outs := []Outcome{
		{Result: &iam.Result{Verdict: iam.VerdictUnkn, BudgetExhausted: true}},
		{Result: &iam.Result{Verdict: iam.VerdictUnkn}},
		{Result: &iam.Result{Verdict: iam.Deny, BudgetExhausted: true}},
	}
	if s := Summarize(outs); s.Unknown != 2 || s.BudgetExhausted != 1 {
		t.Fatalf("summary %+v", s)
	}
}
