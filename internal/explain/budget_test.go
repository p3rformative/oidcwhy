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

// slowPolicy mirrors the review's DoS input: n StringLike patterns of the
// form "*aaaa…bNN", each 1023 characters, which cost len(pattern)×len(value)
// against a long claim value.
func slowPolicy(t *testing.T, n int) iam.Policy {
	t.Helper()
	vals := make([]string, n)
	for i := range vals {
		vals[i] = fmt.Sprintf(`"*%sb%02d"`, strings.Repeat("a", 1020), i)
	}
	return policy(t, `{"StringLike":{"token.actions.githubusercontent.com:sub":[`+strings.Join(vals, ",")+`]}}`)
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
	p := slowPolicy(t, 50)
	cs := make([]claims.Context, 40)
	for i := range cs {
		cs[i] = ctx(claims.Value{Status: claims.Absent})
		cs[i].Claims["sub"] = claims.Value{Status: claims.Predicted, Values: []string{long}}
	}
	var err1, err2 error
	d, mem := measure(func() {
		_, err1 = Contexts(p, cs)
		_, err2 = Claims(p, input.Claims{"sub": long})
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
	// Just under the budget: 23 patterns against one 2040-character value.
	long := strings.Repeat("a", 2040)
	p := slowPolicy(t, 23)
	c := input.Claims{"sub": long}
	if cost := p.Cost(claimsRequest{c}, MaxCompareSteps); cost > MaxCompareSteps || cost < MaxCompareSteps/2 {
		t.Fatalf("cost %d should be just under %d", cost, MaxCompareSteps)
	}
	var r iam.Result
	var err error
	d, mem := measure(func() { r, err = Claims(p, c) })
	if err != nil || r.Verdict != iam.Deny {
		t.Fatalf("got %v %v", r.Verdict, err)
	}
	if d > 2*time.Second || mem > 64<<20 {
		t.Fatalf("worst case under budget took %v and %d bytes", d, mem)
	}
}

func TestCostSaturates(t *testing.T) {
	p := slowPolicy(t, 50)
	c := claimsRequest{input.Claims{"sub": strings.Repeat("a", 2040)}}
	if got := p.Cost(c, 10); got != 11 {
		t.Fatalf("Cost with limit 10 = %d, want 11", got)
	}
}
