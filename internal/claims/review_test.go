package claims

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

func parse(t *testing.T, src string) workflow.Workflow {
	t.Helper()
	w, err := workflow.Parse([]byte(src), "repo/.github/workflows/x.yml")
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func simpleFacts() input.RepoFacts {
	return input.RepoFacts{Owner: "example-org", Repo: "r", OwnerID: 1001, RepoID: 2002, CreatedAt: "2024-01-01"}
}

// explodingWorkflows builds a small input whose triggers × refs × jobs ×
// called-jobs product is far above MaxContexts.
func explodingWorkflows() (string, string) {
	var b strings.Builder
	b.WriteString("on:\n  push:\n    branches: [")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&b, "b%d,", i)
	}
	b.WriteString("main]\n  pull_request:\n  workflow_dispatch:\njobs:\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&b, "  j%d: {uses: example-platform/s/.github/workflows/c.yml@v1}\n", i)
	}
	var c strings.Builder
	c.WriteString("on: workflow_call\njobs:\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&c, "  c%d: {runs-on: x}\n", i)
	}
	return b.String(), c.String()
}

// Auditor F1: refuse before allocating, in bounded time and memory.
func TestContextCapBeforeAllocation(t *testing.T) {
	callerSrc, calledSrc := explodingWorkflows()
	if len(callerSrc)+len(calledSrc) > 8*1024 {
		t.Fatalf("fixture should stay small, got %d bytes", len(callerSrc)+len(calledSrc))
	}
	caller, called := parse(t, callerSrc), parse(t, calledSrc)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	out, err := Predict(simpleFacts(), []workflow.Workflow{caller},
		Options{Called: map[string]workflow.Workflow{"example-platform/s/.github/workflows/c.yml@v1": called}})
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrTooManyContexts) || out != nil {
		t.Fatalf("err = %v, %d contexts", err, len(out))
	}
	if elapsed > time.Second {
		t.Errorf("took %v", elapsed)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 1<<20 {
		t.Errorf("allocated %d bytes before refusing", alloc)
	}
	if strings.Contains(err.Error(), "b1") || strings.Contains(err.Error(), "example-platform") {
		t.Errorf("error echoes input: %v", err)
	}
}

func TestCountContextsGuards(t *testing.T) {
	many := make([]workflow.Job, MaxContexts+1)
	w := workflow.Workflow{On: []workflow.Trigger{{Event: "push"}}, Jobs: many}
	if _, err := countContexts([]workflow.Workflow{w}, nil); !errors.Is(err, ErrTooManyContexts) {
		t.Fatalf("jobs over cap: err = %v", err)
	}
	// Exactly at the cap is allowed.
	w.Jobs = make([]workflow.Job, MaxContexts)
	if n, err := countContexts([]workflow.Workflow{w}, nil); err != nil || n != MaxContexts {
		t.Fatalf("at cap: n=%d err=%v", n, err)
	}
	// Large counts on both sides must not overflow into a small number.
	branches := make([]string, MaxContexts)
	for i := range branches {
		branches[i] = "b"
	}
	w = workflow.Workflow{On: []workflow.Trigger{{Event: "push", Branches: branches}}, Jobs: make([]workflow.Job, MaxContexts)}
	if _, err := countContexts([]workflow.Workflow{w}, nil); !errors.Is(err, ErrTooManyContexts) {
		t.Fatalf("product over cap: err = %v", err)
	}
	// Several workflows add up.
	small := workflow.Workflow{On: []workflow.Trigger{{Event: "push"}}, Jobs: make([]workflow.Job, MaxContexts/2+1)}
	if _, err := countContexts([]workflow.Workflow{small, small}, nil); !errors.Is(err, ErrTooManyContexts) {
		t.Fatalf("sum over cap: err = %v", err)
	}
}

func TestCountMatchesPredict(t *testing.T) {
	for _, name := range []string{"deploy.yml", "release.yml", "call-shared.yml"} {
		w := load(t, callerDir+"/"+name)
		called := map[string]workflow.Workflow{sharedV2: load(t, libDir+"/aws-deploy.yml")}
		n, err := countContexts([]workflow.Workflow{w}, called)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Predict(facts(t), []workflow.Workflow{w}, Options{Called: called})
		if err != nil || len(out) != n {
			t.Fatalf("%s: count %d, predicted %d (%v)", name, n, len(out), err)
		}
	}
}

// Auditor F2: non-string scalars give UNKNOWN, never a silent default.
func TestNonStringScalarsAreUnknown(t *testing.T) {
	src := `name: 2024
on:
  push:
    branches: [main, 2024]
  workflow_dispatch:
permissions:
  id-token: write
jobs:
  env-int:
    environment: 2024
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with: {audience: 5}
  env-bool:
    environment: {name: true}
  uses-int:
    uses: 2024
`
	cs, err := Predict(simpleFacts(), []workflow.Workflow{parse(t, src)}, Options{Ref: "refs/heads/main"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if v := c.Claims["workflow"]; v.Status != Unknown || v.Rules[0] != "WF-001" {
			t.Errorf("%s: workflow = %+v", c.Job, v)
		}
		switch c.Job {
		case "env-int", "env-bool", "uses-int":
			if v := c.Claims["environment"]; v.Status != Unknown {
				t.Errorf("%s: environment = %+v", c.Job, v)
			}
			if v := c.Claims["sub"]; v.Status != Unknown {
				t.Errorf("%s: sub = %+v", c.Job, v)
			}
		}
		if c.Job == "env-int" {
			if v := c.Claims["aud"]; v.Status != Unknown || v.Rules[0] != "WF-001" {
				t.Errorf("aud = %+v", v)
			}
		}
		if c.Job == "uses-int" {
			if v := c.Claims["job_workflow_ref"]; v.Status != Unknown || v.Rules[0] != "WF-001" {
				t.Errorf("job_workflow_ref = %+v", v)
			}
		}
	}
	// Without --ref, branches [main, 2024] must not collapse to refs/heads/main.
	cs, _ = Predict(simpleFacts(), []workflow.Workflow{parse(t, src)}, Options{})
	for _, c := range cs {
		if c.Event == "push" {
			if r := c.Claims["ref"]; r.Status != Unknown || r.Rules[0] != "WF-001" {
				t.Fatalf("%s push ref = %+v", c.Job, r)
			}
		}
	}
}

func TestNonStringPermissionsAndTags(t *testing.T) {
	for _, line := range []string{"permissions: 5", "permissions: {id-token: 1}", "permissions: [id-token]"} {
		w := parse(t, "on: push\n"+line+"\njobs: {a: {}}\n")
		if w.Permissions.IDToken != workflow.IDTokenUnknown {
			t.Errorf("%s: %s", line, w.Permissions.IDToken)
		}
	}
	w := parse(t, "on:\n  push:\n    tags: 1.0\njobs: {a: {}}\n")
	if !w.On[0].FilterInvalid {
		t.Error("tags: 1.0 should be invalid")
	}
}

// B1: nested reusable workflows give at most write.
func TestNestedReusableIsAtMostWrite(t *testing.T) {
	caller := parse(t, "on:\n  push:\n    branches: [main]\njobs:\n  a:\n    uses: example-platform/s/.github/workflows/outer.yml@v1\n    permissions: {id-token: write}\n")
	outer := parse(t, "on: workflow_call\njobs:\n  inner:\n    uses: example-platform/s/.github/workflows/inner.yml@v1\n")
	cs, err := Predict(simpleFacts(), []workflow.Workflow{caller}, Options{Called: map[string]workflow.Workflow{
		"example-platform/s/.github/workflows/outer.yml@v1": outer}})
	if err != nil || len(cs) != 1 {
		t.Fatalf("%v %d", err, len(cs))
	}
	c := cs[0]
	if c.IDToken != workflow.IDTokenUnknown || !strings.Contains(strings.Join(c.Notes, " "), "at most write") {
		t.Fatalf("id-token %s notes %v", c.IDToken, c.Notes)
	}
	if v := c.Claims["job_workflow_ref"]; v.Status != Unknown || v.Rules[0] != "JWR-005" {
		t.Fatalf("jwr %+v", v)
	}
}

// B4: PERM-003, REF-002 variants, REF-004 without default_branch, fork note.
func TestRemainingRuleBranches(t *testing.T) {
	f := simpleFacts()
	cs, _ := Predict(f, []workflow.Workflow{parse(t, "on: push\njobs: {a: {}}\n")}, Options{})
	if cs[0].IDToken != workflow.IDTokenUnknown || cs[0].IDTokenRule != "PERM-003" {
		t.Errorf("PERM-003: %s %s", cs[0].IDToken, cs[0].IDTokenRule)
	}
	if r := cs[0].Claims["ref"]; r.Status != Unknown || r.Rules[0] != "REF-002" {
		t.Errorf("no filters: %+v", r)
	}
	cs, _ = Predict(f, []workflow.Workflow{parse(t, "on:\n  push:\n    branches-ignore: [wip]\njobs: {a: {}}\n")}, Options{})
	if r := cs[0].Claims["ref"]; r.Status != Unknown || r.Rules[0] != "REF-002" {
		t.Errorf("ignore: %+v", r)
	}
	cs, _ = Predict(f, []workflow.Workflow{parse(t, "on:\n  push:\n    branches: ['release/**', main]\njobs: {a: {}}\n")}, Options{})
	if len(cs) != 2 || cs[0].Claims["ref"].Status != Unknown || cs[1].Claims["ref"].Values[0] != "refs/heads/main" {
		t.Errorf("pattern + literal: %+v / %+v", cs[0].Claims["ref"], cs[1].Claims["ref"])
	}
	cs, _ = Predict(f, []workflow.Workflow{parse(t, "on: schedule\njobs: {a: {}}\n")}, Options{})
	if r := cs[0].Claims["ref"]; r.Status != Unknown || r.Rules[0] != "REF-004" {
		t.Errorf("schedule without default_branch: %+v", r)
	}
	cs, _ = Predict(f, []workflow.Workflow{parse(t, "on: pull_request\npermissions: {id-token: write}\njobs: {a: {}}\n")}, Options{})
	if !strings.Contains(strings.Join(cs[0].Notes, " "), "forks") {
		t.Errorf("fork note missing: %v", cs[0].Notes)
	}
}

// PR 2 follow-up (Auditor): null, empty or nameless values must be UNKNOWN,
// never "absent" with a predicted sub.
func TestNullAndEmptyValuesAreUnknown(t *testing.T) {
	jobs := map[string]string{
		"env-null":       "environment: null",
		"env-bare":       "environment:",
		"env-empty":      `environment: ""`,
		"env-no-name":    "environment: {x: 1}",
		"env-null-name":  "environment: {name: null}",
		"env-empty-name": `environment: {name: ""}`,
		"uses-null":      "uses: null",
		"uses-empty":     `uses: ""`,
	}
	var b strings.Builder
	b.WriteString("name: null\non:\n  push:\n    branches: [main]\npermissions:\n  id-token: write\njobs:\n")
	for id, line := range jobs {
		fmt.Fprintf(&b, "  %s:\n    %s\n", id, line)
	}
	b.WriteString("  plain:\n    runs-on: x\n")
	cs, err := Predict(simpleFacts(), []workflow.Workflow{parse(t, b.String())}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != len(jobs)+1 {
		t.Fatalf("got %d contexts", len(cs))
	}
	for _, c := range cs {
		if v := c.Claims["workflow"]; v.Status != Unknown || v.Rules[0] != "WF-001" {
			t.Errorf("%s: workflow = %+v (name: null)", c.Job, v)
		}
		if c.Job == "plain" {
			if v := c.Claims["environment"]; v.Status != Absent {
				t.Errorf("plain: environment = %+v", v)
			}
			if v := c.Claims["sub"]; v.Status != Predicted {
				t.Errorf("plain: sub = %+v", v)
			}
			continue
		}
		if v := c.Claims["environment"]; v.Status != Unknown {
			t.Errorf("%s: environment = %+v", c.Job, v)
		}
		if v := c.Claims["sub"]; v.Status != Unknown {
			t.Errorf("%s: sub = %+v", c.Job, v)
		}
		if strings.HasPrefix(c.Job, "uses-") {
			if v := c.Claims["job_workflow_ref"]; v.Status != Unknown || v.Rules[0] != "WF-001" {
				t.Errorf("%s: job_workflow_ref = %+v", c.Job, v)
			}
		}
	}
}

func TestCalledJobWithInvalidUsesIsNested(t *testing.T) {
	caller := parse(t, "on: push\njobs:\n  call:\n    uses: example-platform/s/.github/workflows/c.yml@v1\n    permissions: {id-token: write}\n")
	called, err := workflow.Parse([]byte("on: workflow_call\npermissions: {id-token: write}\njobs:\n  inner:\n    uses: null\n"), "c.yml")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := Predict(simpleFacts(), []workflow.Workflow{caller}, Options{Ref: "refs/heads/main",
		Called: map[string]workflow.Workflow{"example-platform/s/.github/workflows/c.yml@v1": called}})
	if err != nil {
		t.Fatal(err)
	}
	if c := cs[0]; c.IDToken != workflow.IDTokenUnknown || c.Claims["sub"].Status != Unknown {
		t.Errorf("called job with uses: null: id-token %s, sub %+v", c.IDToken, c.Claims["sub"])
	}
}
