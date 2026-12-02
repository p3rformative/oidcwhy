package claims

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

const (
	callerDir = "../../testdata/workflows/caller/.github/workflows"
	libDir    = "../../testdata/workflows/library/.github/workflows"
	sharedV2  = "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2"
)

func load(t *testing.T, path string) workflow.Workflow {
	t.Helper()
	data, err := input.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := workflow.Parse(data, path)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func facts(t *testing.T) input.RepoFacts {
	t.Helper()
	f, err := input.LoadRepoFacts("../../testdata/repofacts/new-service-full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func find(t *testing.T, cs []Context, job, called, event, ref string) Context {
	t.Helper()
	for _, c := range cs {
		r := c.Claims["ref"]
		got := ""
		if r.Status == Predicted {
			got = r.Values[0]
		}
		if c.Job == job && c.CalledJob == called && c.Event == event && got == ref {
			return c
		}
	}
	t.Fatalf("no context job=%s called=%s event=%s ref=%q", job, called, event, ref)
	return Context{}
}

func want(t *testing.T, c Context, claim string, status Status, values ...string) {
	t.Helper()
	v := c.Claims[claim]
	if v.Status != status || !reflect.DeepEqual(v.Values, nilIfEmpty(values)) {
		t.Errorf("%s/%s %s %s: got %s %v (%v), want %s %v", c.Job, c.CalledJob, c.Event, claim, v.Status, v.Values, v.Notes, status, values)
	}
}

func nilIfEmpty(v []string) []string {
	if len(v) == 0 {
		return nil
	}
	return v
}

func TestDeployWorkflow(t *testing.T) {
	cs, err := Predict(facts(t), []workflow.Workflow{load(t, filepath.Join(callerDir, "deploy.yml"))}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	// 2 jobs × (push main, push tag, pull_request, workflow_dispatch)
	if len(cs) != 8 {
		t.Fatalf("got %d contexts", len(cs))
	}

	push := find(t, cs, "test", "", "push", "refs/heads/main")
	want(t, push, "sub", Predicted, "repo:example-org@1001/new-service@3003:ref:refs/heads/main")
	want(t, push, "aud", Predicted, "sts.amazonaws.com")
	want(t, push, "environment", Absent)
	want(t, push, "workflow", Predicted, "Deploy")
	want(t, push, "workflow_ref", Predicted, "example-org/new-service/.github/workflows/deploy.yml@refs/heads/main")
	want(t, push, "job_workflow_ref", Unknown)
	want(t, push, "repository_id", Predicted, "3003")
	want(t, push, "repository_owner_id", Predicted, "1001")
	if push.IDToken != workflow.IDTokenWrite || !push.AWSStep {
		t.Errorf("id-token %s aws step %v", push.IDToken, push.AWSStep)
	}

	tag := find(t, cs, "test", "", "push", "refs/tags/v1.0.0")
	want(t, tag, "sub", Predicted, "repo:example-org@1001/new-service@3003:ref:refs/tags/v1.0.0")

	env := find(t, cs, "deploy", "", "push", "refs/heads/main")
	want(t, env, "sub", Predicted, "repo:example-org@1001/new-service@3003:environment:production")
	want(t, env, "environment", Predicted, "production")

	pr := find(t, cs, "test", "", "pull_request", "")
	want(t, pr, "sub", Predicted, "repo:example-org@1001/new-service@3003:pull_request")
	want(t, pr, "ref", Unknown)
	want(t, pr, "workflow_ref", Unknown)
	prEnv := find(t, cs, "deploy", "", "pull_request", "")
	want(t, prEnv, "sub", Predicted, "repo:example-org@1001/new-service@3003:environment:production")

	wd := find(t, cs, "test", "", "workflow_dispatch", "")
	want(t, wd, "sub", Unknown)
	want(t, wd, "event_name", Predicted, "workflow_dispatch")
}

func TestWorkflowDispatchWithRef(t *testing.T) {
	cs, err := Predict(facts(t), []workflow.Workflow{load(t, filepath.Join(callerDir, "deploy.yml"))}, Options{Ref: "refs/heads/hotfix"})
	if err != nil {
		t.Fatal(err)
	}
	wd := find(t, cs, "test", "", "workflow_dispatch", "refs/heads/hotfix")
	want(t, wd, "sub", Predicted, "repo:example-org@1001/new-service@3003:ref:refs/heads/hotfix")
	if wd.Claims["ref"].Rules[0] != "REF-USER" {
		t.Errorf("rules %v", wd.Claims["ref"].Rules)
	}
	// --ref does not override a ref the workflow decides.
	find(t, cs, "test", "", "push", "refs/heads/main")
	if _, err := Predict(facts(t), nil, Options{Ref: "main"}); err == nil {
		t.Error("short --ref: want error")
	}
}

func TestReleaseWorkflowPatternsScheduleAndExpressions(t *testing.T) {
	cs, err := Predict(facts(t), []workflow.Workflow{load(t, filepath.Join(callerDir, "release.yml"))}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	tagPattern := find(t, cs, "lint", "", "push", "")
	want(t, tagPattern, "ref", Unknown)
	want(t, tagPattern, "sub", Unknown)
	want(t, tagPattern, "workflow", Unknown)
	if tagPattern.IDToken != workflow.IDTokenNone {
		t.Errorf("lint id-token = %s", tagPattern.IDToken)
	}
	sched := find(t, cs, "lint", "", "schedule", "refs/heads/main")
	want(t, sched, "sub", Predicted, "repo:example-org@1001/new-service@3003:ref:refs/heads/main")
	pub := find(t, cs, "publish", "", "schedule", "refs/heads/main")
	want(t, pub, "environment", Unknown)
	want(t, pub, "sub", Unknown)
	if pub.IDToken != workflow.IDTokenWrite {
		t.Errorf("publish id-token = %s", pub.IDToken)
	}
}

// Improvement 3: the caller repo provides sub, ref, workflow and workflow_ref;
// the called repo provides job_workflow_ref and the job's environment.
func TestReusableWorkflowAcrossRepos(t *testing.T) {
	caller := load(t, filepath.Join(callerDir, "call-shared.yml"))
	local := load(t, filepath.Join(callerDir, "local-reusable.yml"))
	shared := load(t, filepath.Join(libDir, "aws-deploy.yml"))
	cs, err := Predict(facts(t), []workflow.Workflow{caller, local}, Options{Called: map[string]workflow.Workflow{sharedV2: shared}})
	if err != nil {
		t.Fatal(err)
	}
	// local-reusable.yml only declares workflow_call: no contexts of its own.
	for _, c := range cs {
		if strings.HasSuffix(c.Workflow, "local-reusable.yml") {
			t.Fatalf("called-only workflow produced a context: %+v", c)
		}
	}

	d := find(t, cs, "deploy", "deploy", "push", "refs/heads/main")
	want(t, d, "sub", Predicted, "repo:example-org@1001/new-service@3003:environment:production")
	want(t, d, "repository", Predicted, "example-org/new-service")
	want(t, d, "workflow", Predicted, "Call shared deploy")
	want(t, d, "workflow_ref", Predicted, "example-org/new-service/.github/workflows/call-shared.yml@refs/heads/main")
	want(t, d, "job_workflow_ref", Ambiguous,
		"example-platform/shared-workflows/.github/workflows/aws-deploy.yml@refs/tags/v2",
		"example-platform/shared-workflows/.github/workflows/aws-deploy.yml@refs/heads/v2")
	want(t, d, "aud", Predicted, "sts.amazonaws.com")
	if d.IDToken != workflow.IDTokenWrite {
		t.Errorf("id-token = %s", d.IDToken)
	}
	// job_workflow_ref stays name-based even though the sub is immutable.
	if strings.Contains(d.Claims["job_workflow_ref"].Values[0], "@1001") {
		t.Error("job_workflow_ref must not carry owner IDs")
	}

	n := find(t, cs, "deploy", "notify", "push", "refs/heads/main")
	want(t, n, "sub", Predicted, "repo:example-org@1001/new-service@3003:ref:refs/heads/main")
	if n.IDToken != workflow.IDTokenNone {
		t.Errorf("notify id-token = %s (called job downgraded to contents: read)", n.IDToken)
	}

	pinned := find(t, cs, "deploy-pinned", "", "push", "refs/heads/main")
	want(t, pinned, "job_workflow_ref", Predicted,
		"example-platform/shared-workflows/.github/workflows/aws-deploy.yml@0123456789abcdef0123456789abcdef01234567")
	want(t, pinned, "sub", Unknown)
	want(t, pinned, "environment", Unknown)
	if pinned.IDToken != workflow.IDTokenUnknown {
		t.Errorf("pinned id-token = %s (caller job has no permissions)", pinned.IDToken)
	}

	lc := find(t, cs, "deploy-local", "noop", "push", "refs/heads/main")
	want(t, lc, "job_workflow_ref", Unknown)
	if lc.IDToken != workflow.IDTokenNone {
		t.Errorf("local id-token = %s (called workflow sets id-token: none)", lc.IDToken)
	}
}

func TestJobWorkflowRefForms(t *testing.T) {
	f := input.RepoFacts{Owner: "example-org", Repo: "r"}
	cases := []struct {
		uses   string
		status Status
	}{
		{"example-platform/s/.github/workflows/d.yml@0123456789abcdef0123456789abcdef01234567", Predicted},
		{"example-platform/s/.github/workflows/d.yml@v2", Ambiguous},
		{"example-platform/s/.github/workflows/d.yml@refs/heads/main", Unknown},
		{"./.github/workflows/d.yml", Unknown},
		{"$/.github/workflows/d.yml", Unknown},
		{"example-platform/s/.github/workflows/d.yml", Unknown},
		{"${{ inputs.wf }}", Unknown},
	}
	for _, tc := range cases {
		if v := jobWorkflowRef(f, tc.uses); v.Status != tc.status {
			t.Errorf("%s: got %s want %s", tc.uses, v.Status, tc.status)
		}
	}
}

func TestCombinePermissions(t *testing.T) {
	w := workflow.IDTokenWrite
	n := workflow.IDTokenNone
	u := workflow.IDTokenUnknown
	set := func(x workflow.IDToken) workflow.Permissions { return workflow.Permissions{Set: true, IDToken: x} }
	cases := []struct {
		grant  workflow.IDToken
		called workflow.Permissions
		want   workflow.IDToken
	}{
		{w, workflow.Permissions{}, w},
		{w, set(w), w},
		{w, set(n), n},
		{n, set(w), n},
		{u, set(w), u},
		{u, set(n), n},
		{u, workflow.Permissions{}, u},
	}
	for _, tc := range cases {
		if got, _ := combine(tc.grant, tc.called); got != tc.want {
			t.Errorf("combine(%s, %+v) = %s want %s", tc.grant, tc.called, got, tc.want)
		}
	}
}

func TestDeterministicOrder(t *testing.T) {
	wf := load(t, filepath.Join(callerDir, "deploy.yml"))
	a, _ := Predict(facts(t), []workflow.Workflow{wf}, Options{})
	for i := 0; i < 20; i++ {
		b, _ := Predict(facts(t), []workflow.Workflow{wf}, Options{})
		if !reflect.DeepEqual(a, b) {
			t.Fatal("output order is not deterministic")
		}
	}
}
