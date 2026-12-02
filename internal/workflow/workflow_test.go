package workflow

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/p3rformative/oidcwhy/internal/input"
)

func TestParseOnShapes(t *testing.T) {
	cases := map[string][]string{
		"on: push\njobs: {a: {runs-on: x}}\n":                                  {"push"},
		"on: [workflow_dispatch, push]\njobs: {a: {runs-on: x}}\n":             {"push", "workflow_dispatch"},
		"on:\n  pull_request:\n  push:\n    branches: [main]\njobs: {a: {}}\n": {"pull_request", "push"},
	}
	for in, want := range cases {
		w, err := Parse([]byte(in), "x.yml")
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		var got []string
		for _, tr := range w.On {
			got = append(got, tr.Event)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
}

func TestParseFilters(t *testing.T) {
	w, err := Parse([]byte("on:\n  push:\n    branches: [main, 'release/**']\n    tags: v1.0.0\n    branches-ignore: [x]\njobs: {a: {}}\n"), "x.yml")
	if err != nil {
		t.Fatal(err)
	}
	tr := w.On[0]
	if !reflect.DeepEqual(tr.Branches, []string{"main", "release/**"}) || !reflect.DeepEqual(tr.Tags, []string{"v1.0.0"}) || !tr.Ignore {
		t.Fatalf("got %+v", tr)
	}
}

func TestParsePermissions(t *testing.T) {
	cases := map[string]IDToken{
		"permissions: write-all":         IDTokenWrite,
		"permissions: read-all":          IDTokenUnknown,
		"permissions: {}":                IDTokenNone,
		"permissions: {contents: read}":  IDTokenNone,
		"permissions: {id-token: write}": IDTokenWrite,
		"permissions: {id-token: none}":  IDTokenNone,
		"permissions: {id-token: read}":  IDTokenUnknown,
	}
	for line, want := range cases {
		w, err := Parse([]byte("on: push\n"+line+"\njobs: {a: {}}\n"), "x.yml")
		if err != nil {
			t.Fatal(err)
		}
		if !w.Permissions.Set || w.Permissions.IDToken != want {
			t.Errorf("%s: got %+v want %s", line, w.Permissions, want)
		}
	}
	w, _ := Parse([]byte("on: push\njobs: {a: {}}\n"), "x.yml")
	if w.Permissions.Set {
		t.Error("no permissions key should be unset")
	}
}

func TestParseJob(t *testing.T) {
	in := `on: push
jobs:
  b:
    environment: {name: production, url: https://example.com}
    steps:
      - run: echo
      - uses: aws-actions/configure-aws-credentials@v6
        with: {audience: sts.amazonaws.com, aws-region: us-east-1}
  a:
    uses: example-platform/shared/.github/workflows/d.yml@v2
  c:
    environment: ${{ inputs.env }}
`
	w, err := Parse([]byte(in), "/tmp/repo/.github/workflows/deploy.yml")
	if err != nil {
		t.Fatal(err)
	}
	if w.RelPath != ".github/workflows/deploy.yml" {
		t.Errorf("RelPath = %q", w.RelPath)
	}
	if len(w.Jobs) != 3 || w.Jobs[0].ID != "a" || w.Jobs[1].ID != "b" {
		t.Fatalf("jobs not sorted: %+v", w.Jobs)
	}
	if w.Jobs[0].Uses == "" || w.Jobs[1].Environment != "production" || !w.Jobs[2].EnvironmentUnknown {
		t.Fatalf("got %+v", w.Jobs)
	}
	if len(w.Jobs[1].Steps) != 1 || w.Jobs[1].Steps[0].With["audience"] != "sts.amazonaws.com" {
		t.Fatalf("steps %+v", w.Jobs[1].Steps)
	}
}

func TestParseErrors(t *testing.T) {
	for name, in := range map[string]string{
		"no on":      "jobs: {a: {}}\n",
		"no jobs":    "on: push\n",
		"bad on":     "on: 5\njobs: {a: {}}\n",
		"bad yaml":   "on: [push\n",
		"empty":      "",
		"job scalar": "on: push\njobs: {a: 1}\n",
	} {
		if _, err := Parse([]byte(in), "x.yml"); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestParseRejectsTokens(t *testing.T) {
	enc := base64.RawURLEncoding
	tok := enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"x"}`)) + ".c2ln"
	for name, in := range map[string]string{
		"raw":     "name: " + tok + "\non: push\njobs: {a: {}}\n",
		"escaped": "name: \"\\x65" + tok[1:] + "\"\non: push\njobs: {a: {}}\n",
	} {
		_, err := Parse([]byte(in), "x.yml")
		if !errors.Is(err, input.ErrJWTRejected) {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), tok[3:15]) {
			t.Errorf("%s: token echoed", name)
		}
	}
}

func TestParseNullAndEmpty(t *testing.T) {
	w, err := Parse([]byte("name: null\non: push\njobs:\n  a: {environment: null}\n  b: {environment: {x: 1}}\n  c: {uses: null}\n  d: {runs-on: x}\n  e: {environment: ''}\n"), "x.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !w.NameInvalid || w.HasName {
		t.Errorf("name: null: %+v", w)
	}
	byID := map[string]Job{}
	for _, j := range w.Jobs {
		byID[j.ID] = j
	}
	for _, id := range []string{"a", "b", "e"} {
		if j := byID[id]; !j.EnvironmentUnknown || j.EnvironmentNote == "" {
			t.Errorf("%s: %+v", id, j)
		}
	}
	if !byID["c"].UsesInvalid {
		t.Errorf("uses: null: %+v", byID["c"])
	}
	if d := byID["d"]; d.EnvironmentUnknown || d.UsesInvalid || d.Environment != "" {
		t.Errorf("plain job: %+v", d)
	}
}
