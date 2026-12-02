package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(name string) string {
	return filepath.Join("..", "..", "testdata", "repofacts", name)
}

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestSubText(t *testing.T) {
	code, out, _ := run("sub", "--repo-facts", fixture("new-repo-after-cutoff.yaml"), "--event", "push", "--ref", "refs/heads/main")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	want := "repo:     example-org/new-service\n" +
		"context:  event=push ref=refs/heads/main\n" +
		"format:   immutable [SUB-002] created_at 2026-08-03 is after 2026-07-15\n" +
		"sub:      repo:example-org@1001/new-service@3003:ref:refs/heads/main\n"
	if out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

func TestSubJSONAmbiguous(t *testing.T) {
	code, out, _ := run("sub", "--repo-facts", fixture("no-facts.yaml"), "--event", "pull_request", "--format", "json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var v struct {
		Result struct {
			Status     string   `json:"status"`
			Candidates []string `json:"candidates"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err)
	}
	if v.Result.Status != "ambiguous" || len(v.Result.Candidates) != 2 {
		t.Fatalf("got %+v", v.Result)
	}
}

func TestInputErrorsExit2(t *testing.T) {
	cases := [][]string{
		{},
		{"nope"},
		{"explain"},
		{"sub"},
		{"sub", "--repo-facts", fixture("legacy-2024.yaml")},
		{"sub", "--repo-facts", fixture("legacy-2024.yaml"), "--event", "push"},
		{"sub", "--repo-facts", fixture("legacy-2024.yaml"), "--event", "push", "--ref", "refs/heads/main", "--format", "sarif"},
		{"sub", "--repo-facts", "does-not-exist.yaml", "--event", "push", "--ref", "refs/heads/main"},
	}
	for _, args := range cases {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestJWTFileRejectedWithoutEcho(t *testing.T) {
	enc := base64.RawURLEncoding
	tok := enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"x"}`)) + "." + enc.EncodeToString([]byte("sig"))
	p := filepath.Join(t.TempDir(), "facts.yaml")
	if err := os.WriteFile(p, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run("sub", "--repo-facts", p, "--event", "push", "--ref", "refs/heads/main")
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(out+errs, tok[:12]) {
		t.Fatal("token echoed")
	}
	if !strings.Contains(errs, "does not accept tokens") {
		t.Fatalf("stderr = %q", errs)
	}
	code, out, errs = run("sub", "--repo-facts", fixture("legacy-2024.yaml"), "--event", "push", "--ref", tok)
	if code != 2 || strings.Contains(out+errs, tok[:12]) {
		t.Fatalf("flag token: exit %d, echoed=%v", code, strings.Contains(out+errs, tok[:12]))
	}
}

func TestVersion(t *testing.T) {
	if code, out, _ := run("version"); code != 0 || !strings.HasPrefix(out, "oidcwhy ") {
		t.Fatalf("exit %d out %q", code, out)
	}
}
