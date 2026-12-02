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

// token builds a synthetic unsigned JWT at test time.
func token() string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(`{"sub":"repo:example-org/example-repo:ref:refs/heads/main"}`)) + "." +
		enc.EncodeToString([]byte("synthetic-signature"))
}

func assertNoToken(t *testing.T, tok, out, errs string) {
	t.Helper()
	for _, part := range strings.Split(tok, ".") {
		if len(part) >= 8 && (strings.Contains(out, part) || strings.Contains(errs, part)) {
			t.Fatalf("output contains part of the token\nstdout=%q\nstderr=%q", out, errs)
		}
	}
}

// Auditor F1: the three paths that used to echo a token on stderr.
func TestTokenNeverEchoedFromArgs(t *testing.T) {
	tok := token()
	facts := fixture("legacy-2024.yaml")
	cases := map[string][]string{
		"unknown command":        {tok},
		"repo-facts path":        {"sub", "--repo-facts", tok, "--event", "push", "--ref", "refs/heads/main"},
		"repo-facts path in dir": {"sub", "--repo-facts", filepath.Join(t.TempDir(), tok, "facts.yaml"), "--event", "push", "--ref", "refs/heads/main"},
		"unknown flag":           {"sub", "--" + tok},
		"unknown flag value":     {"sub", "--" + tok + "=x", "--repo-facts", facts},
		"ref value":              {"sub", "--repo-facts", facts, "--event", "push", "--ref", tok},
		"environment value":      {"sub", "--repo-facts", facts, "--event", "push", "--ref", "refs/heads/main", "--environment", tok},
		"positional":             {"sub", "--repo-facts", facts, "--event", "push", "--ref", "refs/heads/main", tok},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errs := run(args...)
			if code != 2 {
				t.Fatalf("exit %d, want 2", code)
			}
			assertNoToken(t, tok, out, errs)
		})
	}
}

func TestErrorsDoNotEchoPathsOrUnknownNames(t *testing.T) {
	code, _, errs := run("sub", "--repo-facts", "secret-looking-name.yaml", "--event", "push", "--ref", "refs/heads/main")
	if code != 2 || strings.Contains(errs, "secret-looking-name") || !strings.Contains(errs, "does not exist") {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	code, _, errs = run("frobnicate")
	if code != 2 || strings.Contains(errs, "frobnicate") {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	code, _, errs = run("sub", "--frobnicate")
	if code != 2 || strings.Contains(errs, "frobnicate") {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	if code, out, _ := run("sub", "-h"); code != 0 || !strings.Contains(out, "Usage:") {
		t.Fatalf("sub -h: exit %d", code)
	}
}

// Auditor B1/B5: escaped tokens in a facts file are caught after decoding
// and never reach stdout (owner is printed) or stderr.
func TestEscapedTokenInFactsFile(t *testing.T) {
	tok := token()
	escaped := `\u0065` + tok[1:]
	bin := base64.StdEncoding.EncodeToString([]byte(tok))
	files := map[string]string{
		"json unicode escape": `{"owner":"` + escaped + `","repo":"r"}`,
		"yaml \\x escape":     "owner: \"\\x65" + tok[1:] + "\"\nrepo: r\n",
		"yaml binary":         "owner: !!binary " + bin + "\nrepo: r\n",
		"type error quoting":  `{"owner":"example-org","repo":"r","owner_id":"` + escaped + `"}`,
	}
	for name, body := range files {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "facts.txt")
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := run("sub", "--repo-facts", p, "--event", "push", "--ref", "refs/heads/main")
			if code != 2 {
				t.Fatalf("exit %d, want 2 (stderr %q)", code, errs)
			}
			assertNoToken(t, tok, out, errs)
		})
	}
}
