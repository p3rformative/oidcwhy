package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestClaimsCommand(t *testing.T) {
	wf := filepath.Join("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "call-shared.yml")
	lib := filepath.Join("..", "..", "testdata", "workflows", "library", ".github", "workflows", "aws-deploy.yml")
	called := "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2=" + lib
	code, out, errs := run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--called", called)
	if code != 0 {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, s := range []string{
		"job deploy -> deploy  event push",
		"sub                  repo:example-org@1001/new-service@3003:environment:production [SUB-002 SFX-001]",
		"job_workflow_ref     one of example-platform/shared-workflows/.github/workflows/aws-deploy.yml@refs/tags/v2 | ",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in:\n%s", s, out)
		}
	}
	code, out, _ = run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--format", "json")
	var v struct {
		Contexts []map[string]any `json:"contexts"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || len(v.Contexts) == 0 {
		t.Fatalf("json: exit %d", code)
	}
}

func TestClaimsInputErrors(t *testing.T) {
	facts := fixture("new-service-full.yaml")
	wf := filepath.Join("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
	for _, args := range [][]string{
		{"claims", "--repo-facts", facts},
		{"claims", "--workflow", wf},
		{"claims", "--workflow", wf, "--repo-facts", facts, "--format", "sarif"},
		{"claims", "--workflow", "missing-secret-name.yml", "--repo-facts", facts},
		{"claims", "--workflow", wf, "--repo-facts", facts, "--called", "noequals"},
		{"claims", "--workflow", wf, "--repo-facts", facts, "--ref", "main"},
		{"claims", "--workflow", wf, "--repo-facts", facts, "--bogus-flag"},
	} {
		code, out, errs := run(args...)
		if code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
		if strings.Contains(out+errs, "missing-secret-name") || strings.Contains(out+errs, "bogus-flag") {
			t.Errorf("%v: echoed input: %q", args, errs)
		}
	}
	tok := token()
	code, out, errs := run("claims", "--workflow", wf, "--repo-facts", facts, "--called", "x="+tok)
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
	assertNoToken(t, tok, out, errs)
}

// The README labels these blocks as real output; keep them true.
func TestReadmeRealOutputMatches(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	wfDir := filepath.Join("..", "..", "testdata", "workflows")
	_, claimsOut, _ := run("claims",
		"--workflow", filepath.Join(wfDir, "caller", ".github", "workflows", "call-shared.yml"),
		"--called", "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2="+filepath.Join(wfDir, "library", ".github", "workflows", "aws-deploy.yml"),
		"--repo-facts", fixture("new-service-full.yaml"))
	_, subOut, _ := run("sub", "--repo-facts", fixture("new-repo-after-cutoff.yaml"), "--event", "push", "--ref", "refs/heads/main")
	for _, out := range []string{claimsOut, subOut} {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			line = strings.TrimPrefix(line, "../../")
			if line == "" || strings.HasPrefix(line, "  note:") {
				continue
			}
			if strings.HasPrefix(line, "testdata/") && !strings.Contains(line, "job deploy -> deploy") {
				break // README shows only the first context
			}
			if !strings.Contains(string(readme), line) {
				t.Errorf("README is missing real output line %q", line)
			}
		}
	}
}

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Auditor F1 at the CLI: exit 2, nothing on stdout, no echo, bounded time.
func TestClaimsContextCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("on:\n  push:\n    branches: [")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&b, "secretbranch%d,", i)
	}
	b.WriteString("main]\njobs:\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&b, "  j%d: {runs-on: x}\n", i)
	}
	wf := writeTemp(t, "big.yml", b.String())
	start := time.Now()
	code, out, errs := run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"))
	if code != 2 || out != "" || !strings.Contains(errs, "more than 10000") || strings.Contains(errs, "secretbranch") {
		t.Fatalf("exit %d stdout %d bytes stderr %q", code, len(out), errs)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

// B4: the token check on the --called file itself, not only on the arguments.
func TestCalledFileWithEscapedTokenIsRejected(t *testing.T) {
	tok := token()
	called := writeTemp(t, "called.yml", "name: \"\\x65"+tok[1:]+"\"\non: workflow_call\njobs: {a: {runs-on: x}}\n")
	wf := filepath.Join("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "call-shared.yml")
	code, out, errs := run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"),
		"--called", "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2="+called)
	if code != 2 || !strings.Contains(errs, "does not accept tokens") {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	assertNoToken(t, tok, out, errs)
}

// B5: YAML errors are generic.
func TestWorkflowYAMLErrorIsGeneric(t *testing.T) {
	wf := writeTemp(t, "bad.yml", "on: [push\nname: very-specific-content\n")
	code, _, errs := run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"))
	if code != 2 || strings.Contains(errs, "very-specific-content") || !strings.Contains(errs, "invalid workflow YAML") {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
}
