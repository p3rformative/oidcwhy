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

// The README shows the full, exact output of two explain runs.
func TestReadmeExplainOutputMatches(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..")
	runs := []struct {
		shown string
		args  []string
		code  int
	}{
		{
			"$ oidcwhy explain --workflow testdata/workflows/readme/.github/workflows/deploy.yml --policy testdata/policies/legacy-sub.json --role-arn arn:aws:iam::123456789012:role/example-deploy --repo-facts testdata/repofacts/new-service-full.yaml",
			[]string{"explain", "--workflow", filepath.Join(root, "testdata", "workflows", "readme", ".github", "workflows", "deploy.yml"),
				"--policy", filepath.Join(root, "testdata", "policies", "legacy-sub.json"), "--role-arn", roleARN, "--repo-facts", fixture("new-service-full.yaml")},
			1,
		},
		{
			"$ oidcwhy explain --claims testdata/claims/pull-request.json --policy testdata/policies/immutable-any-ref.json --role-arn arn:aws:iam::123456789012:role/example-deploy",
			[]string{"explain", "--claims", filepath.Join(root, "testdata", "claims", "pull-request.json"),
				"--policy", filepath.Join(root, "testdata", "policies", "immutable-any-ref.json"), "--role-arn", roleARN},
			1,
		},
	}
	for _, r := range runs {
		code, out, errs := run(r.args...)
		if code != r.code {
			t.Fatalf("exit %d, stderr %q", code, errs)
		}
		out = strings.ReplaceAll(out, filepath.ToSlash(root)+"/", "")
		block := "```text\n" + r.shown + "\n\n" + out + "```\n"
		if !strings.Contains(string(readme), block) {
			t.Errorf("README does not contain the real output block:\n%s", block)
		}
	}
}

// roleARN is the synthetic role the policy fixtures belong to (POL-007).
const roleARN = "arn:aws:iam::123456789012:role/example-deploy"

func policyFixture(name string) string {
	return filepath.Join("..", "..", "testdata", "policies", name)
}

func TestExplainCommand(t *testing.T) {
	wf := filepath.Join("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
	code, out, errs := run("explain", "--workflow", wf, "--policy", policyFixture("immutable-any-ref.json"), "--role-arn", roleARN, "--repo-facts", fixture("new-service-full.yaml"))
	if code != 1 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, want := range []string{"summary: 8 contexts: 6 ALLOW, 1 DENY, 1 UNKNOWN, 0 skipped", "[EVAL-001]", "[EVAL-003]", "[EVAL-004]", "[EXP-002]"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// All ALLOW: exit 0.
	allow := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org@1001/new-service@3003:*"}}}}`)
	readme := filepath.Join("..", "..", "testdata", "workflows", "readme", ".github", "workflows", "deploy.yml")
	if code, out, errs := run("explain", "--workflow", readme, "--policy", allow, "--role-arn", roleARN, "--repo-facts", fixture("new-service-full.yaml")); code != 0 || !strings.Contains(out, "1 ALLOW") {
		t.Errorf("all allow: exit %d\n%s%s", code, out, errs)
	}
	// get-role output is accepted.
	getRole := writeTemp(t, "role.json", `{"Role":{"Arn":"arn:aws:iam::123456789012:role/example-deploy","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org@1001/new-service@3003:*"}}}}}}`)
	if code, _, errs := run("explain", "--claims", filepath.Join("..", "..", "testdata", "claims", "decoded.json"), "--policy", getRole); code != 0 {
		t.Errorf("get-role: exit %d %q", code, errs)
	}
}

func TestExplainSkipsJobsWithoutAWS(t *testing.T) {
	wf := writeTemp(t, "w.yml", "on: {push: {branches: [main]}}\npermissions: {id-token: none}\njobs:\n  lint: {runs-on: x}\n")
	code, out, _ := run("explain", "--workflow", wf, "--policy", policyFixture("legacy-sub.json"), "--repo-facts", fixture("new-service-full.yaml"))
	if code != 0 || !strings.Contains(out, "SKIPPED [EXP-001]") || !strings.Contains(out, "1 skipped") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestExplainInputErrors(t *testing.T) {
	wf := filepath.Join("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
	claimsFile := filepath.Join("..", "..", "testdata", "claims", "decoded.json")
	pol := policyFixture("legacy-sub.json")
	cases := map[string][]string{
		"no policy":          {"explain", "--claims", claimsFile},
		"no input":           {"explain", "--policy", pol},
		"claims and wf":      {"explain", "--policy", pol, "--claims", claimsFile, "--workflow", wf},
		"claims and facts":   {"explain", "--policy", pol, "--claims", claimsFile, "--repo-facts", fixture("new-service-full.yaml")},
		"wf without facts":   {"explain", "--policy", pol, "--workflow", wf},
		"unknown flag":       {"explain", "--format", "sarif", "--policy", pol, "--claims", claimsFile},
		"positional":         {"explain", "--policy", pol, "--claims", claimsFile, "extra"},
		"missing policy":     {"explain", "--policy", "does-not-exist.json", "--claims", claimsFile},
		"yaml policy":        {"explain", "--policy", fixture("new-service-full.yaml"), "--claims", claimsFile},
		"bad called":         {"explain", "--policy", pol, "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--called", "nofile"},
		"duplicate key":      {"explain", "--policy", writeTemp(t, "d.json", `{"Statement":[],"Statement":[]}`), "--claims", claimsFile},
		"claims without sub": {"explain", "--policy", pol, "--claims", writeTemp(t, "c.json", `{"aud":"sts.amazonaws.com"}`)},
		"claims dup key":     {"explain", "--policy", pol, "--claims", writeTemp(t, "c2.json", `{"sub":"repo:example-org/r:ref:refs/heads/main","sub":"x"}`)},
		"bad role ARN":       {"explain", "--policy", pol, "--role-arn", "arn:aws:iam::123456789012:user/x", "--claims", claimsFile},
		"role ARN conflict":  {"explain", "--policy", writeTemp(t, "r.json", `{"Role":{"Arn":"arn:aws:iam::123456789012:role/a","AssumeRolePolicyDocument":{"Statement":{"Effect":"Allow"}}}}`), "--role-arn", "arn:aws:iam::123456789012:role/b", "--claims", claimsFile},
	}
	for name, args := range cases {
		code, out, errs := run(args...)
		if code != 2 || out != "" || !strings.HasPrefix(errs, "oidcwhy explain:") {
			t.Errorf("%s: exit %d stdout %q stderr %q", name, code, out, errs)
		}
	}
}

// The same token guard as the other commands: arguments, the policy file and
// the claims file, including escaped tokens that only appear after decoding.
func TestExplainRejectsTokens(t *testing.T) {
	tok := token()
	pol := policyFixture("legacy-sub.json")
	claimsFile := filepath.Join("..", "..", "testdata", "claims", "decoded.json")
	escaped := "\\u0065" + tok[1:]
	cases := map[string][]string{
		"token as claims path": {"explain", "--policy", pol, "--claims", tok},
		"token as policy path": {"explain", "--policy", tok, "--claims", claimsFile},
		"token in policy file": {"explain", "--policy", writeTemp(t, "p.json", `{"Statement":{"Sid":"`+escaped+`"}}`), "--claims", claimsFile},
		"token in claims file": {"explain", "--policy", pol, "--claims", writeTemp(t, "c.json", `{"sub":"`+escaped+`"}`)},
		"raw token in claims":  {"explain", "--policy", pol, "--claims", writeTemp(t, "c.txt", tok)},
	}
	for name, args := range cases {
		code, out, errs := run(args...)
		if code != 2 || !strings.Contains(errs, "does not accept tokens") {
			t.Errorf("%s: exit %d stderr %q", name, code, errs)
		}
		assertNoToken(t, tok, out, errs)
	}
}

// The context cap applies to explain as well: exit 2, no output, no echo.
func TestExplainContextCap(t *testing.T) {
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
	code, out, errs := run("explain", "--workflow", wf, "--policy", policyFixture("legacy-sub.json"), "--repo-facts", fixture("new-service-full.yaml"))
	if code != 2 || out != "" || !strings.Contains(errs, "more than 10000") || strings.Contains(errs, "secretbranch") {
		t.Fatalf("exit %d stdout %d bytes stderr %q", code, len(out), errs)
	}
}

func TestExplainWorkLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("on:\n  push:\n    branches: [")
	for i := 0; i < 99; i++ {
		fmt.Fprintf(&b, "b%d,", i)
	}
	b.WriteString("main]\npermissions: {id-token: write}\njobs:\n")
	for i := 0; i < 99; i++ {
		fmt.Fprintf(&b, "  j%d:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n", i)
	}
	wf := writeTemp(t, "w.yml", b.String())
	// 9,900 contexts × a policy weight above 10 exceeds the 100,000 budget.
	pol := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":["a","b","c","d","e","f","g","h","i","j","k","l"]}}}}`)
	start := time.Now()
	code, out, errs := run("explain", "--workflow", wf, "--policy", pol, "--repo-facts", fixture("new-service-full.yaml"))
	if time.Since(start) > 2*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	if code != 2 || out != "" || !strings.Contains(errs, "condition checks") {
		t.Fatalf("exit %d stdout %d bytes stderr %q", code, len(out), errs)
	}
}

func TestHelpText(t *testing.T) {
	_, out, _ := run("help")
	for _, want := range []string{"documented subset of the OIDC claims", "at most 10,000 contexts", "explain --policy FILE [--role-arn ARN] --claims FILE", "--role-arn", "never a token"} {
		if !strings.Contains(out, want) {
			t.Errorf("help is missing %q", want)
		}
	}
	if strings.Contains(out, "Planned, not in this build: \"oidcwhy explain\"") {
		t.Error("help still says explain is planned")
	}
}

// Review round 1, F3: the provider ARN's account is checked against the role.
func TestExplainProviderAccount(t *testing.T) {
	claimsFile := filepath.Join("..", "..", "testdata", "claims", "decoded.json")
	pol := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::999999999999:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org@1001/new-service@3003:*"}}}}`)
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"other account", []string{"--role-arn", roleARN}, 1, "999999999999"},
		{"no role ARN", nil, 1, "--role-arn [POL-007]"},
		{"same account", []string{"--role-arn", "arn:aws:iam::999999999999:role/example-deploy"}, 0, "ALLOW [EVAL-004]"},
	} {
		code, out, errs := run(append([]string{"explain", "--claims", claimsFile, "--policy", pol}, c.args...)...)
		if code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d %q\n%s", c.name, code, errs, out)
		}
	}
}

// Review round 1, F4: long patterns against long values are refused before
// any evaluation, with a generic message, for --workflow and --claims.
func TestExplainCompareBudget(t *testing.T) {
	vals := make([]string, 50)
	for i := range vals {
		vals[i] = fmt.Sprintf(`"*%sb%02d"`, strings.Repeat("a", 1020), i)
	}
	pol := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":[`+strings.Join(vals, ",")+`]}}}}`)
	long := "secret" + strings.Repeat("a", 2000)
	claimsFile := writeTemp(t, "c.json", `{"sub":"repo:example-org/r:ref:refs/heads/`+long+`"}`)
	var b strings.Builder
	fmt.Fprintf(&b, "on:\n  push:\n    branches: [%s]\npermissions: {id-token: write}\njobs:\n", long)
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&b, "  j%d:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n", i)
	}
	wf := writeTemp(t, "w.yml", b.String())
	for name, args := range map[string][]string{
		"claims":   {"explain", "--claims", claimsFile, "--policy", pol, "--role-arn", roleARN},
		"workflow": {"explain", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--policy", pol, "--role-arn", roleARN},
	} {
		start := time.Now()
		code, out, errs := run(args...)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
		if code != 2 || out != "" || !strings.Contains(errs, "too long to compare") ||
			strings.Contains(errs, "secret") || strings.Contains(errs, "aaaa") {
			t.Errorf("%s: exit %d stdout %d bytes stderr %q", name, code, len(out), errs)
		}
	}
}

// Review round 1, F4: output over the cap is not printed at all.
func TestOutputCap(t *testing.T) {
	defer func(n int) { maxOutput = n }(maxOutput)
	maxOutput = 200
	wf := filepath.Join("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
	for name, args := range map[string][]string{
		"claims":  {"claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml")},
		"json":    {"claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--format", "json"},
		"explain": {"explain", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--policy", policyFixture("legacy-sub.json"), "--role-arn", roleARN},
	} {
		code, out, errs := run(args...)
		if code != 2 || out != "" || !strings.Contains(errs, "larger than 16 MiB") {
			t.Errorf("%s: exit %d stdout %d bytes stderr %q", name, code, len(out), errs)
		}
	}
	if code, _, _ := run("help"); code != 0 {
		t.Error("help is not capped")
	}
}

// Review round 1, low 1: a job whose uses is null or {} is UNKNOWN, not skipped.
func TestExplainInvalidUses(t *testing.T) {
	for _, uses := range []string{"null", "{}", "''"} {
		wf := writeTemp(t, "w.yml", "on: push\npermissions: {id-token: write}\njobs:\n  call:\n    uses: "+uses+"\n")
		code, out, errs := run("explain", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--policy", policyFixture("legacy-sub.json"), "--role-arn", roleARN)
		if code != 1 || !strings.Contains(out, "0 ALLOW, 0 DENY, 1 UNKNOWN, 0 skipped") {
			t.Errorf("uses %s: exit %d %q\n%s", uses, code, errs, out)
		}
	}
}

// Review round 1, low 5: a repository named new-service is not a token.
func TestUsesWithEwIsNotAToken(t *testing.T) {
	wf := writeTemp(t, "w.yml", "on: push\njobs:\n  call:\n    uses: example-org/new-service/.github/workflows/deploy.yml@main\n    permissions: {id-token: write}\n")
	code, out, errs := run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"))
	if code != 0 || !strings.Contains(out, "example-org/new-service/.github/workflows/deploy.yml@main") {
		t.Errorf("exit %d %q", code, errs)
	}
}
