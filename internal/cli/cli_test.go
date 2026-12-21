package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/p3rformative/oidcwhy/internal/claims"
)

// fixturePath joins the elements of a fixture path with "/" on every
// platform. Go opens a path written with "/" on Windows too, and the command
// lines in README.md and docs/output.md are written with "/", so giving the
// fixtures to oidcwhy this way is what a reader of those documents would
// type, and the output blocks can be compared byte for byte everywhere.
// Paths that are not arguments to oidcwhy - a temporary directory, an
// absolute path, a file this test reads itself - keep filepath.Join.
func fixturePath(elem ...string) string { return path.Join(elem...) }

func fixture(name string) string {
	return fixturePath("..", "..", "testdata", "repofacts", name)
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
	wf := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "call-shared.yml")
	lib := fixturePath("..", "..", "testdata", "workflows", "library", ".github", "workflows", "aws-deploy.yml")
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
	wf := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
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
// The report does not change shape with the separator the path was given
// with, so the same repository reads the same on Windows, Linux and macOS
// and the examples in README.md and docs/output.md hold everywhere. On a
// platform whose separator is already "/" the two runs are the same command
// and this only says so; on Windows they are not.
func TestReportIsTheSameWhateverTheSeparator(t *testing.T) {
	slashed := fixturePath("..", "..", "testdata", "workflows", "readme", ".github", "workflows", "deploy.yml")
	native := filepath.FromSlash(slashed)
	args := func(wf string) []string {
		return []string{"claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml")}
	}
	wantCode, want, wantErrs := run(args(slashed)...)
	gotCode, got, gotErrs := run(args(native)...)
	if wantErrs != "" || gotErrs != "" {
		t.Fatalf("stderr %q and %q", wantErrs, gotErrs)
	}
	if wantCode != gotCode {
		t.Fatalf("exit %d for %q, %d for %q", wantCode, slashed, gotCode, native)
	}
	if got != want {
		t.Errorf("%q and %q give different reports:\n%s\n---\n%s", slashed, native, want, got)
	}
	if !strings.Contains(want, slashed) {
		t.Errorf("the report does not name the workflow as %q:\n%s", slashed, want)
	}
}

func TestReadmeRealOutputMatches(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	wfDir := fixturePath("..", "..", "testdata", "workflows")
	_, claimsOut, _ := run("claims",
		"--workflow", fixturePath(wfDir, "caller", ".github", "workflows", "call-shared.yml"),
		"--called", "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2="+fixturePath(wfDir, "library", ".github", "workflows", "aws-deploy.yml"),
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
	wf := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "call-shared.yml")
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
	root := fixturePath("..", "..")
	runs := []struct {
		shown string
		args  []string
		code  int
	}{
		{
			"$ oidcwhy explain --workflow testdata/workflows/readme/.github/workflows/deploy.yml --policy testdata/policies/legacy-sub.json --role-arn arn:aws:iam::123456789012:role/example-deploy --repo-facts testdata/repofacts/new-service-full.yaml",
			[]string{"explain", "--workflow", fixturePath(root, "testdata", "workflows", "readme", ".github", "workflows", "deploy.yml"),
				"--policy", fixturePath(root, "testdata", "policies", "legacy-sub.json"), "--role-arn", roleARN, "--repo-facts", fixture("new-service-full.yaml")},
			1,
		},
		{
			"$ oidcwhy explain --claims testdata/claims/pull-request.json --policy testdata/policies/immutable-any-ref.json --role-arn arn:aws:iam::123456789012:role/example-deploy",
			[]string{"explain", "--claims", fixturePath(root, "testdata", "claims", "pull-request.json"),
				"--policy", fixturePath(root, "testdata", "policies", "immutable-any-ref.json"), "--role-arn", roleARN},
			1,
		},
		{
			"$ oidcwhy explain --claims testdata/claims/pull-request.json --policy testdata/terraform/state.json",
			[]string{"explain", "--claims", fixturePath(root, "testdata", "claims", "pull-request.json"),
				"--policy", fixturePath(root, "testdata", "terraform", "state.json")},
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
	return fixturePath("..", "..", "testdata", "policies", name)
}

func TestExplainCommand(t *testing.T) {
	wf := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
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
	readme := fixturePath("..", "..", "testdata", "workflows", "readme", ".github", "workflows", "deploy.yml")
	if code, out, errs := run("explain", "--workflow", readme, "--policy", allow, "--role-arn", roleARN, "--repo-facts", fixture("new-service-full.yaml")); code != 0 || !strings.Contains(out, "1 ALLOW") {
		t.Errorf("all allow: exit %d\n%s%s", code, out, errs)
	}
	// get-role output is accepted.
	getRole := writeTemp(t, "role.json", `{"Role":{"Arn":"arn:aws:iam::123456789012:role/example-deploy","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org@1001/new-service@3003:*"}}}}}}`)
	if code, _, errs := run("explain", "--claims", fixturePath("..", "..", "testdata", "claims", "decoded.json"), "--policy", getRole); code != 0 {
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
	wf := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
	claimsFile := fixturePath("..", "..", "testdata", "claims", "decoded.json")
	pol := policyFixture("legacy-sub.json")
	cases := map[string][]string{
		"no policy":          {"explain", "--claims", claimsFile},
		"no input":           {"explain", "--policy", pol},
		"claims and wf":      {"explain", "--policy", pol, "--claims", claimsFile, "--workflow", wf},
		"claims and facts":   {"explain", "--policy", pol, "--claims", claimsFile, "--repo-facts", fixture("new-service-full.yaml")},
		"wf without facts":   {"explain", "--policy", pol, "--workflow", wf},
		"unknown flag":       {"explain", "--output", "sarif", "--policy", pol, "--claims", claimsFile},
		"bad format":         {"explain", "--format", "xml", "--policy", pol, "--claims", claimsFile},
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
	claimsFile := fixturePath("..", "..", "testdata", "claims", "decoded.json")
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
	for _, want := range []string{"documented subset of the OIDC claims", "at most 10,000 contexts", "explain --policy FILE [--tf-address ADDRESS] [--role-arn ARN] --claims FILE", "--role-arn", "never a token",
		// Deferred item of PR 3 (Creativo): the limits are listed.
		"8,192 characters", "64 KiB", "64 MiB", "256 characters", "oidcwhy lint"} {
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
	claimsFile := fixturePath("..", "..", "testdata", "claims", "decoded.json")
	pol := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::999999999999:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org@1001/new-service@3003:*"}}}}`)
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"other account", []string{"--role-arn", roleARN}, 1, "999999999999"},
		{"no role ARN", nil, 1, "Terraform output with a known arn [POL-007]"},
		{"same account", []string{"--role-arn", "arn:aws:iam::999999999999:role/example-deploy"}, 0, "ALLOW [EVAL-004]"},
	} {
		code, out, errs := run(append([]string{"explain", "--claims", claimsFile, "--policy", pol}, c.args...)...)
		if code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d %q\n%s", c.name, code, errs, out)
		}
	}
}

// slowPatterns are n patterns "*aaaa…bNN*" of 1024 characters (the review's
// DoS input had 50 of "*aaaa…bNN").
func slowPatterns(n int) string {
	vals := make([]string, n)
	for i := range vals {
		vals[i] = fmt.Sprintf(`"*%sb%02d*"`, strings.Repeat("a", 1020), i)
	}
	return "[" + strings.Join(vals, ",") + "]"
}

func slowPolicy(t *testing.T, op, key string, n int) string {
	return writeTemp(t, fmt.Sprintf("p%d.json", n), `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"`+op+`":{"token.actions.githubusercontent.com:`+key+`":`+slowPatterns(n)+`}}}}`)
}

// slowWorkflow has jobs × one branch of 2,000 characters.
func slowWorkflow(t *testing.T, jobs int) string {
	long := "secret" + strings.Repeat("a", 2000)
	var b strings.Builder
	fmt.Fprintf(&b, "on:\n  push:\n    branches: [%s]\npermissions: {id-token: write}\njobs:\n", long)
	for i := 0; i < jobs; i++ {
		fmt.Fprintf(&b, "  j%d:\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n", i)
	}
	return writeTemp(t, "w.yml", b.String())
}

func amrClaimsFile(t *testing.T, n, size int) string {
	amr := make([]string, n)
	for i := range amr {
		amr[i] = `"` + strings.Repeat("a", size) + `"`
	}
	return writeTemp(t, "amr.json", `{"sub":"repo:example-org/r:ref:refs/heads/main","amr":[`+strings.Join(amr, ",")+`]}`)
}

// assertGenericExit2 checks exit 2, no stdout, a generic message, and time.
func assertGenericExit2(t *testing.T, name, want string, args ...string) {
	t.Helper()
	start := time.Now()
	code, out, errs := run(args...)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("%s: took %v", name, d)
	}
	if code != 2 || out != "" || !strings.Contains(errs, want) || strings.Contains(errs, "secret") || strings.Contains(errs, "aaaa") {
		t.Errorf("%s: exit %d stdout %d bytes stderr %q", name, code, len(out), errs)
	}
}

// Review round 1, F4 (R&D T3–T6): oversized or too costly inputs are
// refused before any evaluation, with a generic message, for --workflow and
// --claims.
func TestExplainCompareBudget(t *testing.T) {
	facts := fixture("new-service-full.yaml")
	// T3: the review's input has 50 patterns: above the IAM size limit.
	assertGenericExit2(t, "T3 review input", "longer than 8192 characters",
		"explain", "--workflow", slowWorkflow(t, 36), "--repo-facts", facts, "--policy", slowPolicy(t, "StringLike", "sub", 50), "--role-arn", roleARN)
	// T4: the same input cut to 7 patterns fits the size limit but not the
	// comparison budget. R&D proposed evaluating it with UNKNOWN results once
	// a run-time counter runs out; the brief asks for a check before
	// evaluation and exit 2, which oidcwhy does.
	assertGenericExit2(t, "T4 trimmed review input", "comparing the policy with 36 job contexts could take more than 50,000,000 steps",
		"explain", "--workflow", slowWorkflow(t, 36), "--repo-facts", facts, "--policy", slowPolicy(t, "StringLike", "sub", 7), "--role-arn", roleARN)
	// T5: --claims with long amr values against adversarial patterns.
	assertGenericExit2(t, "T5 claims", "comparing these decoded claims with the policy could take more than 50,000,000 steps",
		"explain", "--claims", amrClaimsFile(t, 30, 2000), "--policy", slowPolicy(t, "ForAnyValue:StringLike", "amr", 7), "--role-arn", roleARN)
}

// R&D F4 T6: limits on the --claims file.
func TestClaimsFileLimits(t *testing.T) {
	pol := policyFixture("legacy-sub.json")
	many := make([]string, 129)
	for i := range many {
		many[i] = fmt.Sprintf(`"c%d":"x"`, i)
	}
	many[0] = `"sub":"repo:example-org/r:ref:refs/heads/main"`
	amr := make([]string, 65)
	for i := range amr {
		amr[i] = `"a"`
	}
	for name, c := range map[string]struct{ body, want string }{
		"65 KiB":      {`{"sub":"repo:example-org/r:ref:refs/heads/main","pad":"` + strings.Repeat("a", 65<<10) + `"}`, "larger than 64 KiB"},
		"129 claims":  {`{` + strings.Join(many, ",") + `}`, "more than 128 claims"},
		"65 amr":      {`{"sub":"repo:example-org/r:ref:refs/heads/main","amr":[` + strings.Join(amr, ",") + `]}`, "more than 64 values"},
		"nested list": {`{"sub":"repo:example-org/r:ref:refs/heads/main","x":{"y":[` + strings.Join(amr, ",") + `]}}`, "more than 64 values"},
	} {
		assertGenericExit2(t, name, c.want, "explain", "--claims", writeTemp(t, "c.json", c.body), "--policy", pol, "--role-arn", roleARN)
	}
	// At the limits it is accepted.
	ok := writeTemp(t, "ok.json", `{"sub":"repo:example-org/r:ref:refs/heads/main","amr":[`+strings.Join(amr[:64], ",")+`]}`)
	if code, _, errs := run("explain", "--claims", ok, "--policy", pol, "--role-arn", roleARN); code == 2 {
		t.Errorf("64 values rejected: %q", errs)
	}
}

// Review round 1, F4: output over the cap is not printed at all, and the exit
// code is never 0 (R&D T10 asked that a truncated report still fail).
func TestOutputCap(t *testing.T) {
	defer func(n int) { maxOutput = n }(maxOutput)
	maxOutput = 200
	wf := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
	for name, args := range map[string][]string{
		"claims":  {"claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml")},
		"json":    {"claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--format", "json"},
		"explain": {"explain", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--policy", policyFixture("legacy-sub.json"), "--role-arn", roleARN},
	} {
		code, out, errs := run(args...)
		if code != 2 || out != "" || !strings.Contains(errs, "larger than 64 MiB") {
			t.Errorf("%s: exit %d stdout %d bytes stderr %q", name, code, len(out), errs)
		}
	}
	if code, _, _ := run("help"); code != 0 {
		t.Error("help is not capped")
	}
}

// R&D F4 T10: long values are cut in the text output.
func TestLongValuesAreCut(t *testing.T) {
	long := strings.Repeat("b", 5000)
	c := writeTemp(t, "c.json", `{"sub":"repo:example-org/r:ref:refs/heads/`+long+`"}`)
	code, out, _ := run("explain", "--claims", c, "--policy", policyFixture("legacy-sub.json"), "--role-arn", roleARN)
	if code != 1 || !strings.Contains(out, "… (+4778 characters)") || strings.Contains(out, strings.Repeat("b", 300)) {
		t.Errorf("exit %d, value not cut:\n%.2000s", code, out)
	}
	vals := make([]string, 12)
	for i := range vals {
		vals[i] = fmt.Sprintf(`"repo:example-org/r%d:*"`, i)
	}
	pol := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":[`+strings.Join(vals, ",")+`]}}}}`)
	_, out, _ = run("explain", "--claims", fixturePath("..", "..", "testdata", "claims", "decoded.json"), "--policy", pol, "--role-arn", roleARN)
	if !strings.Contains(out, "repo:example-org/r7:* (+4 more)") || strings.Contains(out, "r8:*") {
		t.Errorf("list not cut:\n%s", out)
	}
}

// R&D F4 T12: the same input gives byte-identical output.
func TestExplainDeterministic(t *testing.T) {
	wf := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows", "deploy.yml")
	args := []string{"explain", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--policy", policyFixture("immutable-any-ref.json"), "--role-arn", roleARN}
	_, a, _ := run(args...)
	for i := 0; i < 5; i++ {
		if _, b, _ := run(args...); b != a {
			t.Fatal("output differs between identical runs")
		}
	}
}

// R&D F3 T8: --role-arn that differs from Role.Arn is exit 2 and quotes
// neither.
func TestRoleARNConflict(t *testing.T) {
	pol := writeTemp(t, "r.json", `{"Role":{"Arn":"arn:aws:iam::111111111111:role/a","AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"*"}}}}}}`)
	claimsFile := fixturePath("..", "..", "testdata", "claims", "decoded.json")
	code, out, errs := run("explain", "--claims", claimsFile, "--policy", pol, "--role-arn", "arn:aws:iam::222222222222:role/b")
	if code != 2 || out != "" || strings.Contains(errs, "111111111111") || strings.Contains(errs, "222222222222") {
		t.Errorf("exit %d stderr %q", code, errs)
	}
	// The same ARN in both places is fine.
	if code, _, errs := run("explain", "--claims", claimsFile, "--policy", pol, "--role-arn", "arn:aws:iam::111111111111:role/a"); code == 2 {
		t.Errorf("same ARN rejected: %q", errs)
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

// POL-003 follow-up: a Deny that applies through "*" prints the principal
// reason with an [INF] note, and the verdict is still DENY.
func TestExplainDenyStarNote(t *testing.T) {
	const provider = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	allow := `{"Effect":"Allow","Principal":` + provider + `,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/*"}}}`
	claimsFile := fixturePath("..", "..", "testdata", "claims", "decoded.json")
	withDeny := func(cond string) string {
		return writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":[`+allow+
			`,{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"`+cond+`}]}`)
	}
	code, out, errs := run("explain", "--claims", claimsFile, "--policy", withDeny(""), "--role-arn", roleARN)
	if code != 1 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, want := range []string{
		"verdict    DENY [EVAL-001]",
		"principal  match a \"*\" principal covers all principals, including the caller of AssumeRoleWithWebIdentity [POL-003]",
		"[INF]    AWS does not explicitly document that this Deny covers the caller of AssumeRoleWithWebIdentity",
		"so this Deny applies and the verdict is DENY [POL-003]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// A Deny that cannot apply (its condition is false) prints no note.
	noMatch := `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/other:ref:refs/heads/main"}}`
	_, out, _ = run("explain", "--claims", claimsFile, "--policy", withDeny(noMatch), "--role-arn", roleARN)
	if strings.Contains(out, "[INF]") {
		t.Errorf("note printed for a Deny that does not apply:\n%s", out)
	}
}

// B2: a run at the 10,000-context limit fits the output cap, as text and as
// JSON (the report was refused at 4 MiB before).
func TestClaimsAtContextLimitFitsCap(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 10,000-context report")
	}
	branches := make([]string, 100)
	for i := range branches {
		branches[i] = fmt.Sprintf("b%03d", i)
	}
	var jobs strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&jobs, "  j%03d:\n    runs-on: x\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n", i)
	}
	wf := writeTemp(t, "big.yml", "on:\n  push:\n    branches: ["+strings.Join(branches, ",")+
		"]\npermissions: {id-token: write}\njobs:\n"+jobs.String())
	for _, format := range []string{"text", "json"} {
		code, out, errs := run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--format", format)
		if code != 0 || errs != "" {
			t.Fatalf("%s: exit %d stderr %q", format, code, errs)
		}
		if len(out) <= 4<<20 || len(out) > MaxOutputBytes {
			t.Errorf("%s: %d bytes, want between 4 MiB and the cap", format, len(out))
		}
	}
}

func lintWorkflow() string {
	return fixturePath("..", "..", "testdata", "workflows", "lint", ".github", "workflows", "triage.yml")
}

func TestLintCommand(t *testing.T) {
	code, out, errs := run("lint", "--policy", policyFixture("lint-workflow-ref.json"),
		"--workflow", lintWorkflow(), "--repo-facts", fixture("new-service-full.yaml"))
	if code != 1 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	for _, want := range []string{"LINT-001 warning: policy statement #1 AllowByWorkflow", "LINT-004 warning: workflow ", "job label",
		"summary: 2 warnings", "never\nchanges a verdict"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// Policy only, and workflow only.
	if code, out, _ := run("lint", "--policy", policyFixture("lint-workflow-ref.json")); code != 1 || !strings.Contains(out, "summary: 1 warning\n") {
		t.Errorf("policy only: exit %d\n%s", code, out)
	}
	if code, out, _ := run("lint", "--workflow", lintWorkflow(), "--repo-facts", fixture("new-service-full.yaml")); code != 1 || !strings.Contains(out, "summary: 1 warning\n") {
		t.Errorf("workflow only: exit %d\n%s", code, out)
	}
	// Nothing to report: exit 0.
	if code, out, _ := run("lint", "--policy", policyFixture("immutable-any-ref.json"),
		"--workflow", fixturePath("..", "..", "testdata", "workflows", "readme", ".github", "workflows", "deploy.yml"),
		"--repo-facts", fixture("new-service-full.yaml")); code != 0 || !strings.Contains(out, "summary: 0 warnings") {
		t.Errorf("clean: exit %d\n%s", code, out)
	}
}

// A warning never changes a verdict: explain on the same policy still gives
// UNKNOWN for the unlisted key, never ALLOW (KEY-003).
func TestLintDoesNotChangeVerdicts(t *testing.T) {
	code, out, _ := run("explain", "--claims", fixturePath("..", "..", "testdata", "claims", "decoded.json"),
		"--policy", policyFixture("lint-workflow-ref.json"), "--role-arn", roleARN)
	if code != 1 || !strings.Contains(out, "verdict    UNKNOWN") || strings.Contains(out, "verdict    ALLOW") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestLintInputErrors(t *testing.T) {
	good := policyFixture("lint-workflow-ref.json")
	facts := fixture("new-service-full.yaml")
	for name, args := range map[string][]string{
		"no input":                 {"lint"},
		"workflow without facts":   {"lint", "--workflow", lintWorkflow()},
		"facts without workflow":   {"lint", "--policy", good, "--repo-facts", facts},
		"called without workflow":  {"lint", "--policy", good, "--called", "a=b"},
		"bad called":               {"lint", "--workflow", lintWorkflow(), "--repo-facts", facts, "--called", "nope"},
		"positional":               {"lint", "--policy", good, "extra"},
		"unknown flag":             {"lint", "--format", "json"},
		"missing policy file":      {"lint", "--policy", filepath.Join(t.TempDir(), "none.json")},
		"policy with a token":      {"lint", "--policy", writeTemp(t, "p.json", `{"x":"`+token()+`"}`)},
		"workflow with a token":    {"lint", "--workflow", writeTemp(t, "w.yml", "on: push\n# "+token()+"\njobs: {a: {runs-on: x}}\n"), "--repo-facts", facts},
		"policy is not a document": {"lint", "--policy", writeTemp(t, "p.json", `[1]`)},
		"duplicate key in policy":  {"lint", "--policy", writeTemp(t, "p.json", `{"Version":"2012-10-17","Version":"2012-10-17"}`)},
	} {
		code, out, errs := run(args...)
		if code != 2 || out != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q", name, code, out, errs)
		}
		assertNoToken(t, token(), out, errs)
	}
}

func TestLintOutputCap(t *testing.T) {
	defer func(n int) { maxOutput = n }(maxOutput)
	maxOutput = 100
	code, out, errs := run("lint", "--policy", policyFixture("lint-workflow-ref.json"))
	if code != 2 || out != "" || !strings.Contains(errs, "larger than 64 MiB") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errs)
	}
}

func TestReadmeLintOutputMatches(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	root := fixturePath("..", "..")
	code, out, errs := run("lint", "--policy", fixturePath(root, "testdata", "policies", "lint-workflow-ref.json"),
		"--workflow", fixturePath(root, "testdata", "workflows", "lint", ".github", "workflows", "triage.yml"),
		"--repo-facts", fixture("new-service-full.yaml"))
	if code != 1 {
		t.Fatalf("exit %d, stderr %q", code, errs)
	}
	out = strings.ReplaceAll(out, filepath.ToSlash(root)+"/", "")
	shown := "$ oidcwhy lint --policy testdata/policies/lint-workflow-ref.json --workflow testdata/workflows/lint/.github/workflows/triage.yml --repo-facts testdata/repofacts/new-service-full.yaml"
	block := "```text\n" + shown + "\n\n" + out + "```\n"
	if !strings.Contains(string(readme), block) {
		t.Errorf("README does not contain the real output block:\n%s", block)
	}
}

// B4: the streamed JSON is byte for byte what json.Encoder wrote before.
func TestClaimsJSONStreamMatchesEncoder(t *testing.T) {
	wfDir := fixturePath("..", "..", "testdata", "workflows", "caller", ".github", "workflows")
	_, out, errs := run("claims", "--workflow", fixturePath(wfDir, "deploy.yml"), "--workflow", fixturePath(wfDir, "release.yml"),
		"--repo-facts", fixture("new-service-full.yaml"), "--format", "json")
	if errs != "" {
		t.Fatal(errs)
	}
	var v struct {
		Repo     string            `json:"repo"`
		Contexts []json.RawMessage `json:"contexts"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || len(v.Contexts) == 0 {
		t.Fatalf("%v %d", err, len(v.Contexts))
	}
	var full map[string]any
	_ = json.Unmarshal([]byte(out), &full)
	var want bytes.Buffer
	enc := json.NewEncoder(&want)
	enc.SetIndent("", "  ")
	// Re-encode through the typed shape to keep key order.
	type ctxs struct {
		Repo     string            `json:"repo"`
		Contexts []json.RawMessage `json:"contexts"`
	}
	if err := enc.Encode(ctxs{v.Repo, v.Contexts}); err != nil {
		t.Fatal(err)
	}
	if want.String() != out {
		t.Errorf("streamed JSON differs from json.Encoder output")
	}
	for _, c := range []struct {
		name string
		in   []claims.Context
		want string
	}{
		{"nil", nil, "{\n  \"repo\": \"o/r\",\n  \"contexts\": null\n}\n"},
		{"empty", []claims.Context{}, "{\n  \"repo\": \"o/r\",\n  \"contexts\": []\n}\n"},
	} {
		var b bytes.Buffer
		if err := writeClaimsJSON(&b, "o/r", c.in); err != nil || b.String() != c.want {
			t.Errorf("%s: %q %v", c.name, b.String(), err)
		}
	}
}

// B4: over the cap, the JSON report stops at the cap instead of being built
// whole in memory first.
func TestClaimsJSONStopsAtCap(t *testing.T) {
	defer func(n int) { maxOutput = n }(maxOutput)
	wf := bigWorkflow(t, 100, 100)
	alloc := func() (uint64, int, string, string) {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		code, out, errs := run("claims", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--format", "json")
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc, code, out, errs
	}
	full, code, out, _ := alloc() // under the default cap: the whole report
	if code != 0 || len(out) < 20<<20 {
		t.Fatalf("full run: exit %d, %d bytes", code, len(out))
	}
	maxOutput = 64 << 10
	capped, code, out, errs := alloc()
	if code != 2 || out != "" || !strings.Contains(errs, "larger than") {
		t.Fatalf("exit %d stdout %d stderr %q", code, len(out), errs)
	}
	t.Logf("allocated: full report %d MB, capped %d MB", full>>20, capped>>20)
	if capped*3 > full {
		t.Errorf("capped run allocated %d bytes, full run %d: the report was built past the cap", capped, full)
	}
}

func bigWorkflow(t *testing.T, nBranches, nJobs int) string {
	t.Helper()
	branches := make([]string, nBranches)
	for i := range branches {
		branches[i] = fmt.Sprintf("b%03d", i)
	}
	var jobs strings.Builder
	for i := 0; i < nJobs; i++ {
		fmt.Fprintf(&jobs, "  j%03d:\n    runs-on: x\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n", i)
	}
	return writeTemp(t, "big.yml", "on:\n  push:\n    branches: ["+strings.Join(branches, ",")+
		"]\npermissions: {id-token: write}\njobs:\n"+jobs.String())
}
