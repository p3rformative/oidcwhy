package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"unicode"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata/golden")

// explainRuns are the runs whose JSON and SARIF output are goldens. Paths are
// relative to the repository root (the tests chdir there).
var explainRuns = []struct {
	name string
	args []string
	code int
}{
	{"readme-workflow", []string{"explain", "--workflow", "testdata/workflows/readme/.github/workflows/deploy.yml",
		"--policy", "testdata/policies/legacy-sub.json", "--role-arn", roleARN, "--repo-facts", "testdata/repofacts/new-service-full.yaml"}, 1},
	{"readme-claims", []string{"explain", "--claims", "testdata/claims/pull-request.json",
		"--policy", "testdata/policies/immutable-any-ref.json", "--role-arn", roleARN}, 1},
	{"caller", []string{"explain", "--workflow", "testdata/workflows/caller/.github/workflows/call-shared.yml",
		"--called", "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2=testdata/workflows/library/.github/workflows/aws-deploy.yml",
		"--policy", "testdata/policies/immutable-any-ref.json", "--role-arn", roleARN, "--repo-facts", "testdata/repofacts/new-service-full.yaml"}, -1},
	{"terraform-state", []string{"explain", "--claims", "testdata/claims/decoded.json", "--policy", "testdata/terraform/state.json"}, -1},
}

func toRoot(t *testing.T) {
	t.Helper()
	t.Chdir(filepath.Join("..", ".."))
}

func withFormat(args []string, f string) []string {
	return append(append([]string{}, args...), "--format", f)
}

// OUT-001, OUT-002: JSON and SARIF output match goldens, and exit codes are
// the same as for text output.
func TestExplainFormatGoldens(t *testing.T) {
	toRoot(t)
	for _, r := range explainRuns {
		textCode, _, errs := run(r.args...)
		if errs != "" || (r.code >= 0 && textCode != r.code) {
			t.Fatalf("%s: text exit %d stderr %q", r.name, textCode, errs)
		}
		for _, f := range []string{"json", "sarif"} {
			code, out, errs := run(withFormat(r.args, f)...)
			if code != textCode || errs != "" {
				t.Fatalf("%s %s: exit %d (text %d) stderr %q", r.name, f, code, textCode, errs)
			}
			golden := filepath.Join("testdata", "golden", "explain-"+r.name+"."+f)
			if *update {
				if err := os.WriteFile(golden, []byte(out), 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if out != string(want) {
				t.Errorf("%s %s differs from %s (run go test ./internal/cli -run Goldens -update)", r.name, f, golden)
			}
		}
	}
}

// jsonKeys collects every object key in v, with "properties" bags of SARIF
// skipped (they hold oidcwhy's own fields, collected separately).
func jsonKeys(v any, keys map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			keys[k] = true
			jsonKeys(e, keys)
		}
	case []any:
		for _, e := range x {
			jsonKeys(e, keys)
		}
	}
}

// OUT-001: every field the JSON report can emit is documented in
// docs/output.md. The fixtures together emit each optional field.
func TestJSONFieldsDocumented(t *testing.T) {
	toRoot(t)
	doc, err := os.ReadFile(filepath.Join("docs", "output.md"))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	runs := [][]string{}
	for _, r := range explainRuns {
		runs = append(runs, r.args)
	}
	// A skipped context, a Deny "*" inference note, an unsupported element,
	// a budget note and a sub format hint come from these.
	denyStar := writeTemp(t, "deny.json", `{"Version":"2012-10-17","Statement":[{"Sid":"A","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","NotResource":"x"},{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"${aws:PrincipalTag/team}"}}}]}`)
	runs = append(runs, []string{"explain", "--claims", "testdata/claims/decoded.json", "--policy", denyStar, "--role-arn", roleARN})
	for _, args := range runs {
		_, out, errs := run(withFormat(args, "json")...)
		var v any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("invalid JSON (%v), stderr %q", err, errs)
		}
		jsonKeys(v, keys)
	}
	var missing []string
	for k := range keys {
		if !bytes.Contains(doc, []byte("`"+k+"`")) {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("fields not documented in docs/output.md: %v", missing)
	}
	for _, k := range []string{"inferred", "inference_note", "statements", "conditions", "claim"} {
		if !keys[k] {
			t.Errorf("no fixture emits %q; the documentation check does not cover it", k)
		}
	}
}

// The JSON example in docs/output.md is real output.
func TestOutputDocExampleMatches(t *testing.T) {
	toRoot(t)
	doc, err := os.ReadFile(filepath.Join("docs", "output.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"json", "sarif"} {
		args := withFormat(explainRuns[0].args, f)
		_, out, _ := run(args...)
		shown := "$ oidcwhy " + strings.Join(args, " ")
		block := "```" + "text\n" + shown + "\n\n" + out + "```\n"
		if !bytes.Contains(doc, []byte(block)) {
			t.Errorf("docs/output.md does not contain the real %s block:\n%s", f, block)
		}
	}
}

// OUT-002: the SARIF log has the structure SARIF 2.1.0 requires for the
// properties oidcwhy fills (sections 3.13, 3.14, 3.19, 3.27, 3.49). Full
// validation against the OASIS JSON schema is done outside the repository
// (see docs/output.md).
func TestSARIFStructure(t *testing.T) {
	toRoot(t)
	abs, err := filepath.Abs(filepath.Join("testdata", "policies", "immutable-any-ref.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]string{
		explainRuns[0].args, explainRuns[1].args, explainRuns[2].args, explainRuns[3].args,
		{"explain", "--claims", "testdata/claims/pull-request.json", "--policy", abs, "--role-arn", roleARN},
	}
	for _, args := range cases {
		code, out, errs := run(withFormat(args, "sarif")...)
		if errs != "" {
			t.Fatalf("stderr %q", errs)
		}
		var log struct {
			Schema  string `json:"$schema"`
			Version string `json:"version"`
			Runs    []struct {
				Tool struct {
					Driver struct {
						Name  string `json:"name"`
						Rules []struct {
							ID string `json:"id"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
				Results []struct {
					RuleID    string `json:"ruleId"`
					RuleIndex int    `json:"ruleIndex"`
					Kind      string `json:"kind"`
					Level     string `json:"level"`
					Message   struct {
						Text string `json:"text"`
					} `json:"message"`
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
						} `json:"physicalLocation"`
					} `json:"locations"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal([]byte(out), &log); err != nil {
			t.Fatal(err)
		}
		if log.Version != "2.1.0" || log.Schema != SARIFSchemaURI || len(log.Runs) != 1 || log.Runs[0].Tool.Driver.Name != "oidcwhy" {
			t.Fatalf("bad log header: %+v", log)
		}
		run := log.Runs[0]
		if (code == 0) != (len(run.Results) == 0) {
			t.Errorf("exit %d with %d results", code, len(run.Results))
		}
		for _, r := range run.Results {
			if r.RuleIndex < 0 || r.RuleIndex >= len(run.Tool.Driver.Rules) || run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
				t.Errorf("ruleIndex %d does not point at %s", r.RuleIndex, r.RuleID)
			}
			if r.Kind != "fail" || (r.Level != "error" && r.Level != "warning") || r.Message.Text == "" {
				t.Errorf("bad result: %+v", r)
			}
			if len(r.Locations) != 1 {
				t.Fatalf("want one location, got %d", len(r.Locations))
			}
			u, err := url.Parse(r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
			if err != nil || u.String() == "" {
				t.Errorf("bad uri %q", r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
			}
			if u.Scheme != "" || strings.HasPrefix(u.Path, "/") {
				t.Errorf("artifact URI is not relative: %q", u)
			}
		}
	}
}

func TestArtifactLocation(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"testdata/w.yml":                           "testdata/w.yml",
		filepath.Join(cwd, "testdata", "w.yml"):    "testdata/w.yml",
		"dir with space/a:b.yml":                   "dir%20with%20space/a:b.yml",
		"../up/deploy.yml":                         "../up/deploy.yml",
		filepath.Join(filepath.Dir(cwd), "up.yml"): "../up.yml",
		"percent%/deploy.yml":                      "percent%25/deploy.yml",
	} {
		got := artifactLocation(in)
		if got.URI != want || got.URIBaseID != "SRCROOT" {
			t.Errorf("artifactLocation(%q) = %+v, want %q under SRCROOT", in, got, want)
		}
	}

	// "a:b.yml" is not the same path on every platform, so it is not in the
	// table above. A colon is a legal character in a POSIX file name, so
	// there the string names a file in the working directory, and its URI
	// needs the "./" that keeps "a:" from being read as a URI scheme. A
	// colon cannot appear in a Windows file name, so there the same string
	// is drive-relative and names b.yml on drive A:. That file has no path
	// relative to the working directory, so it gets the absolute file URI
	// and no SRCROOT base that OUT-002 describes for another drive.
	got := artifactLocation("a:b.yml")
	if runtime.GOOS == "windows" {
		if !strings.HasPrefix(got.URI, "file:///") || got.URIBaseID != "" {
			t.Errorf(`artifactLocation("a:b.yml") = %+v, want an absolute file URI with no base`, got)
		}
	} else if got.URI != "./a:b.yml" || got.URIBaseID != srcRoot {
		t.Errorf(`artifactLocation("a:b.yml") = %+v, want "./a:b.yml" under SRCROOT`, got)
	}
}

// P-4 (Auditor): the same file gives the same SARIF log whether its path is
// given relative or absolute.
func TestSARIFSameForRelativeAndAbsolutePaths(t *testing.T) {
	toRoot(t)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel := withFormat(explainRuns[0].args, "sarif")
	abs := append([]string{}, rel...)
	for i, a := range abs {
		if strings.HasPrefix(a, "testdata/") {
			abs[i] = filepath.Join(cwd, a)
		}
	}
	_, a, _ := run(rel...)
	_, b, _ := run(abs...)
	if a != b || !strings.Contains(a, `"uriBaseId": "SRCROOT"`) {
		t.Errorf("relative and absolute runs differ or lack SRCROOT:\n%s\n---\n%s", a, b)
	}
	c1, c2 := withFormat(explainRuns[1].args, "sarif"), withFormat(explainRuns[1].args, "sarif")
	c2[4] = filepath.Join(cwd, c2[4])
	_, a, _ = run(c1...)
	_, b, _ = run(c2...)
	if a != b {
		t.Errorf("--claims: relative and absolute policy paths differ")
	}
}

// A JSON or SARIF report over the output cap is not printed (exit 2), as
// for text.
func TestFormatOutputCap(t *testing.T) {
	toRoot(t)
	defer func(n int) { maxOutput = n }(maxOutput)
	maxOutput = 512
	for _, f := range []string{"json", "sarif"} {
		code, out, errs := run(withFormat(explainRuns[0].args, f)...)
		if code != 2 || out != "" || !strings.Contains(errs, "larger than") {
			t.Errorf("%s: exit %d stdout %d bytes stderr %q", f, code, len(out), errs)
		}
	}
}

func TestFormatFlagErrors(t *testing.T) {
	toRoot(t)
	code, out, errs := run(withFormat(explainRuns[1].args, "xml")...)
	if code != 2 || out != "" || !strings.Contains(errs, "--format must be text, json or sarif") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errs)
	}
	// lint has no --format.
	if code, _, _ := run("lint", "--policy", "testdata/policies/legacy-sub.json", "--format", "json"); code != 2 {
		t.Errorf("lint --format: exit %d", code)
	}
}

// B1 (Auditor): a Deny with a "*" principal that may apply makes the result
// UNKNOWN; the note must not say the verdict is or stays DENY.
func TestExplainDenyStarNoteUnknown(t *testing.T) {
	toRoot(t)
	p := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity"},`+
		`{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"${aws:PrincipalTag/team}"}}}]}`)
	code, out, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", p, "--role-arn", roleARN)
	if code != 1 || errs != "" {
		t.Fatalf("exit %d stderr %q", code, errs)
	}
	if !strings.Contains(out, "verdict    UNKNOWN [EVAL-003]") ||
		!strings.Contains(out, "so this Deny may apply and the result cannot be ALLOW [POL-003]") {
		t.Errorf("missing UNKNOWN verdict or note:\n%s", out)
	}
	for _, bad := range []string{"stays DENY", "verdict is DENY"} {
		if strings.Contains(out, bad) {
			t.Errorf("output says %q for an UNKNOWN verdict:\n%s", bad, out)
		}
	}
}

// B5 (Auditor): lint does not print names copied from the input unless they
// are plain names, so a compact JWS in the forms the JWT check misses
// (IN-001) is not echoed through a condition key, a Sid or a job ID.
func TestLintDoesNotEchoGapTokens(t *testing.T) {
	toRoot(t)
	e := base64.RawURLEncoding.EncodeToString
	h, s := e([]byte(`{"alg":"none","typ":"JWT"}`)), e([]byte("synthetic-signature"))
	jws := func(payload string) string { return h + "." + e([]byte(payload)) + "." + s }
	full := jws(`{"sub":"repo:example-org/x:ref:refs/heads/main"}`)
	gaps := map[string]string{
		"text": jws("synthetic payload"), "array": jws("[1,2,3]"), "space": jws(` {"sub":"x"}`), "nested": jws(full),
	}
	const provider = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	for name, tok := range gaps {
		key := writeTemp(t, "key.json", `{"Version":"2012-10-17","Statement":[{"Sid":"S","Effect":"Allow","Principal":`+provider+
			`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:`+tok+`":"x"}}}]}`)
		sid := writeTemp(t, "sid.json", `{"Version":"2012-10-17","Statement":[{"Sid":"`+tok+`","Effect":"Allow","Principal":`+provider+
			`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:workflow_ref":"x"}}}]}`)
		job := writeTemp(t, "job.yml", "on: pull_request_target\npermissions: {id-token: write}\njobs:\n  \""+tok+
			"\":\n    runs-on: ubuntu-latest\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n")
		for what, args := range map[string][]string{
			"key": {"lint", "--policy", key},
			"sid": {"lint", "--policy", sid},
			"job": {"lint", "--workflow", job, "--repo-facts", "testdata/repofacts/new-service-full.yaml"},
		} {
			code, out, errs := run(args...)
			if code != 1 {
				t.Errorf("%s/%s: exit %d stderr %q (want a warning)", name, what, code, errs)
			}
			for _, seg := range strings.Split(tok, ".") {
				if len(seg) >= 10 && (strings.Contains(out, seg) || strings.Contains(errs, seg)) {
					t.Errorf("%s/%s: output contains part of the token\n%s%s", name, what, out, errs)
				}
			}
			if !strings.Contains(out, "not shown") {
				t.Errorf("%s/%s: no placeholder in\n%s", name, what, out)
			}
		}
	}
}

// B3 (Auditor): --help lists the per-file, comparison-length and glob limits.
func TestHelpListsLimits(t *testing.T) {
	_, out, _ := run("help")
	for _, want := range []string{"1 MiB each", "longer than 2,048 bytes is not compared", "budget of 100,000,000",
		"[--format text|json|sarif]", "--tf-address ADDRESS", "terraform show -json"} {
		if !strings.Contains(out, want) {
			t.Errorf("help is missing %q", want)
		}
	}
	if regexp.MustCompile(`(?i)planned[^\n]*(json|sarif)`).MatchString(out) {
		t.Error("help still says JSON or SARIF is planned")
	}
}

// P-2 (Auditor): with 10,000 contexts whose refs are about 10,000 characters
// long, JSON is clipped like text and fits the output cap, so all three
// formats give the same exit code (OUT-001).
func TestJSONClippedAtContextLimit(t *testing.T) {
	branches := make([]string, 100)
	for i := range branches {
		branches[i] = strings.Repeat("b", 9800) + fmt.Sprintf("%03d", i)
	}
	var jobs strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&jobs, "  j%03d:\n    runs-on: x\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n", i)
	}
	wf := writeTemp(t, "long.yml", "on:\n  push:\n    branches: ["+strings.Join(branches, ",")+
		"]\npermissions: {id-token: write}\njobs:\n"+jobs.String())
	pol := writeTemp(t, "env.json", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:environment":"*"}}}]}`)
	args := []string{"explain", "--workflow", wf, "--repo-facts", fixture("new-service-full.yaml"), "--policy", pol, "--role-arn", roleARN}
	textCode, _, _ := run(args...)
	if textCode == 2 {
		t.Fatal("text: exit 2")
	}
	for _, f := range []string{"json", "sarif"} {
		code, out, errs := run(withFormat(args, f)...)
		if code != textCode || errs != "" {
			t.Fatalf("%s: exit %d stderr %q", f, code, errs)
		}
		if f == "json" {
			if strings.Contains(out, strings.Repeat("b", MaxShownChars+1)) || !strings.Contains(out, "… (+") {
				t.Errorf("JSON values are not clipped")
			}
			t.Logf("JSON: %d MB", len(out)>>20)
		}
	}
}

// P-3 (Auditor): the compact JWS forms the input check does not detect
// (IN-001) are not printed by explain, in any format, wherever they come
// from (OUT-003).
func TestExplainDoesNotEchoGapTokens(t *testing.T) {
	toRoot(t)
	e := base64.RawURLEncoding.EncodeToString
	h, sig := e([]byte(`{"alg":"none","typ":"JWT"}`)), e([]byte("synthetic-signature"))
	jws := func(payload string) string { return h + "." + e([]byte(payload)) + "." + sig }
	full := jws(`{"sub":"repo:example-org/x:ref:refs/heads/main"}`)
	gaps := map[string]string{
		"text": jws("synthetic payload"), "array": jws("[1,2,3]"), "space": jws(` {"sub":"x"}`), "nested": jws(full),
		"empty-object": jws("{}"), "no-signature": h + "." + e([]byte("synthetic payload")) + ".",
		"long": jws(strings.Repeat("synthetic ", 40)),
	}
	const provider = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	for name, tok := range gaps {
		stmt := func(sid, op, key, val string) string {
			return writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":[{"Sid":"`+sid+`","Effect":"Allow","Principal":`+provider+
				`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"`+op+`":{"`+key+`":"`+val+`"}}}]}`)
		}
		sub := "token.actions.githubusercontent.com:sub"
		wf := writeTemp(t, "w.yml", "on: push\npermissions: {id-token: write}\njobs:\n  \""+tok+
			"\":\n    runs-on: ubuntu-latest\n    environment: \""+tok+"\"\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n")
		claimsFile := writeTemp(t, "c.json", `{"sub":"`+tok+`","aud":"sts.amazonaws.com"}`)
		ok := stmt("S", "StringLike", sub, "repo:example-org/*")
		cases := map[string][]string{
			"sid":    {"explain", "--claims", "testdata/claims/decoded.json", "--policy", stmt(tok, "StringLike", sub, "x"), "--role-arn", roleARN},
			"key":    {"explain", "--claims", "testdata/claims/decoded.json", "--policy", stmt("S", "StringLike", "token.actions.githubusercontent.com:"+tok, "x"), "--role-arn", roleARN},
			"op":     {"explain", "--claims", "testdata/claims/decoded.json", "--policy", stmt("S", tok, sub, "x"), "--role-arn", roleARN},
			"value":  {"explain", "--claims", "testdata/claims/decoded.json", "--policy", stmt("S", "StringLike", sub, tok), "--role-arn", roleARN},
			"claims": {"explain", "--claims", claimsFile, "--policy", ok, "--role-arn", roleARN},
			"job":    {"explain", "--workflow", wf, "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--policy", ok, "--role-arn", roleARN},
		}
		for what, args := range cases {
			for _, f := range []string{"text", "json", "sarif"} {
				code, out, errs := run(withFormat(args, f)...)
				if code == 2 {
					// Rejected outright is fine, as long as nothing is echoed.
					t.Logf("%s/%s/%s: exit 2 %q", name, what, f, errs)
				}
				for _, seg := range strings.Split(tok, ".") {
					if len(seg) >= 10 && (strings.Contains(out, seg) || strings.Contains(errs, seg)) {
						t.Errorf("%s/%s/%s: output contains part of the token:\n%s%s", name, what, f, out, errs)
					}
				}
				if f == "json" && code != 2 {
					var v any
					if err := json.Unmarshal([]byte(out), &v); err != nil {
						t.Errorf("%s/%s: redacted JSON is invalid: %v", name, what, err)
					}
				}
			}
		}
	}
}

func TestRedactTokenLike(t *testing.T) {
	for in, want := range map[string]string{
		"x eyJhbGciOiJub25lIn0.c3ludGhldGlj.c2ln y":        "x " + RedactedToken + " y",
		"eyJhbGciOiJub25lIn0.e30.":                         RedactedToken,
		"testdata/workflows/aws-deploy.yml":                "testdata/workflows/aws-deploy.yml",
		"token.actions.githubusercontent.com:sub":          "token.actions.githubusercontent.com:sub",
		"repo:example-org/new-service:ref:refs/heads/main": "repo:example-org/new-service:ref:refs/heads/main",
		// N-1: a token glued to a letter, digit, '_' or '-' on the left.
		"theyJhbGciOiJub25lIn0.c3ludGhldGlj.c2ln":           "th" + RedactedToken,
		"x-" + "eyJ" + "hbGciOiJub25lIn0.c3ludGhldGlj.c2ln": "x-" + RedactedToken,
		"StringLikeeyJhbGciOiJub25lIn0.c3ludGhldGlj.c2ln":   "StringLike" + RedactedToken,
		"9" + "eyJ" + "hbGciOiJub25lIn0.c3ludGhldGlj.c2ln":  "9" + RedactedToken,
		"_" + "eyJ" + "hbGciOiJub25lIn0.c3ludGhldGlj.c2ln":  "_" + RedactedToken,
		// N-2: standard base64 ('+', '/', padding '=').
		"eyJhbGciOiJub25lIn0=.c3ludGhldGljIHBheWxvYWQ.c2ln":                     RedactedToken,
		"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.+//+IHN5bnRoZXRpYz4+Pj8/Pw==.c2ln": RedactedToken,
		"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.////IHN5bnRoZXRpYw==.c2ln":         RedactedToken,
		// B-a: a short invented alg gives a short header that starts with eyJ
		// ({"alg":"x"} is 15 characters, {"alg":"  "} is 16); not a path.
		"eyJ" + "hbGciOiJ4In0.YQ.":             RedactedToken,
		"eyJ" + "hbGciOiJ4In0.cGF5bG9hZA.c2ln": RedactedToken,
		"eyJ" + "hbGciOiIgICJ9.YQ.":            RedactedToken,
		// Paths keep their shape.
		"example-org/new-service/.github/workflows/deploy.yml@main":                   "example-org/new-service/.github/workflows/deploy.yml@main",
		"example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2":       "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2",
		"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com",
		// R4-1: a reusable workflow ref whose first component starts with eyJ
		// is a path, not a JOSE header (its header segment does not decode to
		// a JSON object), so it is kept.
		"eyJorg/repo/.github/workflows/x.yml@v2":                                 "eyJorg/repo/.github/workflows/x.yml@v2",
		"eyJorg/shared-workflows/.github/workflows/aws-deploy.yml@v2":            "eyJorg/shared-workflows/.github/workflows/aws-deploy.yml@v2",
		"eyJplatform/shared-workflows/.github/workflows/aws-deploy.yml@v2":       "eyJplatform/shared-workflows/.github/workflows/aws-deploy.yml@v2",
		"eyJorg/repo/sub/path/.github/workflows/x.yml@v2":                        "eyJorg/repo/sub/path/.github/workflows/x.yml@v2",
		"example-org/new-service/.github/workflows/eyJdeploy.yml@v2":             "example-org/new-service/.github/workflows/eyJdeploy.yml@v2",
		"eyJservice/.github/workflows/aws-deploy.yml@v2":                         "eyJservice/.github/workflows/aws-deploy.yml@v2",
		"eyJorg/shared-workflows/.github/workflows/aws-deploy.yml@refs/heads/v2": "eyJorg/shared-workflows/.github/workflows/aws-deploy.yml@refs/heads/v2",
	} {
		if got := string(redactTokenLike([]byte(in))); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// OUT-004 (B1 of PR #6): no line of a report is a workflow command for the
// GitHub Actions runner, which splits lines on \n and \r and trims leading
// whitespace before looking for "::".
func TestReportsCarryNoWorkflowCommands(t *testing.T) {
	toRoot(t)
	const provider = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	for _, inj := range []string{`\n::warning::x`, `\r::warning::x`, `\r\n  ::error file=a::x`, `\n##[warning]x`, "\\u2003\\n\\u00a0::notice::x",
		`\n\ufeff::error::bom`, `text ##[error]mid`, `\ufeff##[warning]bom`} {
		pol := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":[{"Sid":"S","Effect":"Allow","Principal":`+provider+
			`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"x`+inj+
			`","token.actions.githubusercontent.com:workflow_ref`+inj+`":"y"}}}]}`)
		wf := writeTemp(t, "w.yml", "on: push\npermissions: {id-token: write}\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    environment: \"prod"+
			inj+"\"\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n")
		for _, args := range [][]string{
			{"explain", "--claims", "testdata/claims/decoded.json", "--policy", pol, "--role-arn", roleARN},
			{"explain", "--workflow", wf, "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--policy", pol, "--role-arn", roleARN},
			{"claims", "--workflow", wf, "--repo-facts", "testdata/repofacts/new-service-full.yaml"},
			{"lint", "--policy", pol},
		} {
			code, out, errs := run(args...)
			if code == 2 {
				t.Errorf("%q %v: exit 2 %q", inj, args[:2], errs)
				continue
			}
			if !regexp.MustCompile(`\\::|##\x{200b}\[|\\r|not shown`).MatchString(out) {
				t.Errorf("%q %v: the injected text is not in the report at all:\n%s", inj, args[:2], out)
			}
			// The old parser of the runner finds "##[" anywhere in a line.
			if strings.Contains(out, "##[") || strings.Contains(errs, "##[") {
				t.Errorf("%q %v: output contains ##[:\n%s%s", inj, args[:2], out, errs)
			}
			for _, line := range regexp.MustCompile(`\r\n|\r|\n`).Split(out, -1) {
				rest := strings.TrimLeftFunc(line, func(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' })
				if strings.HasPrefix(rest, "::") {
					t.Errorf("%q %v: workflow command line %q", inj, args[:2], line)
				}
			}
		}
	}
}

// R3-2: sub (text and JSON) goes through OUT-003 and OUT-004 like the other
// reports.
func TestSubOutputRedactedAndNeutralized(t *testing.T) {
	toRoot(t)
	tok := "eyJ" + "hbGciOiJub25lIiwidHlwIjoiSldUIn0.c3ludGhldGljIHBheWxvYWQ.c2ln"
	for _, c := range []struct{ flag, value string }{
		{"--ref", "refs/heads/x##[error]y"},
		{"--ref", "refs/heads/text ##[warning]mid"},
		{"--environment", "x-\n##[error]z"},
		{"--environment", "x-" + tok},
	} {
		value := strings.ReplaceAll(c.value, "\\n", "\n")
		for _, f := range []string{"text", "json"} {
			code, out, errs := run("sub", "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--event", "push", c.flag, value, "--format", f)
			if code != 0 {
				t.Errorf("%s %q %s: exit %d %s", c.flag, c.value, f, code, errs)
			}
			if strings.Contains(out, "##[") {
				t.Errorf("%s %q %s: output contains ##[:\n%s", c.flag, c.value, f, out)
			}
			if strings.Contains(out, tok) {
				t.Errorf("%s %q %s: output contains the token:\n%s", c.flag, c.value, f, out)
			}
			// The neutralized or redacted value must be in the output, not
			// just the dangerous form missing.
			if strings.Contains(value, "##[") && !strings.Contains(out, "##\u200b[") {
				t.Errorf("%s %q %s: output does not contain ##\u200b[:\n%s", c.flag, c.value, f, out)
			}
			if strings.Contains(value, tok) && !strings.Contains(out, RedactedToken) {
				t.Errorf("%s %q %s: output does not contain %s:\n%s", c.flag, c.value, f, RedactedToken, out)
			}
			if f == "json" {
				var v any
				if err := json.Unmarshal([]byte(out), &v); err != nil {
					t.Errorf("sub json is not valid JSON: %v", err)
				}
			}
		}
	}
}

// The output cap counts the bytes after neutralization.
func TestOutputCapAfterNeutralization(t *testing.T) {
	old := maxOutput
	defer func() { maxOutput = old }()
	c := &cappedBuffer{}
	c.Write([]byte("a##[b"))
	maxOutput = c.buf.Len() // fits before neutralization, not after
	var out bytes.Buffer
	if err := c.flush(&out); err == nil || out.Len() != 0 {
		t.Errorf("flush err=%v printed %d bytes, want too-large error and nothing printed", err, out.Len())
	}
}

// R4-1 and R4-2: OUT-003 decides by decoding the header, not by its prefix.
// A header is a JOSE header when it decodes (base64url or standard base64,
// with or without '=' padding) to a JSON object that starts with '{' and has
// an "alg" member. Whitespace may follow '{' (space, tab, LF, CR), so valid
// headers can start with "ew" or "eyA" as well as "eyJ".
func TestRedactByDecodedHeader(t *testing.T) {
	redacted := map[string]string{
		"tab after '{'":   "ewkiYWxnIjoieCJ9",
		"LF after '{'":    "ewoiYWxnIjoieCJ9",
		"CR after '{'":    "ew0iYWxnIjoieCJ9",
		"space after '{'": "eyAiYWxnIjoieCJ9",
	}
	for name, h := range redacted {
		for _, in := range []string{h + ".YQ.", h + ".cGF5bG9hZA.c2ln", "x-" + h + ".YQ."} {
			if got := string(redactTokenLike([]byte(in))); strings.Contains(got, h) || !strings.Contains(got, RedactedToken) {
				t.Errorf("%s: redact(%q) = %q, want %s", name, in, got, RedactedToken)
			}
		}
	}
	// Standard base64 and '=' padding of a short header are redacted too.
	for _, h := range []string{"eyJhbGciOiJ4In0=", "eyJhbGciOiJ4In0"} {
		in := h + ".YQ."
		if got := string(redactTokenLike([]byte(in))); got != RedactedToken {
			t.Errorf("redact(%q) = %q, want %s", in, got, RedactedToken)
		}
	}
	// The header must be a JSON object with "alg": decoded bytes that are not
	// such an object do not make a path-shaped match a token.
	for _, in := range []string{
		"eyJorg/repo/.github/workflows/x.yml@v2",
		"example-org/new-service/.github/workflows/deploy.yml@main",
	} {
		if got := string(redactTokenLike([]byte(in))); got != in {
			t.Errorf("redact(%q) = %q, want it kept", in, got)
		}
	}
	for h, want := range map[string]bool{
		"eyJhbGciOiJ4In0":          true,
		"eyJhbGciOiJ4In0=":         true,
		"ewkiYWxnIjoieCJ9":         true,
		"ewoiYWxnIjoieCJ9":         true,
		"ew0iYWxnIjoieCJ9":         true,
		"eyAiYWxnIjoieCJ9":         true,
		"eyJorg/repo":              false, // '/' is not base64url; standard decode is not JSON
		"eyJservice":               false, // not valid base64 (length)
		"eyJ0eXAiOiJKV1QifQ":       false, // {"typ":"JWT"}: no alg
		"ewogICJ0eXAiOiAiSldUIgp9": false, // JSON without alg
		"eyJhbGciOiJ4Ig":           false, // {"alg":"x" : not an object
	} {
		if got := headerIsJOSE(h); got != want {
			t.Errorf("headerIsJOSE(%q) = %v, want %v", h, got, want)
		}
	}
}

// R4-1: claims prints a reusable workflow ref whose first component starts
// with eyJ as written, in text and JSON.
func TestReusableRefStartingWithEyJIsPrinted(t *testing.T) {
	toRoot(t)
	const uses = "eyJorg/repo/.github/workflows/x.yml@v2"
	wf := writeTemp(t, "w.yml", "on: push\njobs:\n  call:\n    uses: "+uses+"\n    permissions: {id-token: write}\n")
	for _, f := range []string{"text", "json"} {
		code, out, errs := run("claims", "--workflow", wf, "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--format", f)
		if code != 0 || !strings.Contains(out, uses) || strings.Contains(out, RedactedToken) {
			t.Errorf("%s: exit %d, ref not printed as written %q\n%s", f, code, errs, out)
		}
	}
}

// R4-3: the error "event %q needs a ref" that sub prints on stderr goes
// through OUT-003 and OUT-004 like the reports on stdout.
func TestSubEventErrorSanitized(t *testing.T) {
	toRoot(t)
	tok := "eyJ" + "hbGciOiJub25lIiwidHlwIjoiSldUIn0.c3ludGhldGljIHBheWxvYWQ.c2ln"
	for _, c := range []struct{ event, want string }{
		{"push##[error]x", "push##\u200b[error]x"},
		{"push" + tok, "push" + RedactedToken},
		{"push\n##[warning]y", "push\\n##\u200b[warning]y"},
		{"deployment", "deployment"},
	} {
		for _, f := range []string{"text", "json"} {
			code, out, errs := run("sub", "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--event", c.event, "--format", f)
			if code != 2 || out != "" {
				t.Errorf("%q %s: exit %d, stdout %q", c.event, f, code, out)
			}
			if strings.Contains(errs, "##[") || strings.Contains(errs, tok) {
				t.Errorf("%q %s: stderr not sanitized: %q", c.event, f, errs)
			}
			if !strings.Contains(errs, `event "`+c.want+`" needs a ref`) {
				t.Errorf("%q %s: stderr %q, want it to contain event %q", c.event, f, errs, c.want)
			}
		}
	}
}

// M-1 (round 5): the match of the token pattern can start before the token,
// at an "ey" or "ew" that ends a word ("key/", "new-", "survey-", the "new"
// of "example-org/new-service/"). The header is looked for at each place
// that can start a JOSE header, and the text before it is kept.
func TestTokenAfterEyEwIsRedacted(t *testing.T) {
	const h = "eyJhbGciOiJ4In0" // {"alg":"x"}
	sp := base64.RawURLEncoding.EncodeToString([]byte(`{ "alg":"x"}`))
	tab := base64.RawURLEncoding.EncodeToString([]byte("{\t\"alg\":\"x\"}"))
	std := base64.RawStdEncoding.EncodeToString([]byte(`{"alg":"x","k":"` + "\xfb\xff" + `"}`))
	for _, c := range []struct{ in, want string }{
		{"refs/heads/new/" + h + ".e30.sigxx", "refs/heads/new/" + RedactedToken},
		{"key/" + h + ".YQ.", "key/" + RedactedToken},
		{"example-org/new-service/" + h + ".YQ.", "example-org/new-service/" + RedactedToken},
		{"new-" + h + ".YQ.", "new-" + RedactedToken},
		{"survey-" + h + ".YQ.", "survey-" + RedactedToken},
		{"review_" + h + ".YQ.", "review_" + RedactedToken},
		{"key/" + sp + ".YQ.", "key/" + RedactedToken},
		{"new-" + tab + ".YQ.", "new-" + RedactedToken},
		{"key/" + std + ".YQ.", "key/" + RedactedToken},
		// The header can be in a later segment when the text before the
		// token has a dot.
		{"example-org/new-service/.github/x/" + h + ".YQ.", "example-org/new-service/.github/x/" + RedactedToken},
		// Several prefixes in a row, within the limit of places tried.
		{"keykeykey/" + h + ".YQ.", "keykeykey/" + RedactedToken},
		// R4-1 still holds: a ref that starts with eyJ is a path.
		{"eyJorg/repo/.github/workflows/x.yml@v2", "eyJorg/repo/.github/workflows/x.yml@v2"},
		{"example-org/new-service/.github/workflows/eyJdeploy.yml@v2", "example-org/new-service/.github/workflows/eyJdeploy.yml@v2"},
	} {
		if got := string(redactTokenLike([]byte(c.in))); got != c.want {
			t.Errorf("redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// More places than maxHeaderCandidates, none a header: redacted (the match
	// cannot be told apart from a token with a long prefix).
	many := strings.Repeat("eyJa/", maxHeaderCandidates+1) + "b.cc.dd"
	if got := string(redactTokenLike([]byte(many))); got != RedactedToken {
		t.Errorf("redact(%q) = %q, want %q", many, got, RedactedToken)
	}
	// A header after more than maxHeaderCandidates prefixes is still found
	// when it is among the first ones tried, and kept text is not lost.
	few := strings.Repeat("eyJa/", maxHeaderCandidates-1) + h + ".YQ."
	if got := string(redactTokenLike([]byte(few))); got != strings.Repeat("eyJa/", maxHeaderCandidates-1)+RedactedToken {
		t.Errorf("redact(%q) = %q", few, got)
	}
}

// B6-2: the exact threshold of maxHeaderCandidates. "keyAlias" holds one
// header start, "eyA" ('{' and a space), so each "keyAlias/" adds exactly one
// place to try. The match begins at that "ey", so n prefixes give n places
// plus the real header. At the limit (8 places, the header the last one
// tried) the header is found and the text before it is kept; one place more
// (9) is over the limit, and the whole match is redacted, because a match
// with that many places cannot be told apart from a token with a long prefix.
func TestHeaderCandidateThreshold(t *testing.T) {
	const h = "eyJhbGciOiJ4In0" // {"alg":"x"}
	if maxHeaderCandidates != 8 {
		t.Fatalf("maxHeaderCandidates = %d; this test is written for 8", maxHeaderCandidates)
	}
	for _, c := range []struct {
		n          int
		wantPlaces int
		wantFound  bool
	}{
		{maxHeaderCandidates - 1, maxHeaderCandidates, true},  // 7 prefixes, 8 places
		{maxHeaderCandidates, maxHeaderCandidates + 1, false}, // 8 prefixes, 9 places
	} {
		prefix := strings.Repeat("keyAlias/", c.n)
		in := prefix + h + ".YQ."
		// The match starts at the "ey" of the first "keyAlias", so the first
		// character of the input is not part of it.
		m := in[1:]
		if places := countHeaderPlaces(m); places != c.wantPlaces {
			t.Fatalf("%d prefixes: %d places to try, want %d", c.n, places, c.wantPlaces)
		}
		start, tooMany := headerStart(m)
		if c.wantFound {
			if start < 0 || tooMany {
				t.Errorf("%d prefixes: headerStart = (%d, %v), want a header", c.n, start, tooMany)
			}
			if got, want := string(redactTokenLike([]byte(in))), prefix+RedactedToken; got != want {
				t.Errorf("redact(%q) = %q, want %q", in, got, want)
			}
			continue
		}
		if start >= 0 || !tooMany {
			t.Errorf("%d prefixes: headerStart = (%d, %v), want (-1, true)", c.n, start, tooMany)
		}
		// The match begins at the "ey" of the first prefix, so the "k"
		// before it is not part of the match and stays.
		if got, want := string(redactTokenLike([]byte(in))), "k"+RedactedToken; got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// countHeaderPlaces counts the places of m that headerStart would try as the
// start of a JOSE header, without the limit. It repeats the scan of
// headerStart, so the test can state how many places an input has.
func countHeaderPlaces(m string) int {
	n := 0
	for i := 0; i+3 <= len(m); i++ {
		if m[i] != 'e' || !startsJSONObject(m[i:i+3]) {
			continue
		}
		if strings.IndexByte(m[i:], '.') < 0 {
			break
		}
		n++
	}
	return n
}

// O-1: three base64 characters leave two spare bits, so each second byte of
// the header has four spellings. All of them must count as the start of a
// JOSE header, "eyI", "eyK" and "eyL" among them, and nothing else may.
func TestHeaderStartSpellings(t *testing.T) {
	// Every spelling of '{' followed by '"', space, tab, LF or CR.
	for _, second := range []byte{'"', ' ', '\t', '\n', '\r'} {
		b := []byte{'{', second, 0}
		for low := 0; low < 4; low++ {
			b[2] = byte(low) << 6 // the two spare bits are the top of byte 3
			p := base64.RawURLEncoding.EncodeToString(b)[:3]
			if !startsJSONObject(p) {
				t.Errorf("startsJSONObject(%q) = false, want true (for %q)", p, string(b[:2]))
			}
		}
	}
	for _, p := range []string{"eyM", "ey9", "ewA", "ewz", "abc", "eyyy"[:3], "ey", "e"} {
		if len(p) == 3 && startsJSONObject(p) {
			t.Errorf("startsJSONObject(%q) = true, want false", p)
		}
	}
	// A real header for each spelling: the third byte of the header decides
	// it, so the first member name of the JSON object does. Go's JSON
	// decoder accepts a byte that is not valid UTF-8 in a name, so all four
	// spellings have a header that decodes to an object with "alg". Each one
	// must be redacted even when every piece of the match is short enough to
	// look like a path.
	for _, c := range []struct {
		spelling string
		raw      []byte
	}{
		{"eyI", []byte(`{"0":0,"alg":"x"}`)},                                           // name starts 0x30
		{"eyJ", []byte(`{"alg":"x"}`)},                                                 // name starts 0x61
		{"eyK", append(append([]byte(`{"`), 0x80), []byte(`":0,"alg":"x"}`)...)},       // 0x80
		{"eyL", append(append([]byte(`{"`), 0xc3, 0xa9), []byte(`":0,"alg":"x"}`)...)}, // 0xc3 ("é")
	} {
		h := base64.RawURLEncoding.EncodeToString(c.raw)
		if h[:3] != c.spelling {
			t.Fatalf("%q encodes to %q, want it to start with %q", c.raw, h, c.spelling)
		}
		if !headerIsJOSE(h) {
			t.Fatalf("headerIsJOSE(%q) = false, want true", h)
		}
		in := "key/" + h + ".YQ."
		if got, want := string(redactTokenLike([]byte(in))), "key/"+RedactedToken; got != want {
			t.Errorf("%s: redact(%q) = %q, want %q", c.spelling, in, got, want)
		}
	}
}

// B6-1: the text before a JOSE header is kept only when it is path-like. A
// token whose own header has no "alg" is not a header start, so a second
// token glued after it used to leave the first one's payload in the report.
func TestPayloadBeforeHeaderIsRedacted(t *testing.T) {
	const h = "eyJhbGciOiJ4In0" // {"alg":"x"}
	// {"sub":"xxxxxxxxxxxx"}: a header-shaped segment without "alg".
	noAlg := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"xxxxxxxxxxxx"}`))
	if headerIsJOSE(noAlg) {
		t.Fatalf("%q should not count as a JOSE header", noAlg)
	}
	for _, in := range []string{
		noAlg + "." + h + ".YQ.",
		noAlg + ".e30." + h + ".YQ.",
	} {
		if got := string(redactTokenLike([]byte(in))); got != RedactedToken {
			t.Errorf("redact(%q) = %q, want %q", in, got, RedactedToken)
		}
	}
	// Path-like text before the header is still kept, including the
	// separator that joins it to the header.
	for _, keep := range []string{"key/", "new-", "review_", "example-org/new-service/"} {
		in := keep + h + ".YQ."
		if got, want := string(redactTokenLike([]byte(in))), keep+RedactedToken; got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// B-5: the stderr writer bounds what it holds for one line and is safe to
// use from more than one goroutine.
func TestSanitizingWriterIsBoundedAndConcurrent(t *testing.T) {
	var buf bytes.Buffer
	w := &sanitizingWriter{w: &buf}
	// One line longer than the bound: what is written is cut, the rest of
	// that line is dropped, and the next line is written whole.
	w.Write([]byte(strings.Repeat("a", maxStderrLine+4096)))
	if buf.Len() == 0 {
		t.Fatal("nothing written for a line over the bound")
	}
	if len(w.buf) != 0 {
		t.Errorf("the writer holds %d bytes after the bound, want 0", len(w.buf))
	}
	w.Write([]byte("more of the same line\nnext line\n"))
	w.flush()
	got := buf.String()
	if !strings.HasSuffix(got, "next line\n") {
		t.Errorf("want the line after the cut to be written whole, got the tail %q", got[max(0, len(got)-40):])
	}
	if strings.Contains(got, "more of the same line") {
		t.Error("the rest of the cut line should be dropped")
	}
	if !strings.Contains(got, strings.TrimSuffix(stderrLineCut, "\n")) {
		t.Error("the cut is not marked")
	}
	if n := buf.Len(); n > maxStderrLine+len(stderrLineCut)+len("next line\n") {
		t.Errorf("wrote %d bytes, more than the bound allows", n)
	}

	// Concurrent writers: no data race (go test -race) and every line is
	// written whole and sanitized.
	buf.Reset()
	w = &sanitizingWriter{w: &lockedWriter{w: &buf}}
	const goroutines, lines = 8, 50
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < lines; i++ {
				w.Write([]byte("::error:: eyJhbGciOiJ4In0.YQ. line\n"))
			}
		}()
	}
	wg.Wait()
	w.flush()
	out := buf.String()
	if strings.Contains(out, "eyJhbGciOiJ4In0") {
		t.Error("a token reached the output")
	}
	if n := strings.Count(out, RedactedToken); n != goroutines*lines {
		t.Errorf("%d redacted lines, want %d", n, goroutines*lines)
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if !strings.HasPrefix(line, `\::error::`) {
			t.Errorf("line not neutralized whole: %q", line)
			break
		}
	}
}

// lockedWriter serializes the writes of the test's underlying buffer, which
// is not safe for concurrent use itself.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// M-1 end to end: explain (text, JSON and SARIF) and sub (stdout and stderr)
// print the text before the token and redact the token, for each way a
// word that ends in "ey" or "ew" can sit before it.
func TestTokenAfterEyEwInReports(t *testing.T) {
	toRoot(t)
	const h = "eyJhbGciOiJ4In0" // {"alg":"x"}
	const provider = `{"Federated":"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}`
	for _, keep := range []string{"refs/heads/new/", "key/", "example-org/new-service/", "new-", "survey-", "review_", "example-org/new-service/.github/x/"} {
		value := keep + h + ".YQ."
		want := keep + RedactedToken
		check := func(what string, code, wantCode int, out string) {
			t.Helper()
			if code != wantCode {
				t.Errorf("%s %q: exit %d, want %d\n%s", what, value, code, wantCode, out)
			}
			if strings.Contains(out, h) || !strings.Contains(out, want) {
				t.Errorf("%s %q: want %q and no header in:\n%s", what, value, want, out)
			}
		}
		policy := writeTemp(t, "p.json", `{"Version":"2012-10-17","Statement":[{"Sid":"S","Effect":"Allow","Principal":`+provider+
			`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/*"}}}]}`)
		valuePolicy := writeTemp(t, "pv.json", `{"Version":"2012-10-17","Statement":[{"Sid":"S","Effect":"Allow","Principal":`+provider+
			`,"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"`+value+`"}}}]}`)
		wf := writeTemp(t, "w.yml", "on: push\npermissions: {id-token: write}\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    environment: \""+value+
			"\"\n    steps:\n      - uses: aws-actions/configure-aws-credentials@v6\n")
		for _, f := range []string{"text", "json", "sarif"} {
			code, out, errs := run("explain", "--workflow", wf, "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--policy", policy, "--role-arn", roleARN, "--format", f)
			check("explain environment "+f, code, 1, out+errs)
			if f != "sarif" { // the policy values are not in the SARIF
				code, out, errs = run("explain", "--claims", "testdata/claims/decoded.json", "--policy", valuePolicy, "--role-arn", roleARN, "--format", f)
				check("explain value "+f, code, 1, out+errs)
			}
		}
		for _, f := range []string{"text", "json"} {
			code, out, errs := run("sub", "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--event", "push", "--environment", value, "--format", f)
			check("sub environment "+f, code, 0, out+errs)
			code, out, errs = run("sub", "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--event", "push", "--ref", "refs/heads/"+value, "--format", f)
			check("sub ref "+f, code, 0, out+errs)
			// stderr: the event is quoted in the error.
			code, out, errs = run("sub", "--repo-facts", "testdata/repofacts/new-service-full.yaml", "--event", value, "--format", f)
			if out != "" {
				t.Errorf("sub event %q %s: stdout %q", value, f, out)
			}
			check("sub event (stderr) "+f, code, 2, errs)
		}
	}
}

// B-1 (round 5): a header that mixes the two alphabets ('/' with '_') and has
// an invented alg is a token too.
func TestRedactMixedAlphabetHeader(t *testing.T) {
	// {"k":"??????","alg":"x"} in standard base64 has '/', and its url form
	// has '_'; here one of each.
	std := base64.RawStdEncoding.EncodeToString([]byte(`{"k":"` + "\xfb\xff\xbf\xfb\xff\xbf" + `","alg":"x"}`))
	if !strings.ContainsAny(std, "+/") {
		t.Fatalf("test header %q has no + or /", std)
	}
	mixed := strings.ReplaceAll(std, "+", "-") // '-' from base64url with '/' from standard base64
	if !strings.Contains(mixed, "-") || !strings.Contains(mixed, "/") {
		t.Fatalf("test header %q does not mix alphabets", mixed)
	}
	for _, h := range []string{std, mixed, "eyJrIjoiPz8_Pz8/IiwiYWxnIjoieCJ9"} {
		in := h + ".YQ."
		if got := string(redactTokenLike([]byte(in))); got != RedactedToken {
			t.Errorf("redact(%q) = %q, want %q", in, got, RedactedToken)
		}
	}
}

// B-2 (round 5): a header without "alg" is not a JOSE header (RFC 7515,
// section 4.1.1), and member names are case-sensitive, so "ALG" does not
// count. Such a header is kept when its pieces are short, by decision.
func TestHeaderWithoutAlgIsNotJOSE(t *testing.T) {
	e := base64.RawURLEncoding.EncodeToString
	for _, js := range []string{`{"a":1}`, `{"ALG":"x"}`, `{"Alg":"x"}`, `{"k":{"alg":"x"}}`, `["alg"]`, `{"alg":"x"`} {
		h := e([]byte(js))
		if headerIsJOSE(h) {
			t.Errorf("headerIsJOSE(%q = %s) = true, want false", h, js)
		}
	}
	// Short headers without alg are printed; a header of more than 16
	// characters is redacted by its shape, alg or not.
	short := e([]byte(`{"a":1}`)) + ".YQ."
	if got := string(redactTokenLike([]byte(short))); got != short {
		t.Errorf("redact(%q) = %q, want it kept", short, got)
	}
	long := e([]byte(`{"typ":"JWT"}`)) + ".YQ."
	if got := string(redactTokenLike([]byte(long))); got != RedactedToken {
		t.Errorf("redact(%q) = %q, want %q", long, got, RedactedToken)
	}
	// The escaped spelling of the key is still "alg".
	esc := e([]byte(`{"\u0061lg":"x"}`))
	if !headerIsJOSE(esc) {
		t.Errorf("headerIsJOSE(%q) = false for an escaped alg", esc)
	}
}

// B-5: every line on stderr goes through OUT-003 and OUT-004, not only the
// error of sub for an event.
func TestStderrIsSanitized(t *testing.T) {
	toRoot(t)
	const h = "eyJhbGciOiJ4In0"
	// A parser error that quotes a key of a repo facts file.
	for _, c := range []struct{ key, want string }{
		{"k##[error]ZZ", "k##\u200b[error]ZZ"},
		{"key/" + h + ".YQ.", "key/" + RedactedToken},
		{"new-" + h + ".YQ.", "new-" + RedactedToken},
	} {
		facts := writeTemp(t, "f.yaml", "\""+c.key+"\": 1\n\""+c.key+"\": 2\n")
		code, out, errs := run("sub", "--repo-facts", facts, "--event", "push")
		if code != 2 || out != "" {
			t.Errorf("%q: exit %d stdout %q", c.key, code, out)
		}
		if !strings.Contains(errs, c.want) || strings.Contains(errs, "##[") || strings.Contains(errs, h) {
			t.Errorf("%q: stderr %q, want it to contain %q and no ##[ or header", c.key, errs, c.want)
		}
	}
}

// The writer holds text until a line is complete, so a token or "::" split
// between two writes is still redacted or neutralized.
func TestSanitizingWriter(t *testing.T) {
	var out bytes.Buffer
	w := &sanitizingWriter{w: &out}
	for _, part := range []string{"oidcwhy: key/eyJhbGci", "OiJ4In0.YQ.\n  :", ":warning::x\n", "last ##[error]y"} {
		if n, err := w.Write([]byte(part)); n != len(part) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", part, n, err)
		}
	}
	if got := out.String(); strings.Contains(got, "last") {
		t.Errorf("an unfinished line was written before flush: %q", got)
	}
	w.flush()
	want := "oidcwhy: key/" + RedactedToken + "\n  \\::warning::x\nlast ##\u200b[error]y"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}
