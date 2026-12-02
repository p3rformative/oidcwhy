package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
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
			if filepath.IsAbs(args[4]) && u.Scheme != "file" {
				t.Errorf("absolute path not a file URI: %q", u)
			}
		}
	}
}

func TestArtifactURI(t *testing.T) {
	for in, want := range map[string]string{
		"testdata/w.yml":         "testdata/w.yml",
		"dir with space/a:b.yml": "dir%20with%20space/a:b.yml",
		"a:b.yml":                "./a:b.yml",
		"/abs/path/deploy.yml":   "file:///abs/path/deploy.yml",
		"../up/deploy.yml":       "../up/deploy.yml",
		"percent%/deploy.yml":    "percent%25/deploy.yml",
	} {
		if got := artifactURI(in); got != want {
			t.Errorf("artifactURI(%q) = %q, want %q", in, got, want)
		}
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
		"[--format text|json|sarif]", "--tf-address ADDRESS", "terraform show -json", "Planned, not in this build: a GitHub Action."} {
		if !strings.Contains(out, want) {
			t.Errorf("help is missing %q", want)
		}
	}
	if regexp.MustCompile(`(?i)planned[^\n]*(json|sarif)`).MatchString(out) {
		t.Error("help still says JSON or SARIF is planned")
	}
}
