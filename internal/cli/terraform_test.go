package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func tf(name string) string { return filepath.Join("testdata", "terraform", name) }

// POL-010: the policy read from terraform show -json gives the same report
// as the same policy passed as a document, with the role ARN from the state.
func TestTerraformStateMatchesPolicyFile(t *testing.T) {
	toRoot(t)
	code1, want, errs1 := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", "testdata/policies/legacy-sub.json", "--role-arn", roleARN)
	code2, got, errs2 := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", tf("state.json"))
	if code1 != code2 || want != got || errs1 != "" || errs2 != "" {
		t.Errorf("exit %d vs %d\n--- policy file\n%s\n--- terraform\n%s%s%s", code1, code2, want, got, errs1, errs2)
	}
	// The same ARN on the command line is accepted; a different one is not.
	if code, out, _ := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", tf("state.json"), "--role-arn", roleARN); code != code1 || out != want {
		t.Errorf("matching --role-arn: exit %d", code)
	}
	code, out, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", tf("state.json"),
		"--role-arn", "arn:aws:iam::123456789012:role/example-other")
	if code != 2 || out != "" || !strings.Contains(errs, "does not match the role ARN in --policy") {
		t.Errorf("conflicting --role-arn: exit %d stderr %q", code, errs)
	}
}

func TestTerraformAddress(t *testing.T) {
	toRoot(t)
	two := tf("state-two-roles.json")
	claimsArgs := []string{"explain", "--claims", "testdata/claims/decoded.json", "--policy", two}
	code, out, errs := run(claimsArgs...)
	if code != 2 || out != "" || !strings.Contains(errs, "more than one aws_iam_role; choose one with --tf-address") {
		t.Errorf("no address: exit %d stderr %q", code, errs)
	}
	for addr, policy := range map[string]string{
		"aws_iam_role.deploy":         "testdata/policies/legacy-sub.json",
		"module.ci.aws_iam_role.this": "testdata/policies/immutable-any-ref.json",
	} {
		_, want, _ := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", policy, "--role-arn",
			map[bool]string{true: roleARN, false: "arn:aws:iam::123456789012:role/example-ci"}[addr == "aws_iam_role.deploy"])
		_, got, errs := run(append(claimsArgs, "--tf-address", addr)...)
		if got != want || errs != "" {
			t.Errorf("%s: got\n%s\nwant\n%s%s", addr, got, want, errs)
		}
	}
	// An unknown address is an error that does not echo it.
	code, _, errs = run(append(claimsArgs, "--tf-address", "aws_iam_role.secret_name")...)
	if code != 2 || strings.Contains(errs, "secret_name") || !strings.Contains(errs, "has the address given with --tf-address") {
		t.Errorf("unknown address: exit %d stderr %q", code, errs)
	}
	// --tf-address needs Terraform output.
	code, _, errs = run("explain", "--claims", "testdata/claims/decoded.json", "--policy", "testdata/policies/legacy-sub.json", "--tf-address", "x")
	if code != 2 || !strings.Contains(errs, "--tf-address needs the output of terraform show -json") {
		t.Errorf("address with a policy document: exit %d stderr %q", code, errs)
	}
}

func TestTerraformPlan(t *testing.T) {
	toRoot(t)
	// Known policy, unknown ARN (the role is created by the plan): the
	// account cannot be checked, so the result is UNKNOWN at best (POL-007).
	_, want, _ := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", "testdata/policies/immutable-any-ref.json")
	code, got, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", tf("plan.json"))
	if code != 1 || got != want || errs != "" {
		t.Errorf("plan: exit %d\n%s\nwant\n%s%s", code, got, want, errs)
	}
	code, out, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", tf("plan-unknown-policy.json"))
	if code != 2 || out != "" || !strings.Contains(errs, "assume_role_policy is not known until apply") {
		t.Errorf("unknown policy: exit %d stderr %q", code, errs)
	}
}

func TestTerraformRejections(t *testing.T) {
	toRoot(t)
	role := func(values string) string {
		return `{"address":"aws_iam_role.r","mode":"managed","type":"aws_iam_role","name":"r","values":{` + values + `}}`
	}
	doc := `{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Federated\":\"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com\"},\"Action\":\"sts:AssumeRoleWithWebIdentity\"}]}`
	state := func(fv, resources string) string {
		return writeTemp(t, "tf.json", `{"format_version":"`+fv+`","values":{"root_module":{"resources":[`+resources+`]}}}`)
	}
	tok := token()
	cases := map[string]struct{ file, want string }{
		"format 2":        {state("2.0", role(`"assume_role_policy":"`+doc+`"`)), "format_version oidcwhy does not read"},
		"no role":         {state("1.0", ""), "no managed aws_iam_role"},
		"no policy":       {state("1.0", role(`"name":"r"`)), "has no assume_role_policy string"},
		"get-role inside": {state("1.0", role(`"assume_role_policy":"{\"Role\":{\"AssumeRolePolicyDocument\":{}}}"`)), "must be a policy document"},
		"bad policy":      {state("1.0", role(`"assume_role_policy":"{\"Version\":\"2012-10-17\"}"`)), "policy has no Statement"},
		"jwt elsewhere":   {state("1.0", role(`"assume_role_policy":"`+doc+`","tags":{"t":"`+tok+`"}`)), "JWT"},
		"no values":       {writeTemp(t, "tf.json", `{"format_version":"1.0"}`), "neither planned_values nor values"},
		"bad arn":         {state("1.0", role(`"assume_role_policy":"`+doc+`","arn":"arn:aws:iam::123456789012:user/x"`)), ""},
	}
	for name, c := range cases {
		code, out, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", c.file)
		assertNoToken(t, tok, out, errs)
		if c.want == "" {
			// An ARN that is not a role ARN: the account is unknown (POL-007), never ALLOW.
			if code != 1 || !strings.Contains(out, "UNKNOWN") {
				t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
			}
			continue
		}
		if code != 2 || out != "" || !strings.Contains(errs, c.want) {
			t.Errorf("%s: exit %d stderr %q", name, code, errs)
		}
	}
}

func TestLintReadsTerraform(t *testing.T) {
	toRoot(t)
	_, want, _ := run("lint", "--policy", "testdata/policies/immutable-any-ref.json")
	code, got, errs := run("lint", "--policy", tf("state-two-roles.json"), "--tf-address", "module.ci.aws_iam_role.this")
	if code != 0 || got != want || errs != "" {
		t.Errorf("exit %d\n%s\nwant\n%s%s", code, got, want, errs)
	}
}

// tfRoleJSON is one aws_iam_role resource with the legacy-sub policy and the
// example role ARN.
func tfRoleJSON(t *testing.T, address string) string {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("testdata", "policies", "legacy-sub.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		t.Fatal(err)
	}
	compact, _ := json.Marshal(v)
	quoted, _ := json.Marshal(string(compact))
	return `{"address":"` + address + `","mode":"managed","type":"aws_iam_role","name":"r","values":{"arn":"` + roleARN +
		`","assume_role_policy":` + string(quoted) + `}}`
}

// wafRule is a WAFv2 web ACL whose statement nests and_statement n times,
// the shape the provider uses for compound rules (synthetic).
func wafRule(address string, n int) string {
	stmt := `{"byte_match_statement":[{"search_string":"x"}]}`
	for i := 0; i < n; i++ {
		stmt = `{"and_statement":[{"statement":[` + stmt + `,{"geo_match_statement":[{"country_codes":["US"]}]}]}]}`
	}
	return `{"address":"` + address + `","mode":"managed","type":"aws_wafv2_web_acl","name":"w","values":{"rule":[{"name":"r","statement":[` + stmt + `]}]}}`
}

// P-1 (Auditor): the 32-level limit applies to the selected role and its
// policy, not to the whole Terraform file.
func TestTerraformDepth(t *testing.T) {
	toRoot(t)
	_, want, _ := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", "testdata/policies/legacy-sub.json", "--role-arn", roleARN)

	// A role 20 modules deep.
	addr := "aws_iam_role.r"
	for i := 20; i >= 1; i-- {
		addr = fmt.Sprintf("module.m%d.", i) + addr
	}
	inner := `{"resources":[` + tfRoleJSON(t, addr) + `]}`
	for i := 20; i >= 1; i-- {
		inner = `{"address":"m` + strconv.Itoa(i) + `","resources":[],"child_modules":[` + inner + `]}`
	}
	deepRole := writeTemp(t, "deep-role.json", `{"format_version":"1.0","values":{"root_module":{"resources":[],"child_modules":[`+inner+`]}}}`)
	code, got, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", deepRole)
	if code != 1 || got != want || errs != "" {
		t.Errorf("role 20 modules deep: exit %d stderr %q\n%s", code, errs, got)
	}

	// A sibling WAFv2 web ACL nested far deeper than 32 levels.
	waf := writeTemp(t, "waf.json", `{"format_version":"1.0","values":{"root_module":{"resources":[`+wafRule("aws_wafv2_web_acl.w", 20)+`,`+
		tfRoleJSON(t, "aws_iam_role.r")+`]}}}`)
	code, got, errs = run("explain", "--claims", "testdata/claims/decoded.json", "--policy", waf)
	if code != 1 || got != want || errs != "" {
		t.Errorf("deep WAF sibling: exit %d stderr %q\n%s", code, errs, got)
	}
	if code, _, _ := run("lint", "--policy", waf); code != 0 {
		t.Errorf("lint with a deep WAF sibling: exit %d", code)
	}

	// The whole file still has a limit, with its own message.
	tooDeep := writeTemp(t, "too-deep.json", `{"format_version":"1.0","values":{"x":`+strings.Repeat("[", 600)+strings.Repeat("]", 600)+`}}`)
	code, out, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", tooDeep)
	if code != 2 || out != "" || !strings.Contains(errs, "nested more than 512 levels deep, the limit for a whole terraform show -json file") {
		t.Errorf("file over 512 levels: exit %d stderr %q", code, errs)
	}

	// The selected role itself keeps the 32-level limit.
	deepTag := `"x"`
	for i := 0; i < 40; i++ {
		deepTag = `{"a":` + deepTag + `}`
	}
	role := strings.Replace(tfRoleJSON(t, "aws_iam_role.r"), `"values":{`, `"values":{"tags":`+deepTag+`,`, 1)
	deepTags := writeTemp(t, "deep-tags.json", `{"format_version":"1.0","values":{"root_module":{"resources":[`+role+`]}}}`)
	code, _, errs = run("explain", "--claims", "testdata/claims/decoded.json", "--policy", deepTags)
	if code != 2 || !strings.Contains(errs, "the selected aws_iam_role resource is nested more than 32 levels deep") {
		t.Errorf("deep role: exit %d stderr %q", code, errs)
	}

	// So does the policy document inside it, with a message that names it.
	deepDoc := `"x"`
	for i := 0; i < 40; i++ {
		deepDoc = `[` + deepDoc + `]`
	}
	docJSON, _ := json.Marshal(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"k":` + deepDoc + `}}}]}`)
	deepPolicy := writeTemp(t, "deep-policy.json", `{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"aws_iam_role.r","mode":"managed","type":"aws_iam_role","name":"r","values":{"assume_role_policy":`+string(docJSON)+`}}]}}}`)
	code, _, errs = run("explain", "--claims", "testdata/claims/decoded.json", "--policy", deepPolicy)
	if code != 2 || !strings.Contains(errs, "assume_role_policy: policy JSON is nested more than 32 levels deep") {
		t.Errorf("deep policy: exit %d stderr %q", code, errs)
	}
}

// P-5 (Auditor): two roles with the address given to --tf-address are an
// input error, not a silent choice.
func TestTerraformDuplicateAddress(t *testing.T) {
	toRoot(t)
	dup := writeTemp(t, "dup.json", `{"format_version":"1.0","values":{"root_module":{"resources":[`+
		tfRoleJSON(t, "aws_iam_role.r")+`,`+tfRoleJSON(t, "aws_iam_role.r")+`]}}}`)
	code, out, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", dup, "--tf-address", "aws_iam_role.r")
	if code != 2 || out != "" || !strings.Contains(errs, "more than one aws_iam_role in the Terraform output has the address") {
		t.Errorf("exit %d stderr %q", code, errs)
	}
}

// P-5 (Auditor): messages name the Terraform arn, not Role.Arn.
func TestTerraformARNMessages(t *testing.T) {
	toRoot(t)
	role := strings.Replace(tfRoleJSON(t, "aws_iam_role.r"), `"arn":"`+roleARN+`"`, `"arn":"arn:aws:iam::123456789012:user/x"`, 1)
	f := writeTemp(t, "bad-arn.json", `{"format_version":"1.0","values":{"root_module":{"resources":[`+role+`]}}}`)
	_, out, _ := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", f)
	if !strings.Contains(out, "arn in the Terraform output is not an IAM role ARN") || strings.Contains(out, "Role.Arn") {
		t.Errorf("message:\n%s", out)
	}
}

// An escaped token outside the policy is rejected too: the decoded file is
// checked again (IN-001, POL-010).
func TestTerraformEscapedTokenElsewhere(t *testing.T) {
	toRoot(t)
	tok := token()
	escaped := strings.ReplaceAll(tok, ".", `\u002e`)
	role := strings.Replace(tfRoleJSON(t, "aws_iam_role.r"), `"values":{`, `"values":{"tags":{"t":"`+escaped+`"},`, 1)
	f := writeTemp(t, "esc.json", `{"format_version":"1.0","values":{"root_module":{"resources":[`+role+`]}}}`)
	code, out, errs := run("explain", "--claims", "testdata/claims/decoded.json", "--policy", f)
	assertNoToken(t, tok, out, errs)
	if code != 2 || !strings.Contains(errs, "JWT") {
		t.Errorf("exit %d stderr %q", code, errs)
	}
}
