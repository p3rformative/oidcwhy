package cli

import (
	"path/filepath"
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
