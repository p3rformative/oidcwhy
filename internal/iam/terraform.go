package iam

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/input"
)

// MaxTerraformDepth bounds the nesting of a whole `terraform show -json`
// file. The file is also capped at 1 MiB (IN-002). The policy document and
// the selected aws_iam_role resource keep the 32-level limit of every other
// input (input.MaxJSONDepth); other resources in the file, such as deeply
// nested WAF rules, only count against this limit (POL-010).
const MaxTerraformDepth = 512

// ParsePolicyInput parses what --policy accepts: a trust policy document, the
// output of `aws iam get-role`, or the output of `terraform show -json` for a
// state or a saved plan (POL-010). tfAddress selects one aws_iam_role by its
// resource address; it is needed only when the Terraform output has more than
// one. Errors never quote the input.
func ParsePolicyInput(data []byte, tfAddress string) (Policy, error) {
	if err := input.RejectJWT(data); err != nil {
		return Policy{}, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ParsePolicy(data) // its own error for empty or non-JSON input
	}
	v, err := input.DecodeJSONNoDupDepth(trimmed, MaxTerraformDepth)
	var deep *input.DepthError
	switch {
	case errors.As(err, &deep):
		return Policy{}, fmt.Errorf("the file is nested more than %d levels deep, the limit for a whole "+
			"terraform show -json file (IN-002)", deep.Max)
	case err != nil:
		return ParsePolicy(data) // the same messages as for a policy document
	}
	root, _ := v.(map[string]any)
	if _, ok := root["format_version"]; !ok {
		if tfAddress != "" {
			return Policy{}, errors.New("--tf-address needs the output of terraform show -json")
		}
		return ParsePolicy(data)
	}
	// Escaped tokens only appear after decoding (IN-001).
	if b, err := json.Marshal(v); err != nil {
		return Policy{}, errors.New("the Terraform output contains values oidcwhy cannot check")
	} else if err := input.RejectJWT(b); err != nil {
		return Policy{}, err
	}
	return parseTerraform(root, tfAddress)
}

type tfRole struct {
	address  string
	resource map[string]any
	values   map[string]any
}

func parseTerraform(root map[string]any, tfAddress string) (Policy, error) {
	fv, _ := root["format_version"].(string)
	if major, _, _ := strings.Cut(fv, "."); major != "1" {
		return Policy{}, errors.New("terraform show -json output has a format_version oidcwhy does not read (it reads 1.x)")
	}
	values, plan := root["planned_values"].(map[string]any)
	if !plan {
		values, _ = root["values"].(map[string]any)
	}
	if values == nil {
		return Policy{}, errors.New("terraform show -json output has neither planned_values nor values")
	}
	var roles []tfRole
	collectRoles(values["root_module"], &roles)
	var role *tfRole
	switch {
	case tfAddress != "":
		for i := range roles {
			if roles[i].address != tfAddress {
				continue
			}
			if role != nil {
				return Policy{}, errors.New("more than one aws_iam_role in the Terraform output has the address " +
					"given with --tf-address; resource addresses must be unique")
			}
			role = &roles[i]
		}
		if role == nil {
			return Policy{}, errors.New("no managed aws_iam_role in the Terraform output has the address given with --tf-address")
		}
	case len(roles) == 1:
		role = &roles[0]
	case len(roles) == 0:
		return Policy{}, errors.New("the Terraform output has no managed aws_iam_role resource")
	default:
		return Policy{}, errors.New("the Terraform output has more than one aws_iam_role; choose one with --tf-address " +
			"(the resource address, as terraform state list prints it)")
	}
	if input.JSONDepth(role.resource) > input.MaxJSONDepth {
		return Policy{}, fmt.Errorf("the selected aws_iam_role resource is nested more than %d levels deep (IN-002)",
			input.MaxJSONDepth)
	}
	doc, ok := role.values["assume_role_policy"].(string)
	if !ok || doc == "" {
		if plan && unknownAfterApply(root, role.address) {
			return Policy{}, errors.New("the role's assume_role_policy is not known until apply; " +
				"pass the output of terraform show -json for the state after apply, or the policy document")
		}
		return Policy{}, errors.New("the selected aws_iam_role has no assume_role_policy string")
	}
	// The attribute must hold the policy document itself, not get-role output.
	if inner, err := decodeJSON([]byte(doc)); err == nil {
		m, _ := inner.(map[string]any)
		_, hasRole := m["Role"]
		_, hasDoc := m["AssumeRolePolicyDocument"]
		if hasRole || hasDoc {
			return Policy{}, errors.New("assume_role_policy must be a policy document")
		}
	}
	p, err := ParsePolicy([]byte(doc))
	if err != nil {
		return Policy{}, fmt.Errorf("assume_role_policy: %w", err)
	}
	if raw, has := role.values["arn"]; has {
		a, _ := raw.(string)
		p.RoleARNSource = "arn in the Terraform output"
		switch {
		case ValidRoleARN(a):
			p.RoleARN, p.RoleARNRaw = a, a
		default:
			p.RoleARNInvalid = true
			p.RoleARNRaw = "(not an IAM role ARN)"
		}
	}
	return p, nil
}

// collectRoles walks a values representation module and its child modules
// for managed aws_iam_role resources. Recursion is bounded by
// MaxTerraformDepth, checked while decoding.
func collectRoles(m any, out *[]tfRole) {
	mod, ok := m.(map[string]any)
	if !ok {
		return
	}
	rs, _ := mod["resources"].([]any)
	for _, r := range rs {
		res, ok := r.(map[string]any)
		if !ok || res["mode"] != "managed" || res["type"] != "aws_iam_role" {
			continue
		}
		addr, _ := res["address"].(string)
		vals, _ := res["values"].(map[string]any)
		*out = append(*out, tfRole{address: addr, resource: res, values: vals})
	}
	children, _ := mod["child_modules"].([]any)
	for _, c := range children {
		collectRoles(c, out)
	}
}

// unknownAfterApply reports whether the plan's resource_changes mark the
// role's assume_role_policy as unknown until apply.
func unknownAfterApply(root map[string]any, address string) bool {
	rcs, _ := root["resource_changes"].([]any)
	for _, rc := range rcs {
		m, _ := rc.(map[string]any)
		if a, _ := m["address"].(string); a != address {
			continue
		}
		change, _ := m["change"].(map[string]any)
		au, _ := change["after_unknown"].(map[string]any)
		if b, _ := au["assume_role_policy"].(bool); b {
			return true
		}
	}
	return false
}
