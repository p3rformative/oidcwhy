// Package iam reads AWS IAM role trust policies and evaluates the subset of
// IAM that GitHub Actions OIDC trust policies use. Anything outside that
// subset evaluates to UNKNOWN, never to a match. Rules and their AWS sources
// are in docs/rules.md (POL, COND, KEY and EVAL rules).
package iam

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/p3rformative/oidcwhy/internal/input"
)

// Policy is a parsed trust policy document.
type Policy struct {
	Version    string      `json:"version,omitempty"`
	Statements []Statement `json:"statements"`
	// RoleARN is the ARN of the role the policy belongs to, from get-role
	// output (Role.Arn), Terraform output (arn) or --role-arn. Empty when not
	// known (POL-007).
	RoleARN string `json:"role_arn,omitempty"`
	// RoleARNRaw is Role.Arn as written in get-role output, valid or not; it
	// is compared with --role-arn. RoleARNInvalid is set when Role.Arn is
	// present but is not an IAM role ARN; the account is then unknown.
	RoleARNRaw     string `json:"-"`
	RoleARNInvalid bool   `json:"-"`
	// RoleARNSource names where RoleARNRaw came from, for messages; empty
	// means Role.Arn in get-role output.
	RoleARNSource string `json:"-"`

	budget *Budget // glob step budget for one run (EXP-003); see EvaluateWithBudget
}

// Statement is one policy statement, normalized. Elements oidcwhy does not
// evaluate are listed in Unsupported and make the statement UNKNOWN (POL-005).
type Statement struct {
	Index       int         `json:"index"` // 1-based position in the document
	Sid         string      `json:"sid,omitempty"`
	Effect      string      `json:"effect"`
	Unsupported []string    `json:"unsupported,omitempty"`
	Principal   Principal   `json:"principal"`
	Actions     []string    `json:"actions,omitempty"`
	HasAction   bool        `json:"-"`
	ActionBad   bool        `json:"-"` // Action has a value that is not a string
	Conditions  []Condition `json:"conditions,omitempty"`
}

// Principal is the Principal element. Every (key, value) pair is kept, with
// lists flattened, and the pairs are combined with OR (POL-003).
type Principal struct {
	Present bool `json:"present"`
	// Star is true for "Principal": "*" (the plain string form).
	Star    bool             `json:"star,omitempty"`
	Entries []PrincipalEntry `json:"entries,omitempty"`
	Bad     bool             `json:"bad,omitempty"` // a value is not a string or list of strings
}

// PrincipalEntry is one principal type and one of its values.
type PrincipalEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Condition is one operator × key pair from the Condition block.
type Condition struct {
	Operator string   `json:"operator"`
	Key      string   `json:"key"`
	Values   []string `json:"values,omitempty"`
	// Problem is set when the values cannot be evaluated (COND-009).
	Problem string `json:"problem,omitempty"`
}

// Limits on the policy document (EXP-003, POL-001).
const (
	MaxStatements = 500
	// MaxPolicyChars is the IAM maximum quota for a role trust policy,
	// counted without whitespace, as IAM counts it.
	MaxPolicyChars = 8192
)

// ParsePolicy parses a trust policy: the policy document itself, or the
// output of `aws iam get-role` ({"Role": {"AssumeRolePolicyDocument": ...}}).
// Errors never quote the input.
func ParsePolicy(data []byte) (Policy, error) {
	if err := input.RejectJWT(data); err != nil {
		return Policy{}, err
	}
	v, err := decodeJSON(data)
	if err != nil {
		return Policy{}, err
	}
	// Values from the policy reach stdout; check them again after decoding.
	if b, err := json.Marshal(v); err != nil {
		return Policy{}, errors.New("policy contains values oidcwhy cannot check")
	} else if err := input.RejectJWT(b); err != nil {
		return Policy{}, err
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return Policy{}, errors.New("policy must be a JSON object")
	}
	roleARN, roleRaw, roleInvalid := "", "", false
	if role, ok := doc["Role"].(map[string]any); ok && len(doc) == 1 {
		doc = role
		if raw, has := role["Arn"]; has {
			a, _ := raw.(string)
			roleRaw = a
			if ValidRoleARN(a) {
				roleARN = a
			} else {
				// Not an IAM role ARN: the account is unknown (POL-007).
				roleInvalid = true
				if roleRaw == "" {
					roleRaw = "(not a string)"
				}
			}
		}
	}
	if inner, ok := doc["AssumeRolePolicyDocument"]; ok {
		switch x := inner.(type) {
		case map[string]any:
			doc = x
		case string:
			return Policy{}, errors.New("AssumeRolePolicyDocument is a string; pass the decoded policy document")
		default:
			return Policy{}, errors.New("AssumeRolePolicyDocument must be a JSON object")
		}
	}
	if n := policyChars(doc); n > MaxPolicyChars {
		return Policy{}, fmt.Errorf("policy is longer than %d characters without whitespace, "+
			"the IAM maximum for a role trust policy", MaxPolicyChars)
	}
	p, err := parseDocument(doc)
	p.RoleARN, p.RoleARNRaw, p.RoleARNInvalid = roleARN, roleRaw, roleInvalid
	return p, err
}

// policyChars counts the characters of the policy document, re-encoded as
// JSON, without any whitespace (POL-001). It counts runes and stops early
// once the limit is passed.
func policyChars(doc map[string]any) int {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return MaxPolicyChars + 1
	}
	n := 0
	for _, r := range buf.String() {
		if !unicode.IsSpace(r) {
			n++
		}
	}
	return n
}

// Partitions documented for ARNs: aws, aws-cn, aws-us-gov (POL-007).
var roleARNPattern = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::[0-9]{12}:role/\S+$`)

func (p Policy) roleARNSource() string {
	if p.RoleARNSource != "" {
		return p.RoleARNSource
	}
	return "Role.Arn"
}

// ValidRoleARN reports whether s looks like an IAM role ARN.
func ValidRoleARN(s string) bool { return roleARNPattern.MatchString(s) }

// supportedVersions are the Version values IAM documents (POL-001).
var supportedVersions = map[string]bool{"2012-10-17": true, "2008-10-17": true}

func parseDocument(doc map[string]any) (Policy, error) {
	var p Policy
	for k := range doc {
		switch k {
		case "Version", "Statement", "Id":
		default:
			return Policy{}, errors.New("policy has a top-level element other than Version, Id and Statement")
		}
	}
	if raw, ok := doc["Version"]; ok {
		s, ok := raw.(string)
		if !ok {
			return Policy{}, errors.New("policy Version must be a string")
		}
		if !supportedVersions[s] {
			return Policy{}, errors.New("policy Version must be 2012-10-17 or 2008-10-17")
		}
		p.Version = s
	}
	var stmts []any
	switch x := doc["Statement"].(type) {
	case map[string]any:
		stmts = []any{x}
	case []any:
		stmts = x
	case nil:
		return Policy{}, errors.New("policy has no Statement")
	default:
		return Policy{}, errors.New("policy Statement must be an object or a list of objects")
	}
	if len(stmts) == 0 {
		return Policy{}, errors.New("policy Statement is empty")
	}
	if len(stmts) > MaxStatements {
		return Policy{}, fmt.Errorf("policy has more than %d statements", MaxStatements)
	}
	sids := map[string]bool{}
	for i, raw := range stmts {
		m, ok := raw.(map[string]any)
		if !ok {
			return Policy{}, fmt.Errorf("policy statement #%d is not an object", i+1)
		}
		st := parseStatement(i+1, m)
		if st.Sid != "" {
			if sids[st.Sid] {
				// IAM: "the Sid value must be unique within a JSON policy" (POL-001).
				return Policy{}, fmt.Errorf("policy statement #%d repeats a Sid; IAM requires unique Sid values", i+1)
			}
			sids[st.Sid] = true
		}
		p.Statements = append(p.Statements, st)
	}
	return p, nil
}

func parseStatement(idx int, m map[string]any) Statement {
	s := Statement{Index: idx}
	keys := sortedKeys(m)
	for _, k := range keys {
		v := m[k]
		switch k {
		case "Sid":
			s.Sid, _ = v.(string)
		case "Effect":
			if e, ok := v.(string); ok {
				s.Effect = e
			} else {
				s.Effect = "(not a string)"
			}
		case "Principal":
			s.Principal = parsePrincipal(v)
		case "Action":
			s.HasAction = true
			s.Actions, s.ActionBad = stringOrList(v)
		case "Condition":
			conds, ok := parseConditions(v)
			if !ok {
				s.Unsupported = append(s.Unsupported, "Condition is not an object of operator to key to values")
			}
			s.Conditions = conds
		default:
			// NotPrincipal, NotAction, Resource, NotResource and anything else.
			s.Unsupported = append(s.Unsupported, k+" is not evaluated")
		}
	}
	return s
}

func parsePrincipal(v any) Principal {
	p := Principal{Present: true}
	switch x := v.(type) {
	case string:
		if x == "*" {
			p.Star = true
		} else {
			p.Bad = true
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			vals, bad := stringOrList(x[k])
			p.Bad = p.Bad || bad
			for _, v := range vals {
				p.Entries = append(p.Entries, PrincipalEntry{Key: k, Value: v})
			}
		}
	default:
		p.Bad = true
	}
	return p
}

func parseConditions(v any) ([]Condition, bool) {
	block, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	// Key names are case-insensitive (KEY-001). A key written with different
	// case anywhere in the Condition block has no documented meaning, so every
	// spelling of it, under every operator, is marked (COND-009). The same
	// spelling under two operators is fine (COND-001).
	spellings := map[string]map[string]bool{}
	for _, op := range sortedKeys(block) {
		kv, ok := block[op].(map[string]any)
		if !ok {
			return nil, false
		}
		for key := range kv {
			l := strings.ToLower(key)
			if spellings[l] == nil {
				spellings[l] = map[string]bool{}
			}
			spellings[l][key] = true
		}
	}
	var out []Condition
	for _, op := range sortedKeys(block) {
		kv := block[op].(map[string]any)
		for _, key := range sortedKeys(kv) {
			c := Condition{Operator: op, Key: key}
			vals, bad := stringOrList(kv[key])
			switch {
			case bad:
				c.Problem = "a condition value is not a string"
			case len(vals) == 0:
				c.Problem = "the condition has no values"
			default:
				c.Values = vals
			}
			if len(spellings[strings.ToLower(key)]) > 1 {
				c.Problem = "the same key is written with different case in this Condition block " +
					"(Access Analyzer: DUPLICATE_KEYS_WITH_DIFFERENT_CASE)"
			}
			out = append(out, c)
		}
	}
	return out, true
}

// stringOrList reads a string or a list of strings. bad is true if any value
// is not a string.
func stringOrList(v any) (out []string, bad bool) {
	switch x := v.(type) {
	case string:
		return []string{x}, false
	case []any:
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, true
			}
			out = append(out, s)
		}
		return out, false
	}
	return nil, true
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// decodeJSON decodes the policy JSON and rejects duplicate keys: how IAM
// treats a duplicate key is not documented, so oidcwhy refuses to guess.
func decodeJSON(data []byte) (any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("policy is empty")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("policy must be JSON (IAM policies are JSON documents)")
	}
	v, err := input.DecodeJSONNoDup(trimmed)
	var deep *input.DepthError
	switch {
	case errors.As(err, &deep):
		return nil, fmt.Errorf("policy JSON is nested more than %d levels deep (IN-002)", deep.Max)
	case errors.Is(err, input.ErrDuplicateKey):
		return nil, errors.New("policy JSON has a duplicate key; IAM's handling of duplicate keys is not documented")
	case err != nil:
		return nil, fmt.Errorf("invalid policy: %v", err)
	}
	return v, nil
}
