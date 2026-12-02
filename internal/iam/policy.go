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
	"io"
	"sort"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/input"
)

// Policy is a parsed trust policy document.
type Policy struct {
	Version    string      `json:"version,omitempty"`
	Statements []Statement `json:"statements"`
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

// Principal is the Principal element.
type Principal struct {
	Present   bool     `json:"present"`
	Star      bool     `json:"star,omitempty"`      // "Principal": "*"
	Federated []string `json:"federated,omitempty"` // Federated values
	Other     []string `json:"other,omitempty"`     // other principal types present (AWS, Service, ...)
	Bad       bool     `json:"bad,omitempty"`       // a value is not a string or list of strings
}

// Condition is one operator × key pair from the Condition block.
type Condition struct {
	Operator string   `json:"operator"`
	Key      string   `json:"key"`
	Values   []string `json:"values,omitempty"`
	// Problem is set when the values cannot be evaluated (COND-009).
	Problem string `json:"problem,omitempty"`
}

// Limits on the policy document (design limits, EXP-003).
const (
	MaxStatements = 500
	maxDepth      = 32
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
	if role, ok := doc["Role"].(map[string]any); ok && len(doc) == 1 {
		doc = role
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
	return parseDocument(doc)
}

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
	for i, raw := range stmts {
		m, ok := raw.(map[string]any)
		if !ok {
			return Policy{}, fmt.Errorf("policy statement #%d is not an object", i+1)
		}
		p.Statements = append(p.Statements, parseStatement(i+1, m))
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
			if k == "Federated" {
				p.Federated = append(p.Federated, vals...)
			} else {
				p.Other = append(p.Other, k)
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
	var out []Condition
	for _, op := range sortedKeys(block) {
		kv, ok := block[op].(map[string]any)
		if !ok {
			return nil, false
		}
		seen := map[string]bool{}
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
			folded := strings.ToLower(key)
			if seen[folded] {
				// Key names are case-insensitive; two spellings of one key in one
				// operator is not a documented form.
				c.Problem = "the same key appears twice in this operator with different case"
			}
			seen[folded] = true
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

// decodeJSON decodes one JSON value and rejects duplicate object keys: how
// IAM treats a duplicate key is not documented, so oidcwhy refuses to guess.
func decodeJSON(data []byte) (any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("policy is empty")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("policy must be JSON (IAM policies are JSON documents)")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("invalid policy JSON: extra data after the document")
	}
	return v, nil
}

var errPolicyJSON = errors.New("invalid policy JSON")

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("policy JSON is nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, errPolicyJSON
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, errPolicyJSON
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errPolicyJSON
				}
				if _, dup := m[k]; dup {
					return nil, errors.New("policy JSON has a duplicate key; IAM's handling of duplicate keys is not documented")
				}
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, errPolicyJSON
			}
			return m, nil
		case '[':
			var a []any
			for dec.More() {
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, errPolicyJSON
			}
			if a == nil {
				a = []any{}
			}
			return a, nil
		}
		return nil, errPolicyJSON
	default:
		return t, nil
	}
}
