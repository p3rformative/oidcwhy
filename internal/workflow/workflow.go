// Package workflow reads the parts of a GitHub Actions workflow file that
// decide which OIDC claims a job sends: triggers and their branch/tag
// filters, job environments, id-token permissions, reusable workflow calls,
// and configure-aws-credentials steps. It is not a general workflow linter.
//
// Sources are cited per rule in docs/rules.md.
package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/input"
	"go.yaml.in/yaml/v4"
)

// IDToken is the effective id-token permission: "write", "none" or "unknown".
type IDToken string

const (
	IDTokenWrite   IDToken = "write"
	IDTokenNone    IDToken = "none"
	IDTokenUnknown IDToken = "unknown"
)

// Permissions is a parsed `permissions` key.
type Permissions struct {
	Set     bool    // the key is present
	IDToken IDToken // meaningful only when Set
	Note    string
}

// Trigger is one event under `on`.
type Trigger struct {
	Event    string
	Branches []string // from branches:, as written
	Tags     []string // from tags:, as written
	// Ignore is true if branches-ignore or tags-ignore is present.
	Ignore bool
}

// Step is a job step that uses an action.
type Step struct {
	Uses string
	With map[string]string
}

// Job is one entry under `jobs`.
type Job struct {
	ID string
	// Uses is the reusable workflow reference, if the job calls one.
	Uses string
	// Environment is the literal environment name; empty if none.
	Environment string
	// EnvironmentExpr is true when the name contains ${{ }} and cannot be known offline.
	EnvironmentExpr bool
	Permissions     Permissions
	Steps           []Step
}

// Workflow is a parsed workflow file.
type Workflow struct {
	Path    string // as given
	RelPath string // ".github/workflows/<file>" when the path contains it; else ""
	Name    string
	HasName bool
	On      []Trigger
	// Permissions is the workflow-level key.
	Permissions Permissions
	Jobs        []Job
}

// IsReusable reports whether the workflow declares on.workflow_call.
func (w Workflow) IsReusable() bool {
	for _, t := range w.On {
		if t.Event == "workflow_call" {
			return true
		}
	}
	return false
}

// Parse parses workflow YAML. path is used for RelPath and messages only.
func Parse(data []byte, path string) (Workflow, error) {
	if err := input.RejectJWT(data); err != nil {
		return Workflow{}, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(bytes.TrimSpace(data), &root); err != nil {
		return Workflow{}, fmt.Errorf("invalid workflow YAML: %s", firstLine(err))
	}
	if root == nil {
		return Workflow{}, errors.New("empty workflow")
	}
	// Values from the workflow reach stdout; check them again after decoding.
	if b, err := json.Marshal(root); err != nil {
		return Workflow{}, errors.New("workflow contains values oidcwhy cannot check")
	} else if err := input.RejectJWT(b); err != nil {
		return Workflow{}, err
	}
	w := Workflow{Path: path, RelPath: relPath(path)}
	if n, ok := root["name"].(string); ok && n != "" {
		w.Name, w.HasName = n, true
	}
	on, ok := root["on"]
	if !ok {
		return Workflow{}, errors.New("missing \"on\"")
	}
	triggers, err := parseOn(on)
	if err != nil {
		return Workflow{}, err
	}
	w.On = triggers
	if p, ok := root["permissions"]; ok {
		w.Permissions = parsePermissions(p)
	}
	jobs, ok := root["jobs"].(map[string]any)
	if !ok || len(jobs) == 0 {
		return Workflow{}, errors.New("missing or empty \"jobs\"")
	}
	ids := make([]string, 0, len(jobs))
	for id := range jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		jm, ok := jobs[id].(map[string]any)
		if !ok {
			return Workflow{}, errors.New("a job is not a mapping")
		}
		w.Jobs = append(w.Jobs, parseJob(id, jm))
	}
	return w, nil
}

func relPath(p string) string {
	s := filepath.ToSlash(p)
	if i := strings.LastIndex(s, ".github/workflows/"); i >= 0 {
		return s[i:]
	}
	return ""
}

func parseOn(v any) ([]Trigger, error) {
	switch on := v.(type) {
	case string:
		return []Trigger{{Event: on}}, nil
	case []any:
		var out []Trigger
		for _, e := range on {
			s, ok := e.(string)
			if !ok {
				return nil, errors.New("\"on\" list must contain event names")
			}
			out = append(out, Trigger{Event: s})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Event < out[j].Event })
		return out, nil
	case map[string]any:
		events := make([]string, 0, len(on))
		for e := range on {
			events = append(events, e)
		}
		sort.Strings(events)
		var out []Trigger
		for _, e := range events {
			t := Trigger{Event: e}
			if cfg, ok := on[e].(map[string]any); ok {
				t.Branches = stringList(cfg["branches"])
				t.Tags = stringList(cfg["tags"])
				_, bi := cfg["branches-ignore"]
				_, ti := cfg["tags-ignore"]
				t.Ignore = bi || ti
			}
			out = append(out, t)
		}
		return out, nil
	default:
		return nil, errors.New("\"on\" must be an event name, a list, or a mapping")
	}
}

func stringList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// parsePermissions implements PERM-002.
func parsePermissions(v any) Permissions {
	p := Permissions{Set: true}
	switch x := v.(type) {
	case string:
		switch x {
		case "write-all":
			p.IDToken = IDTokenWrite
		case "read-all":
			p.IDToken = IDTokenUnknown
			p.Note = "read-all: id-token accepts only write or none, and the docs do not say what read-all sets it to"
		default:
			p.IDToken = IDTokenUnknown
			p.Note = fmt.Sprintf("unrecognized permissions value %q", x)
		}
	case map[string]any:
		raw, ok := x["id-token"]
		if !ok {
			p.IDToken = IDTokenNone
			p.Note = "permissions set without id-token, so id-token is none"
			return p
		}
		s, _ := raw.(string)
		switch s {
		case "write":
			p.IDToken = IDTokenWrite
		case "none":
			p.IDToken = IDTokenNone
		default:
			p.IDToken = IDTokenUnknown
			p.Note = "id-token value is not write or none"
		}
	case nil:
		// `permissions: {}` decodes to an empty map; a bare `permissions:` is null.
		p.IDToken = IDTokenUnknown
		p.Note = "permissions key with no value"
	default:
		p.IDToken = IDTokenUnknown
		p.Note = "unrecognized permissions shape"
	}
	return p
}

func parseJob(id string, m map[string]any) Job {
	j := Job{ID: id}
	if u, ok := m["uses"].(string); ok {
		j.Uses = strings.TrimSpace(u)
	}
	switch env := m["environment"].(type) {
	case string:
		j.Environment = env
	case map[string]any:
		if n, ok := env["name"].(string); ok {
			j.Environment = n
		} else if _, ok := env["name"]; ok {
			j.EnvironmentExpr = true
		}
	}
	if strings.Contains(j.Environment, "${{") {
		j.EnvironmentExpr = true
	}
	if p, ok := m["permissions"]; ok {
		j.Permissions = parsePermissions(p)
	}
	if steps, ok := m["steps"].([]any); ok {
		for _, s := range steps {
			sm, ok := s.(map[string]any)
			if !ok {
				continue
			}
			u, ok := sm["uses"].(string)
			if !ok {
				continue
			}
			st := Step{Uses: u, With: map[string]string{}}
			if with, ok := sm["with"].(map[string]any); ok {
				for k, v := range with {
					st.With[k] = fmt.Sprint(v)
				}
			}
			j.Steps = append(j.Steps, st)
		}
	}
	return j
}

func firstLine(err error) string {
	s := err.Error()
	if input.RejectJWTString(s) != nil {
		return "details withheld because they look like a token"
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}
