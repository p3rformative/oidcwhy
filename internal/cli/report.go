package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/explain"
	"github.com/p3rformative/oidcwhy/internal/iam"
)

// Machine-readable explain output (OUT-001, OUT-002). The types below are the
// documented schema (docs/output.md); they are separate from the internal
// types so that internal changes do not change the output by accident.

// JSONSchemaID names the JSON report format. A change that removes or
// renames a field, or changes its meaning, gets a new ID.
const JSONSchemaID = "oidcwhy.explain/v1"

const scopeText = "trust policy only. The OIDC provider's audience list, SCPs, RCPs " +
	"and other policy types are not checked [EXP-002]"

type report struct {
	claims     bool // --claims: one outcome without a context
	policyPath string
	pol        iam.Policy
	outs       []explain.Outcome
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonContext struct {
	Workflow        string          `json:"workflow,omitempty"`
	Job             string          `json:"job,omitempty"`
	CalledJob       string          `json:"called_job,omitempty"`
	Uses            string          `json:"uses,omitempty"`
	Event           string          `json:"event,omitempty"`
	PRFromFork      bool            `json:"pr_from_fork,omitempty"`
	Ref             string          `json:"ref,omitempty"`
	Environment     string          `json:"environment,omitempty"`
	IDToken         string          `json:"id_token,omitempty"`
	IDTokenRule     string          `json:"id_token_rule,omitempty"`
	Verdict         string          `json:"verdict"`
	Rule            string          `json:"rule"`
	Reason          string          `json:"reason"`
	BudgetExhausted bool            `json:"budget_exhausted,omitempty"`
	Statements      []jsonStatement `json:"statements,omitempty"`
	Notes           []string        `json:"notes,omitempty"`
}

type jsonCheck struct {
	Result        iam.Tri `json:"result"`
	Reason        string  `json:"reason,omitempty"`
	Inferred      bool    `json:"inferred,omitempty"`
	InferenceNote string  `json:"inference_note,omitempty"`
}

type jsonStatement struct {
	Index        int             `json:"index"`
	Sid          string          `json:"sid,omitempty"`
	Effect       string          `json:"effect"`
	Applies      iam.Tri         `json:"applies"`
	EffectReason string          `json:"effect_reason,omitempty"`
	Principal    jsonCheck       `json:"principal"`
	Action       jsonCheck       `json:"action"`
	Unsupported  []string        `json:"unsupported,omitempty"`
	Conditions   []jsonCondition `json:"conditions,omitempty"`
	Notes        []string        `json:"notes,omitempty"`
}

type jsonCondition struct {
	Operator     string     `json:"operator"`
	Key          string     `json:"key"`
	Result       iam.Tri    `json:"result"`
	Rule         string     `json:"rule"`
	Reason       string     `json:"reason,omitempty"`
	PolicyValues []string   `json:"policy_values,omitempty"`
	PolicyMore   int        `json:"policy_values_more,omitempty"`
	Problem      string     `json:"problem,omitempty"`
	Claim        *jsonClaim `json:"claim,omitempty"`
	Hint         string     `json:"hint,omitempty"`
}

type jsonClaim struct {
	Name   string   `json:"name,omitempty"`
	Kind   string   `json:"kind"`
	Values []string `json:"values,omitempty"`
	More   int      `json:"values_more,omitempty"`
	Multi  bool     `json:"multi,omitempty"`
	Rules  []string `json:"rules,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

type jsonSummary struct {
	Contexts        int `json:"contexts"`
	Allow           int `json:"allow"`
	Deny            int `json:"deny"`
	Unknown         int `json:"unknown"`
	Skipped         int `json:"skipped"`
	BudgetExhausted int `json:"budget_exhausted"`
}

// write prints the report in format (json or sarif) and returns the exit
// code, which is the same as for text output.
func (r report) write(w io.Writer, format string) int {
	if format == "sarif" {
		writeSARIF(w, r)
	} else {
		writeJSON(w, r)
	}
	s := explain.Summarize(r.outs)
	if s.Deny+s.Unknown > 0 {
		return exitFindings
	}
	return exitOK
}

func (r report) input() string {
	if r.claims {
		return "claims"
	}
	return "workflows"
}

// predicted returns the claim's value when it has exactly one predicted value.
func predicted(c claims.Context, name string) string {
	if v := c.Claims[name]; v.Status == claims.Predicted && len(v.Values) == 1 {
		return v.Values[0]
	}
	return ""
}

// clipAll clips each string as text output does (EXP-003).
func clipAll(vals []string) []string {
	if vals == nil {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = clip(v)
	}
	return out
}

// clipValues keeps the first MaxShownValues values, each clipped, and says
// how many it left out (OUT-001).
func clipValues(vals []string) ([]string, int) {
	more := 0
	if len(vals) > MaxShownValues {
		more = len(vals) - MaxShownValues
		vals = vals[:MaxShownValues]
	}
	return clipAll(vals), more
}

// toJSONContext builds the output context. Every string copied from the
// input is clipped to MaxShownChars characters and every value list to
// MaxShownValues values, as in text output (OUT-001).
func toJSONContext(p iam.Policy, o explain.Outcome) jsonContext {
	c := o.Context
	jc := jsonContext{
		Workflow: clip(c.Workflow), Job: clip(c.Job), CalledJob: clip(c.CalledJob), Uses: clip(c.Uses), Event: clip(c.Event), PRFromFork: c.PRFromFork,
		Ref: clip(predicted(c, "ref")), Environment: clip(predicted(c, "environment")),
		IDToken: clip(string(c.IDToken)), IDTokenRule: c.IDTokenRule, Notes: clipAll(c.Notes),
	}
	if o.Result == nil {
		jc.Verdict, jc.Rule, jc.Reason = "SKIPPED", "EXP-001", o.Skipped
		return jc
	}
	res := o.Result
	jc.Verdict, jc.Rule, jc.Reason, jc.BudgetExhausted = string(res.Verdict), res.Rule, clip(res.Reason), res.BudgetExhausted
	for _, s := range res.Statements {
		js := jsonStatement{
			Index: s.Index, Sid: clip(s.Sid), Effect: clip(s.Effect), Applies: s.Applies, EffectReason: clip(s.EffectReason),
			Principal:   jsonCheck{Result: s.Principal, Reason: clip(s.PrincipalReason)},
			Action:      jsonCheck{Result: s.Action, Reason: clip(s.ActionReason)},
			Unsupported: clipAll(s.Unsupported), Notes: clipAll(s.Notes),
		}
		if s.PrincipalInferred && s.Applies != iam.False {
			js.Principal.Inferred = true
			js.Principal.InferenceNote = principalInferenceNote(s.Applies)
		}
		for _, cr := range s.Conditions {
			pv, pmore := clipValues(cr.Values)
			jcond := jsonCondition{
				Operator: clip(cr.Operator), Key: clip(cr.Key), Result: cr.Result, Rule: cr.Rule, Reason: clip(cr.Reason),
				PolicyValues: pv, PolicyMore: pmore, Problem: clip(cr.Problem), Hint: clip(explain.SubFormatHint(p, cr)),
			}
			if v := cr.Value; v.Kind != "" {
				vals, more := clipValues(v.Values)
				jcond.Claim = &jsonClaim{Name: clip(v.Claim), Kind: string(v.Kind), Values: vals, More: more, Multi: v.Multi,
					Rules: v.Rules, Notes: clipAll(v.Notes), Reason: clip(v.Reason)}
			}
			js.Conditions = append(js.Conditions, jcond)
		}
		jc.Statements = append(jc.Statements, js)
	}
	return jc
}

// writeJSON streams the report one context at a time, so a report over the
// output cap stops growing at the cap (EXP-003). It stops at the first write
// error; the capped buffer then reports the overflow.
func writeJSON(w io.Writer, r report) {
	head := struct {
		Schema string   `json:"schema"`
		Tool   jsonTool `json:"tool"`
		Input  string   `json:"input"`
		Scope  string   `json:"scope"`
	}{JSONSchemaID, jsonTool{"oidcwhy", Version}, r.input(), scopeText}
	b, err := json.MarshalIndent(head, "", "  ")
	if err != nil {
		return
	}
	// Reopen the object to append contexts and summary.
	if _, err := fmt.Fprintf(w, "%s,\n  \"contexts\": [", b[:len(b)-2]); err != nil {
		return
	}
	for i, o := range r.outs {
		b, err := json.MarshalIndent(toJSONContext(r.pol, o), "    ", "  ")
		if err != nil {
			return
		}
		sep := ",\n    "
		if i == 0 {
			sep = "\n    "
		}
		if _, err := fmt.Fprintf(w, "%s%s", sep, b); err != nil {
			return
		}
	}
	end := "]"
	if len(r.outs) > 0 {
		end = "\n  ]"
	}
	s := explain.Summarize(r.outs)
	sum, err := json.MarshalIndent(jsonSummary{len(r.outs), s.Allow, s.Deny, s.Unknown, s.Skipped, s.BudgetExhausted}, "  ", "  ")
	if err != nil {
		return
	}
	fmt.Fprintf(w, "%s,\n  \"summary\": %s\n}\n", end, sum)
}

// SARIF 2.1.0 (OUT-002). Only the properties oidcwhy fills are declared.

// SARIFSchemaURI is the OASIS URI of the SARIF 2.1.0 JSON schema.
const SARIFSchemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

const informationURI = "https://github.com/p3rformative/oidcwhy"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool               sarifTool                `json:"tool"`
	OriginalURIBaseIDs map[string]sarifArtifact `json:"originalUriBaseIds,omitempty"`
	Results            []sarifResult            `json:"results"`
	Properties         map[string]any           `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string      `json:"id"`
	Name                 string      `json:"name"`
	ShortDescription     sarifText   `json:"shortDescription"`
	HelpURI              string      `json:"helpUri"`
	DefaultConfiguration sarifConfig `json:"defaultConfiguration"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Kind                string            `json:"kind"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI         string     `json:"uri,omitempty"`
	URIBaseID   string     `json:"uriBaseId,omitempty"`
	Description *sarifText `json:"description,omitempty"`
}

// srcRoot is the uriBaseId of every relative artifact URI: the directory
// oidcwhy runs in. Its absolute location is left to the consumer, so the
// log is the same on every machine (OUT-002).
const srcRoot = "SRCROOT"

// sarifRules describes the rules a SARIF result can carry: the verdicts
// that are findings (DENY and UNKNOWN).
var sarifRules = map[string]sarifRule{
	"EVAL-001": {ID: "EVAL-001", Name: "ExplicitDeny", ShortDescription: sarifText{"A Deny statement in the trust policy applies, so the role cannot be assumed (explicit deny)."},
		DefaultConfiguration: sarifConfig{"error"}},
	"EVAL-002": {ID: "EVAL-002", Name: "ImplicitDeny", ShortDescription: sarifText{"No Allow statement in the trust policy applies, so the role cannot be assumed (implicit deny)."},
		DefaultConfiguration: sarifConfig{"error"}},
	"EVAL-003": {ID: "EVAL-003", Name: "Unknown", ShortDescription: sarifText{"The verdict cannot be decided offline; it is not ALLOW."},
		DefaultConfiguration: sarifConfig{"warning"}},
}

const rulesHelpURI = informationURI + "/blob/main/docs/rules.md"

// artifactLocation turns a path as given into a URI relative to the
// directory oidcwhy runs in (SRCROOT), whether the path was given relative or
// absolute, so the same file gets the same URI and fingerprint either way.
// Paths outside that directory start with "../". Only when no relative path
// exists (another Windows drive) is the URI an absolute file URI.
func artifactLocation(p string) sarifArtifact {
	if abs, err := filepath.Abs(p); err == nil {
		if cwd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(cwd, abs); err == nil {
				return sarifArtifact{URI: (&url.URL{Path: filepath.ToSlash(rel)}).String(), URIBaseID: srcRoot}
			}
		}
		slash := filepath.ToSlash(abs)
		if !strings.HasPrefix(slash, "/") {
			slash = "/" + slash // a Windows drive letter
		}
		return sarifArtifact{URI: (&url.URL{Scheme: "file", Path: slash}).String()}
	}
	return sarifArtifact{URI: (&url.URL{Path: filepath.ToSlash(p)}).String(), URIBaseID: srcRoot}
}

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

// sarifMessage says what was decided for which context, with the conditions
// that did not match. Values are clipped as in text output (EXP-003).
func sarifMessage(r report, o explain.Outcome) string {
	res := o.Result
	var b strings.Builder
	fmt.Fprintf(&b, "%s [%s] %s", res.Verdict, res.Rule, clip(res.Reason))
	if !r.claims {
		c := o.Context
		job := clip(c.Job)
		if c.CalledJob != "" {
			job += " -> " + clip(c.CalledJob)
		}
		fmt.Fprintf(&b, ". Context: job %s, event %s", job, clip(c.Event))
		if c.PRFromFork {
			b.WriteString(", pull request from a fork")
		}
		if v := predicted(c, "ref"); v != "" {
			fmt.Fprintf(&b, ", ref %s", clip(v))
		}
		if v := predicted(c, "environment"); v != "" {
			fmt.Fprintf(&b, ", environment %s", clip(v))
		}
	} else {
		b.WriteString(". Context: decoded claims")
	}
	b.WriteString(".")
	shown := 0
	for _, s := range res.Statements {
		for _, c := range s.Conditions {
			if c.Result == iam.True {
				continue
			}
			if shown == MaxShownValues {
				b.WriteString(" More conditions in the text or JSON report.")
				return b.String()
			}
			shown++
			fmt.Fprintf(&b, " Statement #%d (%s): %s %s is %s", s.Index, clip(s.Effect), clip(c.Operator), clip(c.Key), triWord(c.Result))
			if c.Value.Kind != "" {
				fmt.Fprintf(&b, "; claim %s", claimText(c.Value))
			}
			if len(c.Values) > 0 {
				fmt.Fprintf(&b, "; policy %s", clipList(c.Values, " | "))
			}
			b.WriteString(".")
		}
	}
	return b.String()
}

// writeSARIF prints one run whose results are the DENY and UNKNOWN contexts.
// ALLOW and skipped contexts are not findings; their counts are in the run's
// properties. Each result points at the workflow file (or, for --claims, the
// policy file) without a region: oidcwhy does not track line numbers.
func writeSARIF(w io.Writer, r report) {
	used := map[string]bool{}
	for _, o := range r.outs {
		if o.Result != nil && o.Result.Verdict != iam.Allow {
			used[o.Result.Rule] = true
		}
	}
	var ids []string
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	rules := []sarifRule{}
	for i, id := range ids {
		rule, ok := sarifRules[id]
		if !ok {
			rule = sarifRule{ID: id, Name: strings.ReplaceAll(id, "-", ""), ShortDescription: sarifText{id},
				DefaultConfiguration: sarifConfig{"warning"}}
		}
		rule.HelpURI = rulesHelpURI
		rules = append(rules, rule)
		index[id] = i
	}
	results := []sarifResult{}
	for _, o := range r.outs {
		if o.Result == nil || o.Result.Verdict == iam.Allow {
			continue
		}
		res := o.Result
		level := "error"
		if res.Verdict == iam.VerdictUnkn {
			level = "warning"
		}
		c := o.Context
		path := c.Workflow
		if r.claims {
			path = r.policyPath
		}
		loc := artifactLocation(path)
		// Strings copied from the input are clipped as in text output.
		props := map[string]any{"verdict": string(res.Verdict)}
		if !r.claims {
			props["workflow"], props["job"], props["event"] = clip(loc.URI), clip(c.Job), clip(c.Event)
			if c.CalledJob != "" {
				props["called_job"] = clip(c.CalledJob)
			}
			if v := predicted(c, "ref"); v != "" {
				props["ref"] = clip(v)
			}
			if v := predicted(c, "environment"); v != "" {
				props["environment"] = clip(v)
			}
		}
		if res.BudgetExhausted {
			props["budget_exhausted"] = true
		}
		results = append(results, sarifResult{
			RuleID: res.Rule, RuleIndex: index[res.Rule], Kind: "fail", Level: level,
			Message:   sarifText{sarifMessage(r, o)},
			Locations: []sarifLocation{{sarifPhysical{loc}}},
			PartialFingerprints: map[string]string{"oidcwhyContext/v2": fingerprint(res.Rule, loc.URIBaseID, loc.URI, c.Job,
				c.CalledJob, c.Event, predicted(c, "ref"), predicted(c, "environment"), c.Uses)},
			Properties: props,
		})
	}
	s := explain.Summarize(r.outs)
	log := sarifLog{Schema: SARIFSchemaURI, Version: "2.1.0", Runs: []sarifRun{{
		Tool: sarifTool{sarifDriver{Name: "oidcwhy", Version: Version, InformationURI: informationURI, Rules: rules}},
		OriginalURIBaseIDs: map[string]sarifArtifact{srcRoot: {Description: &sarifText{
			"The directory oidcwhy ran in; artifact URIs are relative to it."}}},
		Results: results,
		Properties: map[string]any{
			"oidcwhy": map[string]any{
				"input": r.input(), "scope": scopeText,
				"summary": jsonSummary{len(r.outs), s.Allow, s.Deny, s.Unknown, s.Skipped, s.BudgetExhausted},
			},
		},
	}}}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = w.Write(b)
}
