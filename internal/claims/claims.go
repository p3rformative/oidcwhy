// Package claims predicts the OIDC claims each workflow job sends, one result
// per job × trigger × environment × ref. Anything the documentation does not
// back is reported as unknown. Rules and sources: docs/rules.md.
package claims

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/subclaim"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

// Status of one predicted claim.
type Status string

const (
	Predicted Status = "predicted" // exactly one value
	Ambiguous Status = "ambiguous" // one of several values
	Unknown   Status = "unknown"   // cannot be known offline or is not documented
	Absent    Status = "absent"    // the claim is not in the token
)

// Value is one claim prediction.
type Value struct {
	Status Status   `json:"status"`
	Values []string `json:"values,omitempty"`
	Rules  []string `json:"rules,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	// Reason explains the decision behind a predicted value (for sub, why
	// this format), when there is one.
	Reason string `json:"reason,omitempty"`
}

// Claim names, in output order. These are the claims AWS lists as condition
// keys for GitHub plus workflow_ref and event_name, which GitHub emits.
var Names = []string{
	"sub", "aud", "ref", "environment", "event_name", "repository", "repository_owner",
	"repository_id", "repository_owner_id", "workflow", "workflow_ref", "job_workflow_ref",
}

// Context is one job × trigger × environment × ref.
type Context struct {
	// Workflow is the path the workflow was read from, with "/" as the
	// separator on every platform, so a report of the same repository reads
	// the same on Windows, Linux and macOS (OUT-002). The path as the user
	// typed it stays in workflow.Workflow.Path, which is what messages about
	// reading the file use.
	Workflow    string           `json:"workflow"`
	Job         string           `json:"job"`
	CalledJob   string           `json:"called_job,omitempty"`
	Uses        string           `json:"uses,omitempty"`
	Event       string           `json:"event"`
	PRFromFork  bool             `json:"pr_from_fork,omitempty"` // a pull request from a fork (FORK-001)
	IDToken     workflow.IDToken `json:"id_token"`
	IDTokenRule string           `json:"id_token_rule"`
	AWSStep     bool             `json:"configure_aws_credentials_step"`
	// UsesInvalid is true when the job's uses is null, empty or not a string
	// (WF-001): it calls something that cannot be identified.
	UsesInvalid bool             `json:"uses_invalid,omitempty"`
	Claims      map[string]Value `json:"claims"`
	Notes       []string         `json:"notes,omitempty"`
	// Steps are the job's steps (the called job's, for a reusable workflow).
	// They are in no output; the session tag lint reads them.
	Steps []workflow.Step `json:"-"`
}

// MaxContexts caps how many contexts one run may produce. The count is
// computed from the parsed workflows before any context is built, so a small
// input with a large triggers × refs × jobs × called-jobs product cannot
// exhaust memory or flood stdout (Auditor F1).
const MaxContexts = 10000

// ErrTooManyContexts is returned when the inputs would produce more than
// MaxContexts contexts. The message contains no input.
var ErrTooManyContexts = fmt.Errorf("the workflows would produce more than %d job contexts; "+
	"pass fewer workflows or narrow the branch and tag filters", MaxContexts)

// Options control prediction.
type Options struct {
	// Ref fills in the ref wherever the workflow alone cannot decide it.
	Ref string
	// Called maps a `uses:` string to the parsed called workflow.
	Called map[string]workflow.Workflow
	// PRFromFork makes the contexts of pull request events describe a pull
	// request from a fork instead of one from a branch of the same repository
	// (FORK-001 to FORK-003).
	PRFromFork bool
}

// Predict returns all contexts for the given workflows. Workflows that only
// declare workflow_call produce no contexts of their own: their claims come
// from the caller (see JWR rules).
func Predict(facts input.RepoFacts, wfs []workflow.Workflow, opts Options) ([]Context, error) {
	if err := facts.Validate(); err != nil {
		return nil, err
	}
	if opts.Ref != "" && !strings.HasPrefix(opts.Ref, "refs/") {
		return nil, fmt.Errorf("--ref must be a full git ref starting with refs/")
	}
	called := map[string]workflow.Workflow{}
	for k, v := range opts.Called {
		called[k] = v
	}
	// Local reusable workflows can be matched by path among the given files.
	for _, w := range wfs {
		if w.RelPath != "" && w.IsReusable() {
			for _, prefix := range []string{"./", "$/"} {
				if _, ok := called[prefix+w.RelPath]; !ok {
					called[prefix+w.RelPath] = w
				}
			}
		}
	}

	n, err := countContexts(wfs, called)
	if err != nil {
		return nil, err
	}
	out := make([]Context, 0, n)
	for _, w := range wfs {
		for _, t := range w.On {
			if t.Event == "workflow_call" {
				continue
			}
			for _, rc := range refsFor(t, facts, opts.Ref) {
				for _, j := range w.Jobs {
					out = append(out, jobContexts(facts, w, t, rc, j, called, opts.PRFromFork)...)
				}
			}
		}
	}
	return out, nil
}

// countContexts returns the exact number of contexts Predict will build, or
// ErrTooManyContexts. It only reads list lengths, and every addition and
// multiplication is checked against MaxContexts, so it cannot overflow.
func countContexts(wfs []workflow.Workflow, called map[string]workflow.Workflow) (int, error) {
	total := 0
	for _, w := range wfs {
		perRef := 0
		for _, j := range w.Jobs {
			k := 1
			if j.Uses != "" {
				if cw, ok := called[j.Uses]; ok && len(cw.Jobs) > 0 {
					k = len(cw.Jobs)
				}
			}
			if k > MaxContexts-perRef {
				return 0, ErrTooManyContexts
			}
			perRef += k
		}
		for _, t := range w.On {
			if t.Event == "workflow_call" {
				continue
			}
			refs := refCount(t)
			if perRef > 0 && refs > (MaxContexts-total)/perRef {
				return 0, ErrTooManyContexts
			}
			total += refs * perRef
		}
	}
	return total, nil
}

// refCount mirrors the number of cases refsFor returns.
func refCount(t workflow.Trigger) int {
	if t.Event != "push" || t.Ignore || t.FilterInvalid {
		return 1
	}
	if n := len(t.Branches) + len(t.Tags); n > 0 {
		return n
	}
	return 1
}

// refCase is one ref a trigger can run on.
type refCase struct {
	value Value
	ref   string // the concrete ref, if predicted
}

var globChars = regexp.MustCompile(`[*?+\[\]!]`)

// refsFor implements REF-001..REF-006. The `ref` claim is "the git ref that
// triggered the workflow run" (OIDC reference); its value per event is the
// GITHUB_REF column of "Events that trigger workflows".
func refsFor(t workflow.Trigger, f input.RepoFacts, userRef string) []refCase {
	unknown := func(rule, note string) refCase {
		if userRef != "" {
			return refCase{ref: userRef, value: Value{Status: Predicted, Values: []string{userRef},
				Rules: []string{"REF-USER"}, Notes: []string{"from --ref; " + note}}}
		}
		return refCase{value: Value{Status: Unknown, Rules: []string{rule}, Notes: []string{note}}}
	}
	known := func(ref, rule string) refCase {
		return refCase{ref: ref, value: Value{Status: Predicted, Values: []string{ref}, Rules: []string{rule}}}
	}
	switch t.Event {
	case "push":
		if t.Ignore {
			return []refCase{unknown("REF-002", "branches-ignore or tags-ignore: any ref not ignored")}
		}
		if t.FilterInvalid {
			return []refCase{unknown("WF-001", "a branch or tag filter has a value that is not a string")}
		}
		if len(t.Branches) == 0 && len(t.Tags) == 0 {
			return []refCase{unknown("REF-002", "push without branch or tag filters runs for any branch or tag")}
		}
		var out []refCase
		for _, b := range t.Branches {
			if globChars.MatchString(b) {
				out = append(out, unknown("REF-002", fmt.Sprintf("branch filter %q is a pattern", b)))
			} else {
				out = append(out, known("refs/heads/"+b, "REF-001"))
			}
		}
		for _, tg := range t.Tags {
			if globChars.MatchString(tg) {
				out = append(out, unknown("REF-002", fmt.Sprintf("tag filter %q is a pattern", tg)))
			} else {
				out = append(out, known("refs/tags/"+tg, "REF-001"))
			}
		}
		return out
	case "pull_request":
		return []refCase{unknown("REF-003", "pull_request runs on refs/pull/PULL_REQUEST_NUMBER/merge; the number is not known offline")}
	case "schedule", "pull_request_target":
		if f.DefaultBranch != "" {
			return []refCase{known("refs/heads/"+f.DefaultBranch, "REF-004")}
		}
		return []refCase{unknown("REF-004", t.Event+" runs on the default branch; add default_branch to repo facts")}
	case "workflow_dispatch":
		return []refCase{unknown("REF-005", "workflow_dispatch runs on the branch or tag chosen at dispatch")}
	default:
		return []refCase{unknown("REF-006", fmt.Sprintf("event %q is not modeled", t.Event))}
	}
}

func jobContexts(f input.RepoFacts, w workflow.Workflow, t workflow.Trigger, rc refCase, j workflow.Job, called map[string]workflow.Workflow, fork bool) []Context {
	if j.UsesInvalid {
		c := build(f, w, t, rc, envState{unknown: true, note: "uses is null, empty or not a string"}, nil,
			Value{Status: Unknown, Rules: []string{"WF-001"}, Notes: []string{"uses is null, empty or not a string"}})
		c.Job, c.UsesInvalid = j.ID, true
		c.IDToken, c.IDTokenRule = callerGrant(w, j)
		c.Notes = appendNote(c.Notes, "uses is null, empty or not a string; the called workflow cannot be identified")
		finish(&c, fork)
		return []Context{c}
	}
	if j.Uses == "" {
		idt, rule, note := effectiveIDToken(w, j)
		c := build(f, w, t, rc, envOf(j), j.Steps, nonReusableJWR())
		c.Job, c.IDToken, c.IDTokenRule = j.ID, idt, rule
		c.Notes = appendNote(c.Notes, note)
		finish(&c, fork)
		return []Context{c}
	}

	jwr := jobWorkflowRef(f, j.Uses)
	cw, ok := called[j.Uses]
	if !ok {
		c := build(f, w, t, rc, envState{unknown: true, note: "environment is set in the called workflow; pass it with --called"}, nil, jwr)
		c.Job, c.Uses = j.ID, j.Uses
		c.IDToken, c.IDTokenRule = callerGrant(w, j)
		c.Notes = appendNote(c.Notes, "called workflow not provided; claims for its jobs are partial")
		c.Notes = appendNote(c.Notes, callerNote(w, j))
		finish(&c, fork)
		return []Context{c}
	}
	var out []Context
	for _, cj := range cw.Jobs {
		var c Context
		if cj.Uses != "" || cj.UsesInvalid {
			c = build(f, w, t, rc, envState{unknown: true, note: "nested reusable workflow"}, nil,
				Value{Status: Unknown, Rules: []string{"JWR-005"}, Notes: []string{"nested reusable workflows are not modeled"}})
			c.Notes = appendNote(c.Notes, "nested reusable workflow call is not modeled")
		} else {
			c = build(f, w, t, rc, envOf(cj), cj.Steps, jwr)
		}
		c.Job, c.CalledJob, c.Uses = j.ID, cj.ID, j.Uses
		grant, _ := callerGrant(w, j)
		c.IDToken, c.IDTokenRule = combine(grant, calledSide(cw, cj))
		if (cj.Uses != "" || cj.UsesInvalid) && c.IDToken == workflow.IDTokenWrite {
			// The nested workflow can downgrade again; write is only an upper bound.
			c.IDToken = workflow.IDTokenUnknown
			c.Notes = appendNote(c.Notes, "id-token is at most write: the nested workflow can still downgrade it")
		}
		c.Notes = appendNote(c.Notes, callerNote(w, j))
		if !cw.IsReusable() {
			c.Notes = appendNote(c.Notes, "the called file does not declare on.workflow_call")
		}
		finish(&c, fork)
		out = append(out, c)
	}
	return out
}

type envState struct {
	name    string
	unknown bool
	note    string
}

func envOf(j workflow.Job) envState {
	if j.EnvironmentUnknown {
		return envState{unknown: true, note: j.EnvironmentNote}
	}
	return envState{name: j.Environment}
}

// build fills the claims that do not depend on permissions.
func build(f input.RepoFacts, w workflow.Workflow, t workflow.Trigger, rc refCase, env envState, steps []workflow.Step, jwr Value) Context {
	c := Context{Workflow: filepath.ToSlash(w.Path), Event: t.Event, Claims: map[string]Value{}, Steps: steps}
	p := func(rule string, v ...string) Value {
		return Value{Status: Predicted, Values: v, Rules: []string{rule}}
	}
	u := func(rule, note string) Value {
		return Value{Status: Unknown, Rules: []string{rule}, Notes: []string{note}}
	}

	c.Claims["event_name"] = p("CLM-001", t.Event)
	c.Claims["repository"] = p("CLM-002", f.Owner+"/"+f.Repo)
	c.Claims["repository_owner"] = p("CLM-002", f.Owner)
	if f.RepoID != 0 {
		c.Claims["repository_id"] = p("CLM-002", fmt.Sprint(f.RepoID))
	} else {
		c.Claims["repository_id"] = u("CLM-002", "repo_id not in repo facts")
	}
	if f.OwnerID != 0 {
		c.Claims["repository_owner_id"] = p("CLM-002", fmt.Sprint(f.OwnerID))
	} else {
		c.Claims["repository_owner_id"] = u("CLM-002", "owner_id not in repo facts")
	}
	c.Claims["ref"] = rc.value

	switch {
	case env.unknown:
		c.Claims["environment"] = u("CLM-003", env.note)
	case env.name == "":
		c.Claims["environment"] = Value{Status: Absent, Rules: []string{"CLM-003"}}
	default:
		c.Claims["environment"] = p("CLM-003", env.name)
	}

	if w.HasName {
		c.Claims["workflow"] = p("CLM-004", w.Name)
	} else if w.NameInvalid {
		c.Claims["workflow"] = Value{Status: Unknown, Rules: []string{"WF-001"}, Notes: []string{"name is null, empty or not a string"}}
	} else {
		c.Claims["workflow"] = u("CLM-004", "workflow has no name:; the docs do not say what the claim holds then")
	}
	switch {
	case w.RelPath == "":
		c.Claims["workflow_ref"] = u("CLM-005", "workflow path is not under .github/workflows/")
	case rc.ref == "":
		c.Claims["workflow_ref"] = u("CLM-005", "ref is unknown")
	default:
		c.Claims["workflow_ref"] = p("CLM-005", f.Owner+"/"+f.Repo+"/"+w.RelPath+"@"+rc.ref)
	}
	c.Claims["job_workflow_ref"] = jwr
	c.Claims["sub"] = predictSub(f, t, rc, env)
	c.Claims["aud"], c.AWSStep = audience(steps)
	return c
}

func predictSub(f input.RepoFacts, t workflow.Trigger, rc refCase, env envState) Value {
	if env.unknown {
		return Value{Status: Unknown, Rules: []string{"SFX-001"}, Notes: []string{"environment unknown: " + env.note}}
	}
	p, err := subclaim.Predict(f, subclaim.Context{Event: t.Event, Ref: rc.ref, Environment: env.name})
	if err != nil {
		return Value{Status: Unknown, Rules: []string{"SFX-003"}, Notes: []string{"ref is unknown, and the sub needs it for this event"}}
	}
	rules := []string{p.Decision.Rule}
	if p.SuffixRule != "" {
		rules = append(rules, p.SuffixRule)
	}
	notes := append(append([]string{}, p.Decision.Notes...), p.Notes...)
	switch p.Status {
	case subclaim.Predicted:
		return Value{Status: Predicted, Values: p.Candidates, Rules: rules, Notes: notes, Reason: p.Decision.Reason}
	case subclaim.Ambiguous:
		return Value{Status: Ambiguous, Values: p.Candidates, Rules: rules, Notes: append(notes, p.Decision.Reason)}
	default:
		return Value{Status: Unknown, Rules: rules, Notes: notes, Reason: p.Decision.Reason}
	}
}

// audience implements AUD-001.
func audience(steps []workflow.Step) (Value, bool) {
	for _, s := range steps {
		if !strings.HasPrefix(strings.ToLower(s.Uses), "aws-actions/configure-aws-credentials@") {
			continue
		}
		a, ok := s.With["audience"]
		switch {
		case s.WithNonString["audience"]:
			return Value{Status: Unknown, Rules: []string{"WF-001"}, Notes: []string{"audience is not a string"}}, true
		case !ok:
			return Value{Status: Predicted, Values: []string{"sts.amazonaws.com"}, Rules: []string{"AUD-001"},
				Notes: []string{"configure-aws-credentials default audience"}}, true
		case strings.Contains(a, "${{"):
			return Value{Status: Unknown, Rules: []string{"AUD-001"}, Notes: []string{"audience uses an expression"}}, true
		default:
			return Value{Status: Predicted, Values: []string{a}, Rules: []string{"AUD-001"}}, true
		}
	}
	return Value{Status: Unknown, Rules: []string{"AUD-002"},
		Notes: []string{"no aws-actions/configure-aws-credentials step; the audience depends on the tool that requests the token"}}, false
}

func nonReusableJWR() Value {
	return Value{Status: Unknown, Rules: []string{"JWR-004"}, Notes: []string{
		"the OIDC reference defines job_workflow_ref for jobs using a reusable workflow; " +
			"configure-aws-credentials#1997 (maintainer comment) says it matches workflow_ref otherwise, but GitHub's docs do not"}}
}

var fullSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// jobWorkflowRef implements JWR-001..JWR-003 for a caller job's `uses:`.
func jobWorkflowRef(f input.RepoFacts, uses string) Value {
	if strings.Contains(uses, "${{") {
		return Value{Status: Unknown, Rules: []string{"JWR-001"}, Notes: []string{"uses contains an expression"}}
	}
	for _, prefix := range []string{"./", "$/"} {
		if strings.HasPrefix(uses, prefix) {
			path := f.Owner + "/" + f.Repo + "/" + strings.TrimPrefix(uses, prefix)
			return Value{Status: Unknown, Rules: []string{"JWR-003"}, Notes: []string{
				"same-repository call runs the called workflow from the caller's commit; " +
					"the docs do not show the ref part of job_workflow_ref for this form (path: " + path + "@?)"}}
		}
	}
	i := strings.LastIndex(uses, "@")
	if i <= 0 || i == len(uses)-1 || strings.Count(uses[:i], "/") < 2 {
		return Value{Status: Unknown, Rules: []string{"JWR-001"}, Notes: []string{"uses is not {owner}/{repo}/{path}@{ref}"}}
	}
	path, ref := uses[:i], uses[i+1:]
	switch {
	case fullSHA.MatchString(ref):
		return Value{Status: Predicted, Values: []string{path + "@" + ref}, Rules: []string{"JWR-002"}}
	case strings.HasPrefix(ref, "refs/"):
		return Value{Status: Unknown, Rules: []string{"JWR-001"}, Notes: []string{"full ref in uses is not a documented form"}}
	default:
		return Value{Status: Ambiguous, Values: []string{path + "@refs/tags/" + ref, path + "@refs/heads/" + ref},
			Rules: []string{"JWR-001"}, Notes: []string{"a release tag wins over a branch with the same name; which one exists is not known offline"}}
	}
}

// effectiveIDToken implements PERM-001 and PERM-003 for a normal job.
func effectiveIDToken(w workflow.Workflow, j workflow.Job) (workflow.IDToken, string, string) {
	switch {
	case j.Permissions.Set:
		return j.Permissions.IDToken, "PERM-001", j.Permissions.Note
	case w.Permissions.Set:
		return w.Permissions.IDToken, "PERM-001", w.Permissions.Note
	default:
		return workflow.IDTokenUnknown, "PERM-003", "no permissions key; the repository or organization default is not modeled"
	}
}

// callerGrant implements PERM-004 (caller side). Only the calling job's own
// permissions key counts: the reuse reference says that without it "the called
// workflow will have the default permissions for the GITHUB_TOKEN".
func callerGrant(w workflow.Workflow, j workflow.Job) (workflow.IDToken, string) {
	if j.Permissions.Set {
		return j.Permissions.IDToken, "PERM-004"
	}
	return workflow.IDTokenUnknown, "PERM-004"
}

func callerNote(w workflow.Workflow, j workflow.Job) string {
	if j.Permissions.Set {
		return ""
	}
	n := "the calling job has no permissions key; the docs say the called workflow then gets the default GITHUB_TOKEN permissions"
	if w.Permissions.Set {
		n += " (the caller's workflow-level permissions are not counted)"
	}
	return n
}

func calledSide(cw workflow.Workflow, cj workflow.Job) workflow.Permissions {
	if cj.Permissions.Set {
		return cj.Permissions
	}
	return cw.Permissions
}

// combine implements PERM-004: the called workflow can only downgrade.
func combine(grant workflow.IDToken, called workflow.Permissions) (workflow.IDToken, string) {
	if !called.Set {
		return grant, "PERM-004"
	}
	if grant == workflow.IDTokenNone || called.IDToken == workflow.IDTokenNone {
		return workflow.IDTokenNone, "PERM-004"
	}
	if grant == workflow.IDTokenWrite && called.IDToken == workflow.IDTokenWrite {
		return workflow.IDTokenWrite, "PERM-004"
	}
	return workflow.IDTokenUnknown, "PERM-004"
}

// forkReadOnlyEvents are the pull request events whose runs, for a pull
// request from a fork, can have their write permissions changed to read only
// (FORK-002). pull_request_target is excluded by the docs (FORK-003).
//
// These three are the events whose own section of [EVENTS] has a "Workflows
// in forked repositories" subsection saying that the GITHUB_TOKEN has
// read-only permissions in pull requests from forked repositories.
// issue_comment is also sent to the base repository for a pull request from a
// fork, but it is excluded: its section has no such subsection, and the event
// "will only trigger a workflow run if the workflow file exists on the
// default branch", with GITHUB_REF the default branch, so its run is not a
// run on the pull request (FORK-001).
var forkReadOnlyEvents = map[string]bool{
	"pull_request":                true,
	"pull_request_review":         true,
	"pull_request_review_comment": true,
}

func finish(c *Context, fork bool) {
	switch {
	case fork && forkReadOnlyEvents[c.Event]:
		c.PRFromFork = true
		if c.IDToken != workflow.IDTokenNone {
			c.Notes = appendNote(c.Notes, forkReadOnlyNote(c))
			c.IDToken, c.IDTokenRule = workflow.IDTokenUnknown, "FORK-002"
		}
	case fork && c.Event == "pull_request_target":
		c.PRFromFork = true
		if c.IDToken != workflow.IDTokenNone {
			c.Notes = appendNote(c.Notes, "pull request from a fork: GitHub does not change write permissions to read only "+
				"for pull_request_target, so id-token is as the workflow sets it [FORK-003]; see oidcwhy lint (LINT-004)")
		}
	case c.Event == "pull_request" && c.IDToken != workflow.IDTokenNone:
		c.Notes = appendNote(c.Notes, "applies to pull requests from branches of the same repository; "+
			"for pull requests from forks the GITHUB_TOKEN is read-only, and the docs do not say whether an OIDC token can be requested")
	}
	if c.IDToken == workflow.IDTokenNone {
		c.Notes = appendNote(c.Notes, "id-token is none: this job cannot request an OIDC token")
	}
	sort.Strings(c.Notes)
}

// forkReadOnlyNote explains FORK-002 for a context whose id-token, before the
// fork rule, was write or unknown.
func forkReadOnlyNote(c *Context) string {
	n := fmt.Sprintf("pull request from a fork: the workflow gives id-token %s [%s]; GitHub changes write permissions "+
		"to read only unless the setting \"Send write tokens to workflows from pull requests\" (private repositories only) "+
		"is selected, and an OIDC token requires id-token: write; oidcwhy does not read that setting, and the docs do not "+
		"say what a read-only id-token allows",
		c.IDToken, c.IDTokenRule)
	if c.Event != "pull_request" {
		n += "; the permissions rule does not list the pull request events it applies to, and the section of " + c.Event +
			" says the GITHUB_TOKEN has read-only permissions in pull requests from forked repositories"
	}
	return n
}

func appendNote(notes []string, n string) []string {
	if n == "" {
		return notes
	}
	for _, x := range notes {
		if x == n {
			return notes
		}
	}
	return append(notes, n)
}
