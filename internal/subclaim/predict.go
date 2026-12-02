package subclaim

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/input"
)

// Context is one job execution context.
type Context struct {
	Event       string `json:"event"`
	Ref         string `json:"ref,omitempty"`
	Environment string `json:"environment,omitempty"`
}

// Status of a prediction.
type Status string

const (
	// Predicted means exactly one sub value.
	Predicted Status = "predicted"
	// Ambiguous means the format is unknown; one candidate per format.
	Ambiguous Status = "ambiguous"
	// Unsupported means oidcwhy will not guess (custom template, undocumented event form).
	Unsupported Status = "unsupported"
)

// Prediction is the result for one context.
type Prediction struct {
	Status     Status   `json:"status"`
	Candidates []string `json:"candidates,omitempty"`
	Decision   Decision `json:"format_decision"`
	SuffixRule string   `json:"suffix_rule,omitempty"`
	Notes      []string `json:"notes,omitempty"`
}

// undocumentedPREvents are pull-request-family events for which the GitHub
// OIDC reference does not say whether the sub uses the `pull_request` or the
// `ref:` form. oidcwhy reports them as unsupported instead of guessing.
var undocumentedPREvents = map[string]bool{
	"pull_request_target":         true,
	"pull_request_review":         true,
	"pull_request_review_comment": true,
}

// Predict returns the default `sub` claim for one context.
func Predict(f input.RepoFacts, c Context) (Prediction, error) {
	if err := f.Validate(); err != nil {
		return Prediction{}, err
	}
	if strings.TrimSpace(c.Event) == "" {
		return Prediction{}, errors.New("event is required (for example push, pull_request, workflow_dispatch)")
	}
	d := DecideFormat(f)
	p := Prediction{Decision: d}

	if (f.UseDefault != nil && !*f.UseDefault) || len(f.IncludeClaimKeys) > 0 {
		p.Status = Unsupported
		p.Notes = append(p.Notes, "custom sub template (use_default=false or include_claim_keys) is not modeled yet; "+
			"result is UNKNOWN, never a guess")
		return p, nil
	}

	suffix, rule, err := suffixFor(c)
	if err != nil {
		return Prediction{}, err
	}
	p.SuffixRule = rule
	if suffix == "" {
		p.Status = Unsupported
		p.Notes = append(p.Notes, fmt.Sprintf("the GitHub OIDC reference does not document the sub form for event %q without an environment", c.Event))
		return p, nil
	}

	switch d.Format {
	case Legacy, Immutable:
		p.Status = Predicted
		seg, note := repoSegment(f, d.Format, d.Prefix)
		if note != "" {
			p.Notes = append(p.Notes, note)
		}
		p.Candidates = []string{seg + ":" + suffix}
	default:
		p.Status = Ambiguous
		legacy, _ := repoSegment(f, Legacy, "")
		immutable, note := repoSegment(f, Immutable, "")
		if note != "" {
			p.Notes = append(p.Notes, note)
		}
		p.Candidates = []string{legacy + ":" + suffix, immutable + ":" + suffix}
	}
	return p, nil
}

// suffixFor builds the context part of the default sub. Source: GitHub OIDC
// reference, "Example subject claims".
func suffixFor(c Context) (suffix, rule string, err error) {
	if c.Environment != "" {
		// SFX-001: environment wins whenever the job references one.
		return "environment:" + escape(c.Environment), "SFX-001", nil
	}
	if c.Event == "pull_request" {
		// SFX-002: pull_request event, no environment.
		return "pull_request", "SFX-002", nil
	}
	if undocumentedPREvents[c.Event] {
		return "", "SFX-004", nil
	}
	// SFX-003: otherwise the ref (branch or tag).
	if c.Ref == "" {
		return "", "", fmt.Errorf("event %q needs a ref (for example refs/heads/main or refs/tags/v1.0.0)", c.Event)
	}
	if !strings.HasPrefix(c.Ref, "refs/") {
		return "", "", fmt.Errorf("ref must be a full git ref starting with refs/ (got a short name)")
	}
	return "ref:" + escape(c.Ref), "SFX-003", nil
}

// escape applies SFX-005: any ':' inside a metadata value becomes %3A.
func escape(v string) string { return strings.ReplaceAll(v, ":", "%3A") }

func repoSegment(f input.RepoFacts, format Format, prefix string) (string, string) {
	if prefix != "" {
		return prefix, ""
	}
	if format == Legacy {
		return "repo:" + f.Owner + "/" + f.Repo, ""
	}
	oid, rid := "OWNER-ID", "REPO-ID"
	var missing []string
	if f.OwnerID != 0 {
		oid = strconv.FormatInt(f.OwnerID, 10)
	} else {
		missing = append(missing, "owner_id")
	}
	if f.RepoID != 0 {
		rid = strconv.FormatInt(f.RepoID, 10)
	} else {
		missing = append(missing, "repo_id")
	}
	note := ""
	if len(missing) > 0 {
		note = "immutable sub uses placeholders; provide " + strings.Join(missing, " and ") + " for the exact value"
	}
	return "repo:" + f.Owner + "@" + oid + "/" + f.Repo + "@" + rid, note
}
