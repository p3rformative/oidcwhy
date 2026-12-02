package input

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// RepoFacts are the facts about one repository that decide which `sub` format
// GitHub emits. Every field except Owner and Repo is optional; missing facts
// make the prediction less certain, never silently wrong.
//
// Field names follow the GitHub REST API where one exists:
// GET /repos/{owner}/{repo} (created_at, owner.id, id) and
// GET /repos/{owner}/{repo}/actions/oidc/customization/sub
// (use_default, include_claim_keys, use_immutable_subject, sub_claim_prefix).
type RepoFacts struct {
	Owner   string `json:"owner" yaml:"owner"`
	Repo    string `json:"repo" yaml:"repo"`
	OwnerID int64  `json:"owner_id,omitempty" yaml:"owner_id,omitempty"`
	RepoID  int64  `json:"repo_id,omitempty" yaml:"repo_id,omitempty"`

	// DefaultBranch is the branch name (not a ref), used for events whose
	// GITHUB_REF is the default branch (schedule, pull_request_target).
	DefaultBranch string `json:"default_branch,omitempty" yaml:"default_branch,omitempty"`

	// CreatedAt, RenamedAt and TransferredAt accept YYYY-MM-DD or RFC 3339.
	// GitHub has no offline source for rename/transfer dates; the user supplies them.
	CreatedAt     string `json:"created_at,omitempty" yaml:"created_at,omitempty"`
	RenamedAt     string `json:"renamed_at,omitempty" yaml:"renamed_at,omitempty"`
	TransferredAt string `json:"transferred_at,omitempty" yaml:"transferred_at,omitempty"`

	// From the customization/sub endpoint. Pointers distinguish "false" from "not provided".
	UseDefault          *bool    `json:"use_default,omitempty" yaml:"use_default,omitempty"`
	IncludeClaimKeys    []string `json:"include_claim_keys,omitempty" yaml:"include_claim_keys,omitempty"`
	UseImmutableSubject *bool    `json:"use_immutable_subject,omitempty" yaml:"use_immutable_subject,omitempty"`
	SubClaimPrefix      string   `json:"sub_claim_prefix,omitempty" yaml:"sub_claim_prefix,omitempty"`
}

var (
	ownerName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	repoName  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// LoadRepoFacts reads and validates a repo facts file (JSON or YAML).
func LoadRepoFacts(path string) (RepoFacts, error) {
	data, err := readGuarded(path)
	if err != nil {
		return RepoFacts{}, err
	}
	return ParseRepoFacts(data)
}

// ParseRepoFacts parses and validates repo facts from bytes.
func ParseRepoFacts(data []byte) (RepoFacts, error) {
	if err := RejectJWT(data); err != nil {
		return RepoFacts{}, err
	}
	var f RepoFacts
	if err := decodeStrict(data, &f); err != nil {
		return RepoFacts{}, err
	}
	return f, f.Validate()
}

// Validate checks required fields and date formats.
func (f RepoFacts) Validate() error {
	if strings.TrimSpace(f.Owner) == "" || strings.TrimSpace(f.Repo) == "" {
		return fmt.Errorf("repo facts: owner and repo are required")
	}
	// `@` cannot appear in GitHub user or repository names (GitHub OIDC reference,
	// "Immutable subject claims"); `/` and `:` would break the sub segment.
	if !ownerName.MatchString(f.Owner) {
		return fmt.Errorf("repo facts: owner must contain only letters, digits, '-' or '_'")
	}
	if !repoName.MatchString(f.Repo) || f.Repo == "." || f.Repo == ".." {
		return fmt.Errorf("repo facts: repo must contain only letters, digits, '.', '-' or '_'")
	}
	if strings.HasPrefix(f.DefaultBranch, "refs/") || strings.ContainsAny(f.DefaultBranch, " :") {
		return fmt.Errorf("repo facts: default_branch must be a bare branch name such as main")
	}
	if f.OwnerID < 0 || f.RepoID < 0 {
		return fmt.Errorf("repo facts: owner_id and repo_id must be positive")
	}
	for name, v := range map[string]string{"created_at": f.CreatedAt, "renamed_at": f.RenamedAt, "transferred_at": f.TransferredAt} {
		if v == "" {
			continue
		}
		if _, err := ParseDate(v); err != nil {
			return fmt.Errorf("repo facts: %s: %v", name, err)
		}
	}
	return nil
}

// ParseDate accepts YYYY-MM-DD or RFC 3339 and returns the calendar date in UTC.
func ParseDate(s string) (time.Time, error) {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("want YYYY-MM-DD or RFC 3339 timestamp")
	}
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC), nil
}
