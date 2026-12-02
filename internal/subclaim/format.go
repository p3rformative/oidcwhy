// Package subclaim predicts the `sub` claim GitHub Actions puts in an OIDC
// token for one job context. Every rule cites its source; see docs/rules.md.
package subclaim

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/p3rformative/oidcwhy/internal/input"
)

// Format is the shape of the repository segment of the default `sub`.
type Format string

const (
	// Legacy is repo:OWNER/REPO.
	Legacy Format = "legacy"
	// Immutable is repo:OWNER@OWNER-ID/REPO@REPO-ID.
	Immutable Format = "immutable"
	// Unknown means the facts do not decide the format; both are reported.
	Unknown Format = "unknown"
)

// Cutoff is the immutable-subject rollout date. Source: GitHub OIDC reference,
// "Immutable subject claims": repositories created after July 15, 2026, and
// renames and transfers after that date, use the immutable format.
// https://docs.github.com/en/actions/reference/security/oidc
var Cutoff = time.Date(2026, time.July, 15, 0, 0, 0, 0, time.UTC)

// Decision explains which format was chosen and why.
type Decision struct {
	Format Format   `json:"format"`
	Rule   string   `json:"rule"`
	Reason string   `json:"reason"`
	Notes  []string `json:"notes,omitempty"`
	// Prefix is the repository segment taken verbatim from sub_claim_prefix, if used.
	Prefix string `json:"-"`
}

var (
	immutablePrefix = regexp.MustCompile(`^repo:([^/@:]+)@([0-9]+)/([^/@:]+)@([0-9]+)$`)
	legacyPrefix    = regexp.MustCompile(`^repo:([^/@:]+)/([^/@:]+)$`)
)

// DecideFormat picks the `sub` format from repo facts, in this order:
//
//  1. SUB-001 sub_claim_prefix, when present and recognizable (REST API:
//     "The current `sub` claim prefix for this repository").
//  2. SUB-002 created_at / renamed_at / transferred_at after the cutoff.
//  3. SUB-003 use_immutable_subject = true (opt-in).
//  4. SUB-004 created before the cutoff, with no later rename or transfer known.
//  5. Otherwise Unknown.
//
// use_immutable_subject = false is never treated as proof of the legacy format:
// it is an opt-in flag, and repositories created or renamed after the cutoff
// use the immutable format without opting in.
func DecideFormat(f input.RepoFacts) Decision {
	var notes []string
	dated := dateDecision(f)

	if p := strings.TrimSuffix(strings.TrimSpace(f.SubClaimPrefix), ":"); p != "" {
		d := Decision{Rule: "SUB-001", Prefix: p}
		switch {
		case immutablePrefix.MatchString(p):
			d.Format = Immutable
			d.Reason = "sub_claim_prefix uses the immutable owner@id/repo@id form"
			m := immutablePrefix.FindStringSubmatch(p)
			notes = append(notes, prefixMismatch(f, m[1], m[3], m[2], m[4])...)
		case legacyPrefix.MatchString(p):
			d.Format = Legacy
			d.Reason = "sub_claim_prefix uses the legacy owner/repo form"
			m := legacyPrefix.FindStringSubmatch(p)
			notes = append(notes, prefixMismatch(f, m[1], m[2], "", "")...)
		default:
			d.Format = Unknown
			d.Rule = "SUB-005"
			d.Reason = "sub_claim_prefix is present but not in a form oidcwhy recognizes; not guessing"
			d.Prefix = ""
		}
		if d.Format == Immutable && f.UseImmutableSubject != nil && !*f.UseImmutableSubject {
			notes = append(notes, "use_immutable_subject is false, but that flag only records an opt-in; "+
				"the current prefix is immutable, so the repository emits the immutable format")
		}
		if d.Format != Unknown && dated.Format != Unknown && dated.Format != d.Format {
			notes = append(notes, fmt.Sprintf("dates suggest %s (%s); sub_claim_prefix wins because it reports the current prefix",
				dated.Format, dated.Reason))
		}
		d.Notes = notes
		return d
	}

	if dated.Format == Immutable {
		return dated
	}
	if f.UseImmutableSubject != nil && *f.UseImmutableSubject {
		return Decision{Format: Immutable, Rule: "SUB-003",
			Reason: "use_immutable_subject is true (repository or organization opted in)"}
	}
	if dated.Format == Legacy || dated.Rule == "SUB-006" {
		return dated
	}
	return Decision{Format: Unknown, Rule: "SUB-005",
		Reason: "no sub_claim_prefix, no dates, and no opt-in; provide sub_claim_prefix or created_at"}
}

func dateDecision(f input.RepoFacts) Decision {
	type ev struct{ name, val string }
	events := []ev{{"created_at", f.CreatedAt}, {"renamed_at", f.RenamedAt}, {"transferred_at", f.TransferredAt}}
	var onCutoff []string
	for _, e := range events {
		if e.val == "" {
			continue
		}
		t, err := input.ParseDate(e.val)
		if err != nil {
			continue
		}
		if t.After(Cutoff) {
			return Decision{Format: Immutable, Rule: "SUB-002",
				Reason: fmt.Sprintf("%s %s is after %s", e.name, t.Format("2006-01-02"), Cutoff.Format("2006-01-02"))}
		}
		if t.Equal(Cutoff) {
			onCutoff = append(onCutoff, e.name)
		}
	}
	if len(onCutoff) > 0 {
		return Decision{Format: Unknown, Rule: "SUB-006",
			Reason: fmt.Sprintf("%s falls on %s itself; the docs say \"after\" that date and do not define the boundary",
				strings.Join(onCutoff, ", "), Cutoff.Format("2006-01-02"))}
	}
	if f.CreatedAt != "" {
		d := Decision{Format: Legacy, Rule: "SUB-004",
			Reason: fmt.Sprintf("created_at %s is before %s and there is no opt-in", f.CreatedAt, Cutoff.Format("2006-01-02"))}
		if f.RenamedAt == "" && f.TransferredAt == "" {
			d.Notes = []string{"assumes no rename or transfer after " + Cutoff.Format("2006-01-02") +
				"; pass renamed_at or transferred_at if one happened"}
		}
		if f.UseImmutableSubject == nil {
			d.Notes = append(d.Notes, "use_immutable_subject not provided; an organization-level opt-in would make this immutable")
		}
		return d
	}
	return Decision{Format: Unknown}
}

func prefixMismatch(f input.RepoFacts, owner, repo, ownerID, repoID string) []string {
	var notes []string
	if !strings.EqualFold(owner, f.Owner) || !strings.EqualFold(repo, f.Repo) {
		notes = append(notes, fmt.Sprintf("sub_claim_prefix names %s/%s, but repo facts say %s/%s", owner, repo, f.Owner, f.Repo))
	}
	if ownerID != "" && f.OwnerID != 0 && ownerID != strconv.FormatInt(f.OwnerID, 10) {
		notes = append(notes, "sub_claim_prefix owner ID differs from owner_id in repo facts")
	}
	if repoID != "" && f.RepoID != 0 && repoID != strconv.FormatInt(f.RepoID, 10) {
		notes = append(notes, "sub_claim_prefix repository ID differs from repo_id in repo facts")
	}
	return notes
}
