# Rules and their sources

Every diagnostic or prediction rule in oidcwhy cites the documentation it comes from. If a behavior is not documented, oidcwhy does not implement it; it reports `UNKNOWN` instead.

Sources were checked on 1 Dec 2026 (America/Mexico_City). Rule IDs appear in the CLI output in square brackets.

## `sub` format (immutable vs legacy)

Implemented in `internal/subclaim/format.go`. The checks run in this order; the first one that decides wins.

| ID | Rule | Source |
|---|---|---|
| SUB-001 | If `sub_claim_prefix` is provided and matches `repo:OWNER@ID/REPO@ID` or `repo:OWNER/REPO`, it decides the format. It is used verbatim as the repository segment. A conflict with the dates or a name/ID mismatch is reported as a note. | GitHub REST API, `GET /repos/{owner}/{repo}/actions/oidc/customization/sub`: `sub_claim_prefix` is "The current `sub` claim prefix for this repository" ([REST reference](https://docs.github.com/en/rest/actions/oidc), [OpenAPI description](https://github.com/github/rest-api-description)). The API docs give no example value, so only those two documented shapes are recognized. |
| SUB-002 | `created_at`, `renamed_at` or `transferred_at` after 2026-07-15 → immutable. RFC 3339 timestamps are compared by their UTC date. | [GitHub OIDC reference, "Immutable subject claims"](https://docs.github.com/en/actions/reference/security/oidc): "repositories created after July 15, 2026 now use an immutable default subject format" and "Repository renames and transfers after July 15, 2026 also move to the immutable subject format." Also the [GitHub changelog, 23 Apr 2026](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/). |
| SUB-003 | `use_immutable_subject: true` → immutable. | REST reference: "Whether the repository has opted in to the immutable OIDC subject claim format ... If not set at the repository level, falls back to the organization-level setting." |
| SUB-004 | `created_at` before 2026-07-15, with no opt-in and no later rename or transfer → legacy. If rename and transfer dates are missing, the output says it assumed none. | OIDC reference: "Repositories created before July 15, 2026 keep the previous format unless you opt in." |
| SUB-005 | Nothing decides, or the prefix has an unrecognized shape → `UNKNOWN`. oidcwhy prints one candidate per format. | Design rule: never guess. |
| SUB-006 | A date that falls on 2026-07-15 itself → `UNKNOWN`. | The docs say "after July 15, 2026" and do not define the boundary. |

`use_immutable_subject: false` is never treated as proof of the legacy format. The REST reference describes the flag as an opt-in, and SUB-002 applies without opting in. The RyD review of 1 Dec 2026 cites a community example (AWS Builder Center, 20 Jul 2026) of a repository with `use_immutable_subject: false` whose prefix was already immutable. That example is community material, not documentation. The rule rests on the two official sources above.

Immutable subjects are not available on GitHub Enterprise Server (OIDC reference). oidcwhy does not model GHES.

## `sub` context suffix

Implemented in `internal/subclaim/predict.go`. Source for all rows: [GitHub OIDC reference, "Example subject claims"](https://docs.github.com/en/actions/reference/security/oidc).

| ID | Rule | Doc wording |
|---|---|---|
| SFX-001 | If the job references an environment: `environment:NAME`. | "The subject claim includes the environment name when the job references an environment." |
| SFX-002 | Event `pull_request` and no environment: `pull_request`. | "includes the `pull_request` string when the workflow is triggered by a pull request event, but only if the job doesn't reference an environment." |
| SFX-003 | Otherwise: `ref:REF` (branch or tag). | "includes the branch name ... only if the job doesn't reference an environment, and if the workflow is not triggered by a pull request event" (same wording for tags). |
| SFX-004 | `pull_request_target`, `pull_request_review` and `pull_request_review_comment` without an environment → `UNKNOWN`. | The reference says "a pull request event" without listing which events count. oidcwhy does not guess. |
| SFX-005 | `:` inside a value becomes `%3A`. | "Any `:` within the metadata values will be replaced with `%3A` in the subject claim." |

Custom subject templates (`use_default: false` or `include_claim_keys`) are not modeled yet. Predictions for them are `UNKNOWN`.

## Input safety

| ID | Rule | Source |
|---|---|---|
| IN-001 | Any input (files, and flag values that could carry one) containing a compact JWT (`eyJ...`, then `.payload.`, then a signature that may be empty) is rejected before parsing. The error message does not include the input, and nothing is written. | Project requirement (README, "Limits and non-goals"). A valid token can be replayed until it expires. |
| IN-002 | Input files are capped at 1 MiB. Parser errors are cut to their first line so they do not quote large parts of the input. | Design rule. |

## Planned rules (not implemented yet)

These have sources in the research, but no code yet. Each will land with tests in a later PR.

- Trust policy keys that GitHub emits but IAM does not list as condition keys: `workflow_ref` and `repo_property_*`. Sources: the [IAM condition keys reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) (GitHub tab), the [GitHub changelog of 12 Mar 2026](https://github.blog/changelog/2026-03-12-actions-oidc-tokens-now-support-repository-custom-properties/), and [configure-aws-credentials#1997](https://github.com/aws-actions/configure-aws-credentials/issues/1997) (label `service-limitation`). What STS does at runtime with an unlisted key is **not verified**, so the rule will warn and will not claim a DENY.
- Reusable workflows: the `sub` comes from the caller, and `job_workflow_ref` names the called workflow. Source: [Using OIDC with reusable workflows](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows).
- `pull_request_target` is blocked by default in public repositories from 2 Dec 2026. Private and internal repositories and GHES are not affected. Source: [GitHub changelog, 2 Nov 2026](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/).
