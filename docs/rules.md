# Rules and their sources

Every diagnostic or prediction rule in oidcwhy cites the documentation it comes from. If a behavior is not documented, oidcwhy does not implement it; it reports `UNKNOWN` instead.

Sources were checked on 1 Dec 2026 (America/Mexico_City). Rule IDs appear in the CLI output in square brackets.

## Attribution

Quoted wording in the Source and Doc wording columns, and the `octo-org` / `octo-repo` examples in the tests, come from [GitHub Docs, "OpenID Connect reference"](https://docs.github.com/en/actions/reference/security/oidc), licensed by GitHub under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Code samples in GitHub Docs are licensed under MIT.

Quoted wording from the other GitHub Docs pages cited below (events, workflow syntax, reusable workflows) is also from GitHub Docs under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The `audience` default is quoted from [`action.yml`](https://github.com/aws-actions/configure-aws-credentials/blob/v6.3.2/action.yml) of aws-actions/configure-aws-credentials v6.3.2 (MIT).

## `sub` format (immutable vs legacy)

Implemented in `internal/subclaim/format.go`. The checks run in this order; the first one that decides wins.

| ID | Rule | Source |
|---|---|---|
| SUB-001 | If `sub_claim_prefix` is provided and matches `repo:OWNER@ID/REPO@ID` or `repo:OWNER/REPO`, it decides the format. OWNER may contain letters, digits, `-` and `_` (no `.`); REPO may also contain `.` but cannot be `.` or `..`. It is used verbatim as the repository segment. A conflict with the dates or a name/ID mismatch is reported as a note. | GitHub REST API, `GET /repos/{owner}/{repo}/actions/oidc/customization/sub`: `sub_claim_prefix` is "The current `sub` claim prefix for this repository" ([REST reference](https://docs.github.com/en/rest/actions/oidc), [OpenAPI description](https://github.com/github/rest-api-description)). The API docs give no example value, so only those two documented shapes are recognized. |
| SUB-002 | `created_at`, `renamed_at` or `transferred_at` on or after 2026-07-17 → immutable (see SUB-006 for the window). RFC 3339 timestamps are converted to their UTC date first. | [GitHub OIDC reference, "Immutable subject claims"](https://docs.github.com/en/actions/reference/security/oidc): "repositories created after July 15, 2026 now use an immutable default subject format" and "Repository renames and transfers after July 15, 2026 also move to the immutable subject format." Also the [GitHub changelog, 23 Apr 2026](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/). |
| SUB-003 | `use_immutable_subject: true` → immutable. | REST reference: "Whether the repository has opted in to the immutable OIDC subject claim format ... If not set at the repository level, falls back to the organization-level setting." |
| SUB-004 | `created_at` on or before 2026-07-13, with no opt-in and no later rename or transfer → legacy. If rename and transfer dates are missing, the output says it assumed none. If `use_immutable_subject` is missing, the reason says the opt-in status is unknown. | OIDC reference: "Repositories created before July 15, 2026 keep the previous format unless you opt in." |
| SUB-005 | Nothing decides, or the prefix has an unrecognized shape → `UNKNOWN`. oidcwhy prints one candidate per format. | Design rule: never guess. |
| SUB-006 | A date from 2026-07-14 to 2026-07-16 (one day on each side of the cutoff, by UTC date) → `UNKNOWN`. An explicit opt-in (SUB-003) still decides. | The docs say "after July 15, 2026" without a time zone or boundary rule, so oidcwhy does not guess near the date. |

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
| IN-001 | Any command-line argument (command, flag name, flag value, file path) or file containing a compact JWS or JWE is rejected before parsing. The pattern is a base64 header starting with `ey` or `ew`, base64url or standard base64 with `=` padding, and later segments that may be empty. Files are checked again after decoding, which catches escapes such as `\u0065yJ` and YAML `!!binary`. Error messages never include arguments, file paths, or parser text that looks like a token. Nothing is written. | Project requirement (README, "Limits and non-goals"). A valid token can be replayed until it expires. |
| IN-002 | Input files are capped at 1 MiB. Parser errors are cut to their first line so they do not quote large parts of the input. | Design rule. |

## Claims per job (workflow input)

Implemented in `internal/workflow` (parsing) and `internal/claims` (prediction). One result is produced per job × trigger × environment × ref. Sources were checked on 1 Dec 2026:

- [OIDC] [GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc), claims table.
- [EVENTS] [Events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows), `GITHUB_REF` column.
- [SYNTAX] [Workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax).
- [REUSE] [Reusing workflow configurations](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations).
- [OIDC-REUSE] [Using OpenID Connect with reusable workflows](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows).
- [CAC] [`action.yml`](https://github.com/aws-actions/configure-aws-credentials/blob/v6.3.2/action.yml) of aws-actions/configure-aws-credentials v6.3.2.

### Input limits and value types

| ID | Rule | Source |
|---|---|---|
| WF-001 | A value that is not a string where GitHub expects a name or ref makes the dependent claim `UNKNOWN`. This covers `name`, `environment` (or `environment.name`), an item in `branches`/`tags`, `uses`, `permissions` / `id-token`, and the `audience` input. For example, `environment: 2024` makes `environment` and `sub` `UNKNOWN`, and `branches: [main, 2024]` makes the push `ref` `UNKNOWN` instead of dropping `2024`. | Design rule. The YAML parser has already turned `2024` into a number, and the docs do not say how GitHub converts such values back to text (`2024`, `2024.0`, `true`/`True`). Using the node's original text would be a guess, so oidcwhy reports `UNKNOWN`. |
| WF-002 | One run produces at most 10,000 job contexts. The count (triggers × refs × jobs × called jobs, summed over workflows) is computed from list lengths **before** any context is built. Every addition and multiplication is checked against the cap, so it cannot overflow. Above the cap, the command exits 2 with a generic message that does not echo the input. | Auditor F1: a 7.6 KB input produced 96 MB of output. |
| — | YAML parse errors are reported only as "invalid workflow YAML", because parser messages can quote the input. | Design rule. |

### `ref`

The `ref` claim is "the git ref that triggered the workflow run" [OIDC]. oidcwhy takes its value from the event's `GITHUB_REF` [EVENTS].

| ID | Rule | Source |
|---|---|---|
| REF-001 | `push` with literal `branches:` → `refs/heads/NAME`; with literal `tags:` → `refs/tags/NAME`. With only one kind of filter, the other kind does not trigger. | [EVENTS] push: "Updated ref". [SYNTAX]: "If you define only `tags`/`tags-ignore` or only `branches`/`branches-ignore`, the workflow won't run for events affecting the undefined Git ref." |
| REF-002 | `push` with a pattern (`* ? + [ ] !`), with `*-ignore`, or with no branch/tag filter → `UNKNOWN`. | [SYNTAX], filter patterns. Any matching ref is possible. |
| REF-003 | `pull_request` → `UNKNOWN`, because the ref is `refs/pull/NUMBER/merge` and the number is not known offline. | [EVENTS] pull_request: "PR merge branch `refs/pull/PULL_REQUEST_NUMBER/merge`". |
| REF-004 | `schedule` and `pull_request_target` → `refs/heads/DEFAULT` when `default_branch` is in repo facts; otherwise `UNKNOWN`. | [EVENTS] schedule and pull_request_target: "Default branch". |
| REF-005 | `workflow_dispatch` → `UNKNOWN`. | [EVENTS]: "Branch or tag that received dispatch". |
| REF-006 | Any other event → `UNKNOWN`. | Not modeled. |
| REF-USER | `--ref` fills in a ref only where REF-002 to REF-006 left it unknown. It never overrides a ref the workflow decides. | User input. |

### Other claims

| ID | Rule | Source |
|---|---|---|
| CLM-001 | `event_name` is the trigger. The Dependabot value `dynamic` is not modeled. | [OIDC]: "The name of the event that triggered the workflow run." |
| CLM-002 | `repository`, `repository_owner`, `repository_id` and `repository_owner_id` come from repo facts. A missing ID is `UNKNOWN`. | [OIDC] claims table. |
| CLM-003 | `environment` is the job's literal environment name. It is absent when the job references no environment, and `UNKNOWN` when the name uses an expression. | [OIDC]: "The name of the environment used by the job." [SYNTAX] `jobs.<job_id>.environment`: a name, or an object with `name`. |
| CLM-004 | `workflow` is the literal `name:`. Without `name:` it is `UNKNOWN`: the docs only say what the UI displays in that case, not what the claim holds. | [OIDC]: "The name of the workflow." [SYNTAX]: "If you omit `name`, GitHub displays the workflow file path". |
| CLM-005 | `workflow_ref` is `OWNER/REPO/.github/workflows/FILE@REF`. It is `UNKNOWN` when the ref is unknown or the file is not under `.github/workflows/`. | [OIDC] example: `octocat/hello-world/.github/workflows/my-workflow.yml@refs/heads/my_branch`. |
| AUD-001 | With an `aws-actions/configure-aws-credentials` step: `audience:` if it is literal, `UNKNOWN` if it is an expression, `sts.amazonaws.com` if it is absent. | [CAC]: `audience` default `sts.amazonaws.com`. |
| AUD-002 | Without that step → `UNKNOWN`. | The audience depends on whichever tool requests the token. |
| SFX rules | The `sub` per context uses the PR 1 predictor, with the environment and ref above. | See the tables above. |

### Reusable workflows (improvement 3)

| ID | Rule | Source |
|---|---|---|
| JWR-000 | For a job inside a called workflow, `sub`, `ref`, `workflow`, `workflow_ref`, `event_name` and `repository*` describe the caller. `job_workflow_ref` names the called workflow. The environment comes from the called job, because a calling job cannot set one. | [OIDC-REUSE]: "The `workflow`, `ref`, and other attributes describe the caller workflow, while `job_workflow_ref` refers to the called workflow." Its example token has `sub: repo:octo-org/octo-repo:environment:prod` with `job_workflow_ref: octo-org/octo-automation/...`. [REUSE] lists the keywords allowed in a calling job, and `environment` is not one of them. [EVENTS] workflow_call: payload and `GITHUB_REF` are "Same as the caller workflow". |
| JWR-001 | `uses: OWNER/REPO/PATH@NAME` → ambiguous between `OWNER/REPO/PATH@refs/tags/NAME` and `@refs/heads/NAME`. A full `refs/...` ref or an expression → `UNKNOWN`. | [REUSE]/[SYNTAX] `jobs.<job_id>.uses`: the ref "can be a SHA, a release tag, or a branch name. If a release tag and a branch have the same name, the release tag takes precedence." [OIDC-REUSE] example: `job_workflow_ref: octo-org/octo-automation/.github/workflows/oidc.yml@refs/heads/main`. |
| JWR-002 | `uses: ...@<40-hex SHA>` → `OWNER/REPO/PATH@SHA`. | [OIDC-REUSE] example: `job_workflow_ref:octo-org/octo-automation/.github/workflows/deployment.yml@ 10040c56...` (the stray space in the doc is treated as a typo). |
| JWR-003 | `uses: ./...` or `$/...` (same repository) → `UNKNOWN`. The called workflow runs "from the same commit as the caller workflow", but the docs do not show the ref part of `job_workflow_ref` for this form. | [SYNTAX] `jobs.<job_id>.uses`. |
| JWR-004 | A job that does not call a reusable workflow → `job_workflow_ref` `UNKNOWN`. The OIDC reference defines it only "For jobs using a reusable workflow". A maintainer comment in [configure-aws-credentials#1997](https://github.com/aws-actions/configure-aws-credentials/issues/1997) says it matches `workflow_ref` otherwise; that is not GitHub documentation, so it is only a note. | [OIDC]. |
| JWR-005 | Nested reusable workflows (a called job that itself has `uses:`) → `UNKNOWN`. An `id-token` that would be `write` becomes `UNKNOWN` ("at most write"), because the nested workflow can still downgrade it. | Not modeled. [REUSE]: permissions "can be only downgraded". |
| — | `job_workflow_ref` stays name-based even when the `sub` is immutable. | [OIDC-REUSE] examples are name-based. The [OIDC] reference puts owner and repository IDs only in the `sub`. |

If the called workflow is not provided (`--called USES=FILE`, or a local file among the `--workflow` inputs), the caller job gets one partial result. Its environment and `sub` are `UNKNOWN`.

### `id-token` permission

| ID | Rule | Source |
|---|---|---|
| PERM-001 | A job's `permissions` replaces the workflow-level key. | [SYNTAX] `permissions` and `jobs.<job_id>.permissions`. |
| PERM-002 | A `permissions` map without `id-token`, or `{}`, → `none`. `write-all` → `write`. `read-all` → `UNKNOWN`, because `id-token` only takes `write` or `none`. | [SYNTAX]: "If you specify the access for any of these permissions, all of those that are not specified are set to `none`." The `id-token` row reads "`id-token: write|none`". |
| PERM-003 | No `permissions` key anywhere → `UNKNOWN`. The repository or organization default is not modeled. | [SYNTAX] `permissions` modifies "the default permissions". |
| PERM-004 | Reusable workflows: the grant is the calling job's own `permissions`. Without one, the grant is `UNKNOWN`, because the called workflow then gets the default permissions. The called job or workflow can only downgrade. | [REUSE]: "If `jobs.<job_id>.permissions` is not specified in the calling job, the called workflow will have the default permissions for the `GITHUB_TOKEN`" and "can be only downgraded (not elevated) by the called workflow." |

A job whose effective `id-token` is `none` cannot request a token. The output says so.

**Workflow-level permissions in a caller (the docs disagree).** The [OIDC] reference says: "For reusable workflows outside your enterprise or organization, set the `permissions` setting for `id-token` to `write` explicitly at the caller workflow or job level." That implies the caller's workflow-level key counts. [REUSE] says: "If `jobs.<job_id>.permissions` is not specified in the calling job, the called workflow will have the default permissions for the `GITHUB_TOKEN`." That implies only the calling job's key counts. oidcwhy follows [REUSE] for the grant, which gives `UNKNOWN` rather than `write` when only the caller's workflow-level key sets `id-token`. It says so in a note. This rules out a false `write` until it can be tested against a real run.

**Pull requests from forks.** For `pull_request`, [EVENTS] says "The `GITHUB_TOKEN` has read-only permissions in pull requests from forked repositories". The docs do not say whether a fork's run can request an OIDC token at all. The predictions describe pull requests from branches of the same repository, and every `pull_request` context that does not have `id-token: none` carries a note saying so.

## Planned rules (not implemented yet)

These have sources in the research, but no code yet. Each will land with tests in a later PR.

- Trust policy keys that GitHub emits but IAM does not list as condition keys: `workflow_ref` and `repo_property_*`. Sources: the [IAM condition keys reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) (GitHub tab), the [GitHub changelog of 12 Mar 2026](https://github.blog/changelog/2026-03-12-actions-oidc-tokens-now-support-repository-custom-properties/), and [configure-aws-credentials#1997](https://github.com/aws-actions/configure-aws-credentials/issues/1997) (label `service-limitation`). What STS does at runtime with an unlisted key is **not verified**, so the rule will warn and will not claim a DENY.
- `pull_request_target` is blocked by default in public repositories from 2 Dec 2026. Private and internal repositories and GHES are not affected. Source: [GitHub changelog, 2 Nov 2026](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/).

## Release notes for later

- A binary release must ship the NOTICE file of `go.yaml.in/yaml/v4` (Apache-2.0, with MIT-licensed files ported from libyaml).
