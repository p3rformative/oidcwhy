# Rules and their sources

Every diagnostic or prediction rule in oidcwhy cites the documentation it comes from. If a behavior is not documented, oidcwhy does not implement it; it reports `UNKNOWN` instead.

Sources were checked on 1 Dec 2026 (America/Mexico_City). Rule IDs appear in the CLI output in square brackets.

## Attribution

Quoted wording in the Source and Doc wording columns, and the `octo-org` / `octo-repo` examples in the tests, come from [GitHub Docs, "OpenID Connect reference"](https://docs.github.com/en/actions/reference/security/oidc), licensed by GitHub under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Code samples in GitHub Docs are licensed under MIT.

Quoted wording from the other GitHub Docs pages cited below (events, workflow syntax, reusable workflows) is also from GitHub Docs under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The `audience` default is quoted from [`action.yml`](https://github.com/aws-actions/configure-aws-credentials/blob/v6.3.2/action.yml) of aws-actions/configure-aws-credentials v6.3.2 (MIT).

Short quotations of AWS documentation wording in this file come from the AWS IAM User Guide pages listed under "Trust policy evaluation (IAM subset)" (https://docs.aws.amazon.com), published by Amazon Web Services, Inc. Per the [AWS Site Terms](https://aws.amazon.com/terms/), documentation hosted on docs.aws.amazon.com is licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); code samples in that documentation are licensed under MIT-0. These quotations are brief excerpts, cited with their source, and are not an adaptation of the AWS documentation. The quotations remain under CC BY-SA 4.0. They do not change the MIT license of the oidcwhy source code.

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
| IN-001 | Any command-line argument (command, flag name, flag value, file path) or file containing a compact JWS or JWE is rejected before parsing. The pattern: a header starting with `ey` or `ew` (base64 of `{`), at least 10 characters in one alphabet, base64url or standard base64, with optional `=` padding; then either a JWS payload that starts with `ey` or `ew` (a JWT claims set is a JSON object) or is empty, followed by a signature that may be empty, or four more JWE segments that may be empty. Later segments accept both alphabets. Requiring a JSON-shaped payload keeps paths such as `example-org/new-service/.github/workflows/deploy.yml` from matching (`ew-service/` + `.github/workflows/deploy` + `.yml`). Files are checked again after decoding, which catches escapes such as `\u0065yJ` and YAML `!!binary`. Error messages never include arguments, file paths, or parser text that looks like a token. Nothing is written. | Project requirement (README, "Limits and non-goals"). A valid token can be replayed until it expires. [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) section 2: a JWT Claims Set is "A JSON object that contains the claims conveyed by the JWT." [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516) section 9: "JWEs have five segments separated by four period ('.') characters." |
| IN-002 | Input files are capped at 1 MiB. Parser errors are cut to their first line so they do not quote large parts of the input. | Design rule. |
| IN-003 | A JSON input (repo facts, decoded claims, trust policy) with the same object key twice at any depth is an input error (exit 2). | [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) section 4: "When the names within an object are not unique, the behavior of software that receives such an object is unpredictable." Which value IAM or a JSON tool keeps is not documented, so oidcwhy does not pick one. |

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
| WF-001 | A value that is not a string where GitHub expects a name or ref makes the dependent claim `UNKNOWN`. This covers `name`, `environment` (or `environment.name`), an item in `branches`/`tags`, `uses`, `permissions` / `id-token`, and the `audience` input. A `name`, `environment` or `uses` key that is present but null or empty, and an `environment` mapping without a string `name` (for example `environment: {x: 1}`), are `UNKNOWN` too: only a missing `environment` key means "no environment". For example, `environment: 2024` makes `environment` and `sub` `UNKNOWN`, and `branches: [main, 2024]` makes the push `ref` `UNKNOWN` instead of dropping `2024`. | Design rule. The YAML parser has already turned `2024` into a number, and the docs do not say how GitHub converts such values back to text (`2024`, `2024.0`, `true`/`True`). Using the node's original text would be a guess, so oidcwhy reports `UNKNOWN`. |
| WF-002 | One run produces at most 10,000 job contexts. The count (triggers × refs × jobs × called jobs, summed over workflows) is computed from list lengths **before** any context is built. Every addition and multiplication is checked against the cap, so it cannot overflow. Above the cap, `claims` and `explain` exit 2 with a generic message that does not echo the input. | Auditor F1: a 7.6 KB input produced 96 MB of output. |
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

## Trust policy evaluation (IAM subset)

Implemented in `internal/iam` (policy parsing and evaluation) and `internal/explain` (mapping claims to condition keys). `oidcwhy explain` evaluates only the subset of IAM that GitHub Actions trust policies use. Anything outside it is `UNKNOWN`, and `UNKNOWN` never becomes ALLOW. Sources were checked on 1 Dec 2026; every URL below returned HTTP 200 on that date:

- [IAM-COND] [IAM JSON policy elements: Condition](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html).
- [IAM-OPS] [IAM JSON policy elements: Condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html).
- [IAM-MULTI] [Conditions with multiple context keys or values](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html).
- [IAM-SET] [Single-valued vs. multivalued context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html).
- [IAM-KEYS] [Available keys for AWS OIDC federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif), Default and GitHub tabs.
- [IAM-GH] [Configuring a role for GitHub OIDC identity provider](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html#idp_oidc_Create_GitHub).
- [IAM-EVAL] [Policy evaluation logic: explicit and implicit denies](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
- [IAM-OIDCIDP] [Create an OpenID Connect (OIDC) identity provider in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html).
- [IAM-SID] [Sid](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_sid.html), [IAM-VARS] [Variables and tags](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html).
- [IAM-EFFECT] [Effect](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_effect.html), [IAM-PRINCIPAL] [Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html), [IAM-ACTION] [Action](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html), [IAM-VERSION] [Version](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_version.html).

oidcwhy does not copy or consult code from any IAM simulator; the rules below come from these pages only.

### Policy document

| ID | Rule | Source |
|---|---|---|
| POL-001 | The policy is a JSON object with `Statement` (an object or a list of objects) and optionally `Version` and `Id`. The output of `aws iam get-role` (`{"Role": {"Arn": "...", "AssumeRolePolicyDocument": {...}}}`) is unwrapped, and `Role.Arn` is kept for POL-007. Anything else is an input error (exit 2). This includes a duplicate key (IN-003), YAML, an `AssumeRolePolicyDocument` that is a string (for example URL-encoded JSON) instead of an object, a `Role.Arn` that is not an IAM role ARN, or more than 500 statements. | [IAM-VERSION], [IAM-COND]. Duplicate keys: IN-003. The 500-statement limit is a design limit. |
| POL-002 | `Effect` must be exactly `Allow` or `Deny`. Any other value (for example `allow`) makes the statement `UNKNOWN`, and it can block both ALLOW and DENY. | [IAM-EFFECT]: "The `Effect` value is case sensitive." |
| POL-003 | The principal matches when `Principal.Federated` (a string or a list) contains `arn:PARTITION:iam::ACCOUNT:oidc-provider/token.actions.githubusercontent.com` in the role's account (POL-007). `Principal: "*"` and a `"*"` under any principal type (`{"AWS": "*"}`, `{"Federated": "*"}`, ...) are `UNKNOWN`, in an `Allow` and in a `Deny`. So are a missing `Principal`, the bare host without an ARN, a provider with a custom issuer path (`.../token.actions.githubusercontent.com/SLUG`), and non-string values. Other principals (`AWS` accounts or ARNs, `Service`, `CanonicalUser`, other OIDC providers) do not make an `Allow` apply. In a `Deny` they are `UNKNOWN`: oidcwhy does not model which principals cover a web identity session, so it cannot rule such a `Deny` out. | [IAM-PRINCIPAL]: "For anonymous users, the following elements are equivalent: `"Principal": "*"` `"Principal" : { "AWS" : "*" }`", and "You cannot use a wildcard to match part of a principal name or ARN." OIDC federated principals: [IAM-PRINCIPAL], [IAM-GH]. What `{"Federated": "*"}` covers is not documented: design rule. Treating unmodeled principals in a `Deny` as `UNKNOWN` is a design rule (UNKNOWN before ALLOW). |
| POL-004 | `Action` (a string or a list) matches `sts:AssumeRoleWithWebIdentity` case-insensitively, with `*` and `?` wildcards. A missing `Action`, or one with non-string values, is `UNKNOWN`. | [IAM-ACTION]: "The prefix and the action name are case insensitive", and wildcards. |
| POL-005 | Any other statement element makes the statement `UNKNOWN` unless another element already rules it out. This includes `NotPrincipal`, `NotAction`, `Resource`, `NotResource`, a `Condition` that is not an object of operators, and unknown element names. | Design rule: not modeled. |
| POL-007 | The account and partition of the provider ARN are compared with the role's ARN, taken from `Role.Arn` in get-role output or from `--role-arn`. If they match, the principal matches. If they differ, the principal is `UNKNOWN` and names both accounts. Without a role ARN the principal is `UNKNOWN`, with a reason that asks for get-role output or `--role-arn`. `--role-arn` must be an IAM role ARN (`arn:PARTITION:iam::ACCOUNT:role/NAME`), and if the policy file carries a different `Role.Arn` it is an input error (exit 2). | [IAM-OIDCIDP]: "OIDC IdPs used in a role trust policy must be in the same account as the role that trusts it." The docs do not say what STS does when the accounts differ (whether IAM refuses the policy, or the request is denied), so a mismatch is `UNKNOWN`, not DENY. |
| POL-008 | `Version` must be `2012-10-17` or `2008-10-17`, or absent. Any other value, including a non-string, is an input error (exit 2). | [IAM-VERSION]: "IAM supports the following Version element values:" `2012-10-17` and `2008-10-17`. Absent `Version`: [IAM-VARS], "If you don't include the Version element and set it to an appropriate version date, variables like ${aws:username} are treated as literal strings in the policy" (COND-008). |
| POL-009 | Two statements with the same `Sid` are an input error (exit 2). | [IAM-SID]: "In IAM, the Sid value must be unique within a JSON policy." |
| POL-006 | Note only. An `Allow` for the GitHub provider without a `token.actions.githubusercontent.com:sub` condition is reported, because IAM rejects creating or updating such a policy. | [IAM-GH]: IAM checks that the `sub` condition key "is present and that its value is not solely a wildcard character". |

### Conditions

| ID | Rule | Source |
|---|---|---|
| COND-001 | Multiple operators are combined with AND, and so are multiple keys under one operator. Multiple values for one key are combined with OR, or with NOR for negated operators. | [IAM-MULTI]. |
| COND-002 | Supported string operators: `StringEquals` (case sensitive), `StringNotEquals`, `StringEqualsIgnoreCase`, `StringNotEqualsIgnoreCase`. Operator names must match exactly. Case-insensitive comparison is done only for ASCII text; non-ASCII text is `UNKNOWN`. | [IAM-OPS], string condition operators. Case folding of non-ASCII text is not documented. |
| COND-003 | `StringLike` / `StringNotLike` match the whole value, where `*` matches any sequence and `?` matches one character. Without a wildcard the match is exact. | [IAM-OPS]: "You must specify wildcards to achieve partial string matches." |
| COND-004 | A key that is not in the request makes a positive operator false and a negated operator true. | [IAM-OPS]: "If the key that you specify in a policy condition is not present in the request context, the values do not match and the condition is false", and the negated case. |
| COND-005 | `...IfExists` is true when the key is not in the request; otherwise the base operator decides. `IfExists` combined with a set operator, and `NullIfExists`, are `UNKNOWN`. | [IAM-OPS], `...IfExists` condition operators. The combinations are not documented. |
| COND-006 | `Null` with `"true"` is true when the key is not in the request, and with `"false"` when it is. Any other value is `UNKNOWN`. | [IAM-OPS], "Condition operator to check existence of condition keys". |
| COND-007 | `ForAllValues` is true and `ForAnyValue` is false when the key is not in the request. On `amr`, which AWS documents as multivalued, they apply to each value. On a present single-valued key they are `UNKNOWN`, and so is a multivalued key without a set operator. | [IAM-SET]: ForAllValues "also returns true if there are no context keys in the request"; ForAnyValue returns false "if the key does not exist"; "Do not use a condition set operator with a single-valued context key"; "Multivalued context keys require a condition set operator." [IAM-KEYS]: `amr` "is multivalued". |
| COND-008 | With `"Version": "2012-10-17"`, a value containing `${` is a policy variable and is `UNKNOWN`. With `2008-10-17` or no `Version`, it is compared literally. | [IAM-VERSION]: with 2008-10-17, variables "are instead treated as literal strings". |
| COND-009 | A condition value that is not a string or list of strings, or an empty value list, is `UNKNOWN`. When the same key is written more than once with different case under one operator, every spelling is `UNKNOWN`, whatever their order, so neither spelling can decide a `Deny` or an `Allow`. | Design rule: not documented. Key names are case-insensitive (KEY-001), but which spelling IAM uses is not documented. |
| COND-010 | Every other operator (Numeric, Date, Bool, Binary, IP address, ARN, misspelled names) is `UNKNOWN`. | [IAM-KEYS]: each GitHub key "Works with string operators." |

### Condition keys

| ID | Rule | Source |
|---|---|---|
| KEY-001 | Condition key names are compared case-insensitively. | [IAM-COND]: "Context key names are not case-sensitive." |
| KEY-002 | Supported keys are `token.actions.githubusercontent.com:` followed by one of the claims AWS lists. From the Default tab: `amr`, `aud`, `email`, `oaud`, `sub`. From the GitHub tab: `actor`, `actor_id`, `job_workflow_ref`, `repository`, `repository_id`, `repository_owner_id`, `workflow`, `ref`, `environment`, `enterprise_id`. The `aud` key maps to the `azp` claim when the token has one, otherwise to `aud`. `oaud` maps to `aud`. | [IAM-KEYS]. |
| KEY-003 | Any other key is `UNKNOWN`: `aws:*` and `sts:*` keys, other providers, and GitHub claims AWS does not list (`workflow_ref`, `event_name`, `repository_owner`, `repo_property_*`, ...). What STS does with an unlisted GitHub claim is not documented, so oidcwhy reports neither ALLOW nor DENY because of it. | [IAM-KEYS], GitHub tab. See also the planned lint rule below. |
| KEY-004 | With `--workflow`, the key values come from the predicted claims. A claim that is absent (for example `environment` for a job without an environment) means the key is not in the request. An `UNKNOWN` claim gives an `UNKNOWN` condition. An ambiguous claim (for example `job_workflow_ref`, tag or branch) is evaluated for every candidate: the condition is known only if all candidates agree. `actor`, `actor_id`, `enterprise_id`, `amr` and `email` are not predicted from workflow files and are `UNKNOWN`. GitHub's claims list has no `azp`, so the `aud` key uses the `aud` claim. | [IAM-KEYS], [OIDC] claims table. The AWS GitHub tab notes that a policy with the `environment` key needs an environment in the workflow. |
| KEY-005 | With `--claims`, the key values come from the decoded claims. A missing claim means the key is not in the request. A non-string value for a single-valued key is `UNKNOWN`; a list `aud` is `UNKNOWN`, because how STS maps several audiences is not documented. `amr` must be a list of strings. A claims file in JSON with a duplicate key is an input error (IN-003). | [IAM-KEYS]. |

### Verdict

| ID | Rule | Source |
|---|---|---|
| EVAL-001 | A `Deny` statement that applies gives DENY (explicit deny), whatever the `Allow` statements say. | [IAM-EVAL]: "An explicit deny overrides an explicit allow." |
| EVAL-002 | If no `Allow` statement applies, or none could, the result is DENY (implicit deny). Role trust policies must allow the principal explicitly. | [IAM-EVAL]: requests are "implicitly denied" by default; "IAM role trust policies ... must explicitly allow access for principals". |
| EVAL-003 | Three-valued logic: an element that is `UNKNOWN` makes its statement `UNKNOWN` unless another element is false. The result is UNKNOWN when an `Allow` might apply but none surely does, or when a `Deny` might apply and an `Allow` could. UNKNOWN never becomes ALLOW. | Design rule (the project's hard rule). A randomized test checks that every ALLOW or DENY reached with unknown claims holds for all concrete values. A second randomized test compares every ALLOW or DENY with an independent oracle written from the rules above (regular-expression globs, two-valued logic, concrete values only). |
| EVAL-004 | ALLOW: at least one `Allow` statement applies and no `Deny` can apply. | [IAM-EVAL]. |

### `explain`

| ID | Rule | Source |
|---|---|---|
| EXP-001 | Jobs with `id-token: none` are skipped, because they cannot request a token. So are jobs without an `aws-actions/configure-aws-credentials` step that do not call a reusable workflow. Skipped contexts are listed and are not findings. | [OIDC] (permissions), [CAC]. |
| EXP-002 | The verdict covers the trust policy only. The OIDC provider's existence and audience (client ID) list, SCPs, RCPs and session policies are not checked. The provider's account is checked against the role's ARN (POL-007). | Scope. [IAM-EVAL] lists the other policy types. |
| EXP-003 | Three limits, each checked before any evaluation or printing with overflow-safe arithmetic; above any of them the command exits 2 with a generic message that quotes no input. (1) Work: evaluated contexts × policy weight (statements, actions, conditions and values) must stay at or below 100,000 (`explain.MaxWork`). (2) Comparison cost: the sum over evaluated contexts, or over the one `--claims` request, of `iam.Policy.Cost` must stay at or below 50,000,000 steps (`explain.MaxCompareSteps`). For each condition, the cost is (Σ over policy values of (length + 1) + 1) × (1 + Σ over claim values of (length + 1)), plus the same for each action against `sts:AssumeRoleWithWebIdentity`. This bounds `*`/`?` matching, which is at most length × length per pair. It is computed in `explain.Contexts` and `explain.Claims` from lengths only and saturates at the limit. (3) Output: the report of `claims` and `explain` is built in memory and printed only if it is at most 16 MiB (`cli.MaxOutputBytes`); otherwise nothing is printed. A policy value or claim value longer than 2,048 characters is `UNKNOWN`. | Design limits, like WF-002. Tests check that rejecting an over-budget input takes under 0.5 s and 16 MiB, and that the costliest input under the budget evaluates in under 2 s. |
| EXP-004 | Hint only. When a `sub` condition fails but would match if the policy and the claim used the same `sub` format (legacy vs immutable), the output says so. | SUB rules above. |

Exit codes: 0 if every checked context is ALLOW, 1 if any is DENY or UNKNOWN, 2 for an input error.

## Planned rules (not implemented yet)

These have sources in the research, but no code yet. Each will land with tests in a later PR.

- Trust policy keys that GitHub emits but IAM does not list as condition keys: `workflow_ref` and `repo_property_*`. Sources: the [IAM condition keys reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) (GitHub tab), the [GitHub changelog of 12 Mar 2026](https://github.blog/changelog/2026-03-12-actions-oidc-tokens-now-support-repository-custom-properties/), and [configure-aws-credentials#1997](https://github.com/aws-actions/configure-aws-credentials/issues/1997) (label `service-limitation`). What STS does at runtime with an unlisted key is **not verified**, so the rule will warn and will not claim a DENY. Until then, `explain` reports such conditions as `UNKNOWN` (KEY-003).
- `pull_request_target` is blocked by default in public repositories from 2 Dec 2026. Private and internal repositories and GHES are not affected. Source: [GitHub changelog, 2 Nov 2026](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/).

## Release notes for later

- A binary release must ship the NOTICE file of `go.yaml.in/yaml/v4` (Apache-2.0, with MIT-licensed files ported from libyaml).
