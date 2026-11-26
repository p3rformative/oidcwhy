# oidcwhy

When a GitHub Actions job fails with `Not authorized to perform sts:AssumeRoleWithWebIdentity`, the error does not say which claim failed. oidcwhy takes the workflow and the IAM trust policy together and explains why the assume-role succeeded or was denied, job by job, with the expected claim, the actual claim, and a minimal fix.

## Status

Idea / pre-alpha. Nothing is built yet. This repository holds the product definition and the research behind it. There is no CLI, no GitHub Action, and no release.

## The problem

The message from `aws-actions/configure-aws-credentials` is a single generic denial. The real causes are many and different:

- The `sub` claim changes with context. It includes `environment:<name>` when the job uses an environment, `pull_request` on pull-request events, or `ref:refs/heads/<branch>` otherwise, and colons inside values are encoded as `%3A` ([GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)). Real cases: [configure-aws-credentials#454](https://github.com/aws-actions/configure-aws-credentials/issues/454) (19 👍, 17 comments) and [#1238](https://github.com/aws-actions/configure-aws-credentials/issues/1238) (6 comments).
- **The 2026 `sub` format change is the strongest trigger.** Since 15 Jul 2026, new repositories, and repositories that are renamed or transferred, emit `repo:owner@OWNER_ID/repo@REPO_ID:...` ([GitHub changelog, 23 Apr 2026, updated 10 Jun 2026](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)). Trust policies written for the older format fail with the same generic error. Reports: [#1888](https://github.com/aws-actions/configure-aws-credentials/issues/1888) (new repo) and [#1938](https://github.com/aws-actions/configure-aws-credentials/issues/1938) (renamed repo). The official action README now warns about this mismatch.
- Operator mistakes: `StringEquals` with a literal `*`, `ForAllValues:` on an Allow (true when the claim is missing), and case mismatches in `sub`.
- The other side of the problem is a role that **succeeds when it should not**. [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/exploring-github-to-aws-keyless-authentication-flaws/) (27 Jul 2023, updated 18 Jun 2025) collected "over 500 unique role ARNs from over 275 unique AWS accounts" in public workflows and assumed roles that did not validate `sub`. Since June 2025 AWS blocks creating that pattern, but existing roles remain.

Evidence collected from the GitHub search API and issue pages on 26 Nov 2026 (America/Mexico_City). Search `total_count` values are approximate and include noise:

| Signal | Figure | Source |
|---|---|---|
| Issues and PRs with the exact phrase `"Not authorized to perform sts:AssumeRoleWithWebIdentity"` | 1,889 | GitHub search API |
| Mentions of `AssumeRoleWithWebIdentity` in issues/PRs created since 15 Jul 2026 | 5,820 in about 4.4 months, versus 2,699 from 1 Jan to 14 Jul 2026 | GitHub search API. This coincides with the immutable-`sub` change; it does not prove that change is the cause. |
| Canonical question on OIDC and session tags | 106 👍, 48 comments | [configure-aws-credentials#419](https://github.com/aws-actions/configure-aws-credentials/issues/419) |
| Repeated generic-error threads | 22 👍 / 14 👍 / 15 👍 / 19 👍 | [#1137](https://github.com/aws-actions/configure-aws-credentials/issues/1137), [#318](https://github.com/aws-actions/configure-aws-credentials/issues/318), [#306](https://github.com/aws-actions/configure-aws-credentials/issues/306), [#454](https://github.com/aws-actions/configure-aws-credentials/issues/454) |
| Terraform support for the immutable format | 57 👍, open since 17 Jul 2026 | [terraform-provider-github#3548](https://github.com/integrations/terraform-provider-github/issues/3548) |
| The same breakage in another OIDC consumer | Nov 2026 | [vercel/vcr-action#19](https://github.com/vercel/vcr-action/issues/19) |

The historical thumbprint thread ([#357](https://github.com/aws-actions/configure-aws-credentials/issues/357), 105 👍) is no longer applicable: the action README says the thumbprint "is no longer necessary."

## What it does (MVP)

- **`oidcwhy explain`**: given one or more workflows, a trust policy (raw JSON, `aws iam get-role`, or `terraform show -json`), and repo facts (`owner`, `repo`, optional IDs, whether the repo uses the immutable `sub`), predict claims for each job × trigger × environment × ref, evaluate the statements, and return **ALLOW/DENY** with the first failing condition, expected vs actual values, and a minimal policy diff.
- **`oidcwhy explain --claims`**: diagnose a concrete failure from a decoded payload (for example from [actions-oidc-debugger](https://github.com/github/actions-oidc-debugger)) or a CloudTrail event. A signed JWT is never accepted or stored; if one is passed in, only the payload is decoded and the signature is discarded.
- Model default `sub`, immutable `sub` (`owner@id/repo@id`), custom templates (`include_claim_keys`, `context`), and `%3A` encoding. Optionally read `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` when a token is provided.
- Evaluate a documented subset of IAM condition operators (`StringEquals`, `StringLike`, their Not/IgnoreCase variants, `ForAnyValue:`, `ForAllValues:`, `Null`, Deny, multiple principals) and the GitHub condition keys AWS documents for STS.
- Joint lint of workflow + policy (missing `sub`, `repo:*`, owner wildcards, `ForAllValues:` on Allow, format mismatch against the repo, environment vs `ref` mismatches, undocumented condition keys, duplicate `jsonencode` keys in HCL when HCL is the input).
- Outputs: human-readable text, JSON, and SARIF. Exit codes: 0 OK, 1 findings, 2 input error.
- A GitHub Action for pull requests that touch `.github/workflows/**` or `*.tf`, with no AWS credentials.

## Non-goals

- Not a replacement for IAM Access Analyzer or a full IAM simulator.
- No LLM in the verdict. The same input must produce the same output.
- Does not require AWS or GitHub credentials by default (offline first; API calls are optional and read-only).
- Does not accept, log, or write a signed JWT to disk.
- The MVP is GitHub Actions → AWS only. IRSA/EKS, Terraform Cloud, GitLab, CircleCI, and other clouds are later work.
- Does not copy code from AGPL-licensed [iam-simulate](https://github.com/act-security-labs/iam-simulate) or from unlicensed tools.

## How it differs from prior art

There are already many trust-policy linters. [Checkov](https://github.com/bridgecrewio/checkov) (Apache-2.0, 9,179 ⭐, checked 26 Nov 2026) and [Prowler](https://github.com/prowler-cloud/prowler) (Apache-2.0, 15,336 ⭐) inspect the policy, not the workflow. [zizmor](https://github.com/zizmorcore/zizmor) (MIT, 7,181 ⭐) and [actionlint](https://github.com/rhysd/actionlint) (MIT, 4,440 ⭐) inspect the workflow, not the AWS trust policy. [actions-oidc-debugger](https://github.com/github/actions-oidc-debugger) prints live claims and does not compare them to a policy. Several 2026 tools lint the policy alone ([oidc-trust-lint](https://github.com/dhivagar29/oidc-trust-lint), [zarvyn-trustcheck](https://github.com/zar4t/zarvyn-trustcheck)).

The gap: predict, per job, the `sub` and other claims a workflow will produce — including the immutable format and custom templates — and return an explained ALLOW/DENY against the real trust policy, for the legitimate question "why will it not let me in?" The research did not find a tool that does that.

## Requirements

**Functional:** the explain command, the claims-override mode, the `sub` model, the IAM subset evaluator, the joint lint rules, text/JSON/SARIF output, and the GitHub Action, as listed above.

**Non-functional:**

- Offline by default; optional APIs are read-only.
- Deterministic; no LLM in the verdict.
- Privacy: never print or store a full JWT; `--redact` for sensitive claims (actor, IDs).
- Under 1 second for a repository with about 50 workflows; a single static binary.
- Every verdict cites the statement, the condition, and the claim, and links to official documentation.
- If an operator is unsupported, the result is `UNKNOWN`, never ALLOW.

## Proposed architecture and language

**Language: Go.** It ships as a static binary and as a GitHub Action. The workflow parser in [actionlint](https://github.com/rhysd/actionlint) (MIT) can be reused. Rust is an alternative; Python would overlap Checkov and Prowler.

Modules: `ingest` (workflows, policy, live claims, CloudTrail) → `claims` (predictor) → `iameval` (IAM subset) → `explain` and `lint` → `report` (text / JSON / SARIF), plus `action/`.

## Roadmap

A 3-week MVP, with a fourth week of slack:

1. Ingest workflows and policy JSON; default and immutable `sub` predictor; `StringEquals` / `StringLike` with Allow and Deny; text `explain`; golden tests from GitHub's docs.
2. Lint rules; `ForAnyValue`, `ForAllValues`, `IgnoreCase`, `Null`; GitHub condition keys; `terraform show -json`; `--claims`; JSON and SARIF.
3. GitHub Action; issue corpus as fixtures; optional STS sandbox check; README demos for #1888, #454, and a role with no `sub`.
4. Custom `include_claim_keys` templates, optional customization API, polish, v0.1.

Afterwards: HCL lint for duplicate `jsonencode` keys, CloudTrail event mode, IRSA/EKS, and other issuers.

## Risks

- A signed JWT in logs or artifacts can be replayed while it is still valid. Mitigation: accept only decoded payloads in CI, redact by default, never write tokens to disk.
- A false ALLOW would be worse than a false DENY. Mitigation: `UNKNOWN` for unsupported operators, and an explicit note that this does not replace IAM Access Analyzer.
- The Action must not request `id-token: write` or AWS credentials.
- **The largest product risk is a native fix.** AWS could return the failing condition, or GitHub could show the `sub` for a job. Checkov and Prowler could add immutable-`sub` rules quickly. The durable differentiator is per-job diagnosis against the workflow, not yet another policy lint rule.

The full source list, test plan, and limits (unverified STS/CloudTrail behavior, no Reddit data, approximate search counts) are in [docs/research.md](docs/research.md).

## Open questions

1. Should the MVP stay GitHub Actions → AWS only, or include IRSA (EKS) from the start?
2. Is Go the right language, or should it match another portfolio project?
3. Will a sandbox AWS account be available to validate the evaluator against real STS and CloudTrail?
4. May the Action call the GitHub `customization/sub` API with a read-only token, or must it stay 100% offline?
5. Is the primary positioning failure diagnosis (developer experience) or security audit? Research recommends diagnosis as the hook, with security as a second value, because the security niche is already crowded.
6. License for later code: MIT is the license of this repository; Apache-2.0 remains an option for the implementation.
7. Is `oidcwhy` the final name? No GitHub repository with that exact name was found on 26 Nov 2026. crates.io, npm, and Homebrew were not checked.

## Resumen

oidcwhy es un CLI (idea, todavía no hay código) que junta el workflow de GitHub Actions y la trust policy de AWS y explica, job por job, por qué `AssumeRoleWithWebIdentity` falla o por qué pasa cuando no debería. El disparador más fuerte es el nuevo formato inmutable del `sub` de julio de 2026. No decodifica el JWT firmado, no usa un LLM y no sustituye a IAM Access Analyzer.
