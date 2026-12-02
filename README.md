# oidcwhy

**Which claim fails, and why.**

Your GitHub Actions job stops with `Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity`, and nothing says which claim the AWS trust policy rejected. Today oidcwhy predicts the `sub` claim for one job context. Reading the workflow and the trust policy together, job by job, is planned.

![status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-orange) ![license: MIT](https://img.shields.io/badge/license-MIT-blue)

## Status

**Pre-alpha. Not usable yet.** There is no release, no installer, and no GitHub Action.

What exists today:

- `oidcwhy sub` predicts the default `sub` claim for one job context. It covers both the legacy and the immutable format, as well as `%3A` encoding.
- Offline loaders for repo facts and decoded claims (JSON or YAML) that reject any JWT.
- Tests built on synthetic fixtures and on the examples in GitHub's documentation.

Attribution for quoted GitHub Docs wording and examples: see [docs/rules.md](docs/rules.md#attribution).

`oidcwhy explain`, the IAM evaluator, lint rules, JSON and SARIF reports for `explain`, and the GitHub Action are planned. Everything below labeled *planned* does not run yet.

## The problem

`aws-actions/configure-aws-credentials` reports every trust-policy mismatch with the same generic denial. The `sub` claim GitHub sends depends on the job context, so a policy that works for one job silently fails for another ([GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)):

- `repo:OWNER/REPO:environment:NAME` when the job references an environment. See [configure-aws-credentials#454](https://github.com/aws-actions/configure-aws-credentials/issues/454).
- `repo:OWNER/REPO:pull_request` on `pull_request` events without an environment.
- `repo:OWNER/REPO:ref:refs/heads/BRANCH` (or `refs/tags/TAG`) otherwise.
- Any `:` inside a value is encoded as `%3A`.

**The immutable `sub` format.** Repositories created after 15 Jul 2026, and repositories renamed or transferred after that date, emit `repo:OWNER@OWNER-ID/REPO@REPO-ID:...` instead of `repo:OWNER/REPO:...` ([GitHub changelog](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)). A trust policy written for the old format fails with the same generic error. See [configure-aws-credentials#1888](https://github.com/aws-actions/configure-aws-credentials/issues/1888) (new repository) and [#1938](https://github.com/aws-actions/configure-aws-credentials/issues/1938) (renamed repository).

The `use_immutable_subject` flag in GitHub's API only records an opt-in. A new repository can show `false` and still emit the immutable format. oidcwhy decides the format from `sub_claim_prefix` or from the creation, rename, or transfer date ([rules SUB-001 to SUB-006](docs/rules.md)).

## Example output (planned)

> **Planned output.** `oidcwhy explain` is not implemented. This mock-up shows the intended shape, with synthetic names and IDs. It will be replaced with real output once the command exists.

```text
$ oidcwhy explain --workflow .github/workflows/deploy.yml --policy trust-policy.json --repo-facts repo.yaml

job deploy  (push, ref refs/heads/main)                              DENY
  statement  AllowDeploy (Allow)
  condition  StringEquals token.actions.githubusercontent.com:sub
  expected   repo:example-org/new-service:ref:refs/heads/main
  actual     repo:example-org@1001/new-service@3003:ref:refs/heads/main
  why        new-service was created on 2026-08-03, after 2026-07-15, so GitHub
             emits the immutable sub [SUB-002]
  fix        - "repo:example-org/new-service:ref:refs/heads/main"
             + "repo:example-org@1001/new-service@3003:ref:refs/heads/main"
```

## How it will work

```text
workflow(s) + trust policy + repo facts
        │
        ▼
claim prediction per job × trigger × environment × ref   (sub, aud, job_workflow_ref, ...)
        │
        ▼
evaluator for a documented subset of IAM conditions      (UNKNOWN when unsupported, never ALLOW)
        │
        ▼
report: text, JSON, or SARIF
```

- **Offline.** oidcwhy makes no network calls and does not need AWS or GitHub credentials. Today the only command-line inputs are a local repo-facts file (JSON or YAML) and flags. A library loader for decoded claims exists; workflow and trust-policy inputs are planned.
- **Deterministic.** There is no LLM in the verdict. The same input always gives the same output.
- **Sourced.** Every rule cites GitHub or AWS documentation in [docs/rules.md](docs/rules.md).

Only the first stage, the `sub` predictor, exists today.

## Installation

Not available yet. A static binary and a GitHub Action are planned for v0.1.

Contributors can build from source with Go 1.25 or newer:

```powershell
git clone https://github.com/p3rformative/oidcwhy.git
cd oidcwhy
go test ./...
go build -o oidcwhy.exe ./cmd/oidcwhy
```

## Usage

### Planned: `oidcwhy explain`

```powershell
# Predict claims for every job and explain ALLOW / DENY against the trust policy.
.\oidcwhy.exe explain --workflow .github\workflows\deploy.yml --policy trust-policy.json --repo-facts repo.yaml

# Diagnose one real failure from decoded claims (JSON or YAML), not from a token.
.\oidcwhy.exe explain --claims claims.json --policy trust-policy.json

# Machine-readable output.
.\oidcwhy.exe explain --workflow .github\workflows\deploy.yml --policy trust-policy.json --repo-facts repo.yaml --format sarif
```

The planned exit codes are 0 for OK, 1 for findings, and 2 for an input error.

### Works today: `oidcwhy sub`

Describe the repository in a facts file. Every field except `owner` and `repo` is optional. Missing facts make the result `UNKNOWN`, never a guess.

```powershell
@'
owner: example-org
repo: new-service
owner_id: 1001
repo_id: 3003
created_at: "2026-08-03T17:04:00Z"
'@ | Set-Content repo.yaml

.\oidcwhy.exe sub --repo-facts repo.yaml --event push --ref refs/heads/main
```

Real output from the current build:

```text
repo:     example-org/new-service
context:  event=push ref=refs/heads/main
format:   immutable [SUB-002] created_at 2026-08-03 is after 2026-07-15
sub:      repo:example-org@1001/new-service@3003:ref:refs/heads/main
```

Add `--environment NAME` for jobs that use an environment, or `--format json` to get JSON. If you choose to, you can build the facts file from the GitHub API with your own read-only `gh` session. oidcwhy itself makes no network calls.

```powershell
$r = gh api repos/example-org/new-service | ConvertFrom-Json
$s = gh api repos/example-org/new-service/actions/oidc/customization/sub | ConvertFrom-Json
[ordered]@{
  owner = $r.owner.login; repo = $r.name; owner_id = $r.owner.id; repo_id = $r.id
  created_at = $r.created_at; use_default = $s.use_default
  include_claim_keys = $s.include_claim_keys
  use_immutable_subject = $s.use_immutable_subject; sub_claim_prefix = $s.sub_claim_prefix
} | ConvertTo-Json | Set-Content repo.json
```

The API has no rename or transfer date. If the repository was renamed or transferred, add `renamed_at` or `transferred_at` yourself.

## Limits and non-goals

- **Not a replacement for IAM Access Analyzer** or a full IAM simulator. The IAM evaluator is not implemented yet. When it lands, an unsupported operator or key will be `UNKNOWN`, never ALLOW.
- **No LLM** anywhere in the verdict.
- **No signed JWTs.** oidcwhy does not accept, verify, or decode compact JWTs. If a file or flag value looks like a JWT, it is rejected with a clear error and is not printed, logged, or written. A valid token can be replayed until it expires. Decoded claims in JSON or YAML can be loaded by the library; workflow and trust-policy inputs are planned.
- **GitHub Actions → AWS only.** IRSA/EKS, other CI providers, and other clouds are out of scope for the MVP.
- **Not in the MVP:** CloudTrail events, session tags, forks, and resource control policies.
- **GitHub Enterprise Server:** immutable subjects and the `pull_request_target` default block do not apply to GHES, and oidcwhy does not model GHES.
- oidcwhy does not copy or depend on code from AGPL-licensed [iam-simulate](https://github.com/act-security-labs/iam-simulate).

## Prior art

Checked on 1 Dec 2026.

- [Checkov](https://github.com/bridgecrewio/checkov) and [Prowler](https://github.com/prowler-cloud/prowler) lint the trust policy, not the workflow. Checkov's immutable-subject support, [PR #7610](https://github.com/bridgecrewio/checkov/pull/7610), is still open and not merged.
- [zizmor](https://github.com/zizmorcore/zizmor) and [actionlint](https://github.com/rhysd/actionlint) lint the workflow, not the AWS trust policy.
- [github/actions-oidc-debugger](https://github.com/github/actions-oidc-debugger) printed live claims without comparing them to a policy. The repository is now archived.
- [oidc-trust-lint](https://github.com/dhivagar29/oidc-trust-lint) and [zarvyn-trustcheck](https://github.com/zar4t/zarvyn-trustcheck) lint the policy alone. [janus-gate](https://github.com/harshit3355/janus-gate) enumerates the identities a policy admits, without reading workflows.

The gap oidcwhy targets: predict the claims each job will actually send, including the immutable format, and explain ALLOW or DENY against the real trust policy.

## Research

The research behind this project is in [docs/research.md](docs/research.md): sources, the test plan, the roadmap, and the open questions. The rules and their sources are in [docs/rules.md](docs/rules.md).

## License

[MIT](LICENSE).

---

oidcwhy is an independent project. It is not affiliated with, endorsed by, or sponsored by GitHub, Inc., Amazon Web Services, Inc., or the OpenID Foundation. GitHub, AWS, Amazon, and OpenID Connect are trademarks of their respective owners.
