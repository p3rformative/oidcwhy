# oidcwhy

**Which claim fails, and why.**

Your GitHub Actions job stops with `Could not assume role with OIDC: Not authorized to perform sts:AssumeRoleWithWebIdentity`, and nothing says which claim the AWS trust policy rejected. Today oidcwhy reads workflows, predicts a documented subset of each job's OIDC claims, and checks them against the trust policy with a documented subset of IAM.

![status: alpha](https://img.shields.io/badge/status-alpha-yellow) ![license: MIT](https://img.shields.io/badge/license-MIT-blue)

![oidcwhy explain naming the claim that fails: the policy uses the legacy sub format and the claim uses the immutable one](docs/demo/demo.gif)

That run is the one under [Example output](#example-output): a repository created on 2026-08-03, so GitHub sends the immutable `sub`, against a trust policy written in the legacy format. The same recording is in [docs/demo/demo.cast](docs/demo/demo.cast) for `asciinema play`, and [docs/demo/make_demo.py](docs/demo/make_demo.py) rebuilds both from the real output of the current build.

## Status

**v0.1.1.** Static binaries for Linux, macOS and Windows, with checksums, through Homebrew, Scoop or a direct download: see [Installation](#installation). There is no container image yet.

Alpha means the rules and the output are still moving: the rule IDs in the output, the JSON and SARIF shapes, and the flags can change in a later 0.x release. What will not change is the rule that nothing the documentation does not back is reported as ALLOW.

What exists today:

- `oidcwhy sub` predicts the default `sub` claim for one job context. It covers both the legacy and the immutable format, as well as `%3A` encoding.
- `oidcwhy claims` reads workflow files and predicts a documented subset of the OIDC claims for each job × trigger × environment × ref, including jobs in reusable workflows. Anything the docs do not back is reported as `UNKNOWN`.
- `oidcwhy explain` checks those claims, or decoded claims you pass with `--claims`, against an IAM trust policy. For each job context it prints ALLOW, DENY, or UNKNOWN, and which condition does not match and why, as text, JSON or SARIF 2.1.0. It evaluates a documented subset of IAM; anything outside it is `UNKNOWN`, never ALLOW.
- `oidcwhy lint` warns about trust-policy conditions on claims AWS does not list for GitHub (`workflow_ref`, `repo_property_*`, others) and about jobs that run on `pull_request_target` and have, or may have, `id-token: write`. According to GitHub's changelog of 2 November 2026, GitHub blocks that event by default in public repositories from 2 December 2026.
- Offline loaders for repo facts, decoded claims (JSON or YAML), and trust policies (a policy document, `aws iam get-role` output, or `terraform show -json` output) that reject compact JWTs (see [limits](#limits-and-non-goals) for the forms they do not detect).
- A composite GitHub Action (`action.yml`) that downloads the release binary, falls back to building from source, and runs `oidcwhy explain` (see [GitHub Action](#github-action)).
- Tests built on synthetic fixtures and on the examples in GitHub's documentation.

Attribution for quoted GitHub Docs and AWS documentation wording: see [docs/rules.md](docs/rules.md#attribution).

Still *planned*, and not working yet: Azure (that is a separate project), other CI providers, CloudTrail events, resource control policies, and predicting `PackedPolicyTooLarge`. The full list is under [Limits and non-goals](#limits-and-non-goals). Everything below labeled *planned* does not run yet.

## The problem

`aws-actions/configure-aws-credentials` reports every trust-policy mismatch with the same generic denial. The `sub` claim GitHub sends depends on the job context, so a policy that works for one job silently fails for another ([GitHub OIDC reference](https://docs.github.com/en/actions/reference/security/oidc)):

- `repo:OWNER/REPO:environment:NAME` when the job references an environment. See [configure-aws-credentials#454](https://github.com/aws-actions/configure-aws-credentials/issues/454).
- `repo:OWNER/REPO:pull_request` on `pull_request` events without an environment.
- `repo:OWNER/REPO:ref:refs/heads/BRANCH` (or `refs/tags/TAG`) otherwise.
- Any `:` inside a value is encoded as `%3A`.

**The immutable `sub` format.** Repositories created after 15 Jul 2026, and repositories renamed or transferred after that date, emit `repo:OWNER@OWNER-ID/REPO@REPO-ID:...` instead of `repo:OWNER/REPO:...` ([GitHub changelog](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)). A trust policy written for the old format fails with the same generic error. See [configure-aws-credentials#1888](https://github.com/aws-actions/configure-aws-credentials/issues/1888) (new repository) and [#1938](https://github.com/aws-actions/configure-aws-credentials/issues/1938) (renamed repository).

The `use_immutable_subject` flag in GitHub's API only records an opt-in. A new repository can show `false` and still emit the immutable format. oidcwhy decides the format from `sub_claim_prefix` or from the creation, rename, or transfer date ([rules SUB-001 to SUB-006](docs/rules.md)).

## Example output

Real output from the current build, with the synthetic fixtures in `testdata/`. The repository was created on 2026-08-03, so GitHub sends the immutable `sub`, and a trust policy written in the legacy format denies the job:

```text
$ oidcwhy explain --workflow testdata/workflows/readme/.github/workflows/deploy.yml --policy testdata/policies/legacy-sub.json --role-arn arn:aws:iam::123456789012:role/example-deploy --repo-facts testdata/repofacts/new-service-full.yaml

testdata/workflows/readme/.github/workflows/deploy.yml  job deploy  event push  ref refs/heads/main  environment production
  id-token   write [PERM-001]
  verdict    DENY [EVAL-002] implicit deny: no Allow statement applies
  statement  #1 AllowDeploy (Allow): does not apply
    condition  StringEquals token.actions.githubusercontent.com:aud  match [COND-002]
    condition  StringEquals token.actions.githubusercontent.com:sub  NO MATCH [COND-002]
      policy   repo:example-org/new-service:environment:production
      claim    repo:example-org@1001/new-service@3003:environment:production [SUB-002 SFX-001]
      basis    created_at 2026-08-03 is after 2026-07-15
      why      the policy uses the legacy sub format but the claim uses the immutable format; otherwise the values match [EXP-004]

summary: 1 context: 0 ALLOW, 1 DENY, 0 UNKNOWN, 0 skipped
scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs
and other policy types are not checked [EXP-002]
```

## How it works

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
report: text, JSON or SARIF
```

- **Offline.** oidcwhy makes no network calls and does not need AWS or GitHub credentials. The command-line inputs are local files (repo facts and decoded claims in JSON or YAML, workflow YAML, and the trust policy as JSON, including `terraform show -json` output) and flags.
- **Deterministic.** There is no LLM in the verdict. The same input always gives the same output.
- **Sourced.** Every rule cites GitHub or AWS documentation in [docs/rules.md](docs/rules.md).

All three stages exist today. `explain` prints text, JSON (`--format json`) or SARIF 2.1.0 (`--format sarif`); `sub` and `claims` print text or JSON.

## Installation

The binaries are static: there is nothing to install next to them, no Go toolchain and no shared library. oidcwhy makes no network calls and needs no AWS or GitHub credentials.

**Homebrew** (macOS and Linux):

```bash
brew install p3rformative/tap/oidcwhy
```

This is a third-party tap, so Homebrew may ask you to trust it the first time. The cask carries the darwin and linux archives of the release and links `oidcwhy` into the Homebrew prefix.

**Scoop** (Windows):

```powershell
scoop bucket add p3rformative https://github.com/p3rformative/scoop-bucket
scoop install oidcwhy
```

**Or download the archive** for your machine from the [v0.1.1 release](https://github.com/p3rformative/oidcwhy/releases/tag/v0.1.1), check it against `checksums.txt`, and put `oidcwhy` on your `PATH`.

| Archive | For |
|---|---|
| `oidcwhy-0.1.1-linux-amd64.tar.gz` | Linux, x86-64 |
| `oidcwhy-0.1.1-linux-arm64.tar.gz` | Linux, ARM64 |
| `oidcwhy-0.1.1-darwin-arm64.tar.gz` | macOS, Apple silicon |
| `oidcwhy-0.1.1-darwin-amd64.tar.gz` | macOS, Intel |
| `oidcwhy-0.1.1-windows-amd64.zip` | Windows, x86-64 |

**Windows (PowerShell).**

```powershell
$v = "0.1.1"
$a = "oidcwhy-$v-windows-amd64.zip"
$base = "https://github.com/p3rformative/oidcwhy/releases/download/v$v"
Invoke-WebRequest "$base/$a" -OutFile $a
Invoke-WebRequest "$base/checksums.txt" -OutFile checksums.txt
$want = (Select-String -Path checksums.txt -Pattern ([regex]::Escape($a))).Line.Split()[0]
if ((Get-FileHash $a -Algorithm SHA256).Hash -ine $want) { throw "checksum mismatch" }
Expand-Archive $a -DestinationPath oidcwhy-$v
.\oidcwhy-$v\oidcwhy.exe version
```

**Linux and macOS.**

```bash
v=0.1.1
a="oidcwhy-$v-linux-amd64.tar.gz"   # or darwin-arm64, darwin-amd64, linux-arm64
base="https://github.com/p3rformative/oidcwhy/releases/download/v$v"
curl -fsSLO "$base/$a" && curl -fsSLO "$base/checksums.txt"
grep -F -- " $a" checksums.txt | sha256sum -c -   # shasum -a 256 -c - on macOS
tar -xzf "$a" oidcwhy && ./oidcwhy version
```

macOS does not notarize these binaries, so Gatekeeper quarantines a downloaded archive: `xattr -d com.apple.quarantine ./oidcwhy` after extracting it, or build from source.

Each archive also holds `LICENSE`, `README.md` and `third_party/`, which carries the license and NOTICE of `go.yaml.in/yaml/v4`, the one dependency whose code the binary contains.

**From source**, with Go 1.25 or newer:

```powershell
git clone https://github.com/p3rformative/oidcwhy.git
cd oidcwhy
go test ./...
go build -o oidcwhy.exe ./cmd/oidcwhy
```

A build from source reports `0.0.0-dev` as its version unless you pass `-ldflags "-X github.com/p3rformative/oidcwhy/internal/cli.Version=0.1.1"`.

**Not available yet** (*planned*): winget, `go install` from a public module path, a container image, and signed or notarized binaries.

## Usage

### Works today: `oidcwhy explain`

```powershell
# Predict claims for every job and check them against the trust policy.
.\oidcwhy.exe explain --workflow .github\workflows\deploy.yml --policy trust-policy.json --role-arn arn:aws:iam::123456789012:role/example-deploy --repo-facts repo.yaml

# Diagnose one real failure from decoded claims (JSON or YAML), not from a token.
.\oidcwhy.exe explain --claims claims.json --policy trust-policy.json --role-arn arn:aws:iam::123456789012:role/example-deploy

# Read the trust policy from Terraform output, and print SARIF 2.1.0.
terraform show -json > tf.json
.\oidcwhy.exe explain --workflow .github\workflows\deploy.yml --policy tf.json --tf-address aws_iam_role.deploy --repo-facts repo.yaml --format sarif
```

`--policy` takes the trust policy document, the output of `aws iam get-role`, or the output of `terraform show -json` for a state or a saved plan (POL-010). From Terraform output oidcwhy reads only the `assume_role_policy` and `arn` of one managed `aws_iam_role`; pass `--tf-address` with the resource address when there is more than one. That output can hold secrets in plain text: oidcwhy prints none of it, and rejects the whole file if anything in it looks like a JWT. Two roles with the `--tf-address` address are an input error. The selected role and its policy may be nested at most 32 levels deep; the rest of the file only counts against a 512-level limit, so deeply nested resources such as WAF rules do not block the read (IN-002). If the plan does not know the policy until apply, oidcwhy exits 2. If `AssumeRolePolicyDocument` arrives as a string (for example URL-encoded JSON) instead of a JSON object, oidcwhy rejects the file with exit 2; decode it and pass the policy document itself. The provider ARN's partition and account must match the role's, so pass the role's ARN with `--role-arn`, or use get-role output (`Role.Arn`) or Terraform output with a known `arn`; without it the principal is UNKNOWN, so the verdict cannot be ALLOW. A policy document longer than IAM's maximum of 8,192 characters (whitespace not counted), or a claims file larger than 64 KiB, is rejected with exit 2. `explain` accepts the same `--called`, `--ref` and `--pr-from-fork` flags as `claims`. A `Deny` that applies only through a `"*"` principal is DENY, and the report says with an `[INF]` note that AWS does not explicitly document that case for `AssumeRoleWithWebIdentity` (POL-003); if such a `Deny` may apply, the result is UNKNOWN and the note says it cannot be ALLOW. Jobs with `id-token: none`, and jobs without an `aws-actions/configure-aws-credentials` step, are listed as skipped. Exit codes: 0 if every checked context is ALLOW, 1 if any is DENY or UNKNOWN, 2 for an input error.

Real output for decoded claims from a pull request, against a policy that allows the repository but denies pull requests (synthetic fixtures):

```text
$ oidcwhy explain --claims testdata/claims/pull-request.json --policy testdata/policies/immutable-any-ref.json --role-arn arn:aws:iam::123456789012:role/example-deploy

decoded claims
  verdict    DENY [EVAL-001] explicit deny: statement #2 applies, and an explicit deny overrides any allow
  statement  #1 AllowRepo (Allow): applies
    condition  StringEquals token.actions.githubusercontent.com:aud  match [COND-002]
    condition  StringLike token.actions.githubusercontent.com:sub  match [COND-003]
  statement  #2 DenyPullRequests (Deny): applies
    condition  StringLike token.actions.githubusercontent.com:sub  match [COND-003]
      policy   *:pull_request
      claim    repo:example-org@1001/new-service@3003:pull_request [KEY-005]

scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs
and other policy types are not checked [EXP-002]
```

The same policy read from `terraform show -json` output (synthetic fixture; the role ARN comes from the state):

```text
$ oidcwhy explain --claims testdata/claims/pull-request.json --policy testdata/terraform/state.json

decoded claims
  verdict    DENY [EVAL-002] implicit deny: no Allow statement applies
  statement  #1 AllowDeploy (Allow): does not apply
    condition  StringEquals token.actions.githubusercontent.com:aud  match [COND-002]
    condition  StringEquals token.actions.githubusercontent.com:sub  NO MATCH [COND-002]
      policy   repo:example-org/new-service:environment:production
      claim    repo:example-org@1001/new-service@3003:pull_request [KEY-005]

scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs
and other policy types are not checked [EXP-002]
```

ALLOW only means the trust policy allows the request. The provider's audience list, SCPs, RCPs, and other policy types are not checked. `--format json` prints the same report as JSON and `--format sarif` as SARIF 2.1.0, with the same exit codes; [docs/output.md](docs/output.md) documents both, with real examples.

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
  default_branch = $r.default_branch
  created_at = $r.created_at; use_default = $s.use_default
  include_claim_keys = $s.include_claim_keys
  use_immutable_subject = $s.use_immutable_subject; sub_claim_prefix = $s.sub_claim_prefix
} | ConvertTo-Json | Set-Content repo.json
```

The API has no rename or transfer date. If the repository was renamed or transferred, add `renamed_at` or `transferred_at` yourself.

### Works today: `oidcwhy claims`

`oidcwhy claims` reads one or more workflow files and prints the predicted claims for every job × trigger × environment × ref. Pass a reusable workflow from another repository with `--called USES=FILE`, where USES is the exact `uses:` string. A local reusable workflow is matched automatically when it is among the `--workflow` files. `--ref` fills in the ref wherever the workflow alone cannot decide it, for example for `workflow_dispatch`. Add `default_branch` to the repo facts for `schedule`. By default a `pull_request` context describes a pull request from a branch of the same repository. `--pr-from-fork` describes `pull_request`, `pull_request_review`, `pull_request_review_comment` and `pull_request_target` as pull requests from a fork: the predicted claims stay the same, and `id-token` becomes UNKNOWN on the first three unless it is `none`, because GitHub changes write permissions to read only for them unless the repository setting "Send write tokens to workflows from pull requests" (available to private repositories only) is selected, and oidcwhy cannot see that setting. `pull_request_target` keeps its `id-token`. The rules and their sources are FORK-001 to FORK-003 in [docs/rules.md](docs/rules.md).

```powershell
.\oidcwhy.exe claims `
  --workflow testdata\workflows\caller\.github\workflows\call-shared.yml `
  --called "example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2=testdata\workflows\library\.github\workflows\aws-deploy.yml" `
  --repo-facts testdata\repofacts\new-service-full.yaml
```

Real output from the current build, showing the first of four contexts (synthetic fixtures). The `sub` comes from the caller and `job_workflow_ref` from the called workflow:

```text
testdata/workflows/caller/.github/workflows/call-shared.yml  job deploy -> deploy  event push
  uses                 example-platform/shared-workflows/.github/workflows/aws-deploy.yml@v2
  id-token             write [PERM-004]
  sub                  repo:example-org@1001/new-service@3003:environment:production [SUB-002 SFX-001]
  aud                  sts.amazonaws.com [AUD-001]
  ref                  refs/heads/main [REF-001]
  environment          production [CLM-003]
  event_name           push [CLM-001]
  repository           example-org/new-service [CLM-002]
  repository_owner     example-org [CLM-002]
  repository_id        3003 [CLM-002]
  repository_owner_id  1001 [CLM-002]
  workflow             Call shared deploy [CLM-004]
  workflow_ref         example-org/new-service/.github/workflows/call-shared.yml@refs/heads/main [CLM-005]
  job_workflow_ref     one of example-platform/shared-workflows/.github/workflows/aws-deploy.yml@refs/tags/v2 | example-platform/shared-workflows/.github/workflows/aws-deploy.yml@refs/heads/v2 [JWR-001] (a release tag wins over a branch with the same name; which one exists is not known offline)
```

### Works today: `oidcwhy lint`

`oidcwhy lint` prints warnings; it never changes what `explain` answers. Pass a trust policy (`--policy`), workflows (`--workflow` with `--repo-facts`, and `--called` as in `claims`), or both. Exit codes: 0 if there is no warning, 1 if there is any, 2 for an input error.

| Rule | Warns about |
|---|---|
| LINT-001 | A condition on `workflow_ref`. GitHub emits that claim; AWS's list of condition keys for GitHub does not include it. |
| LINT-002 | A condition on `repo_property_*`, which GitHub emits for repository custom properties; AWS's list does not include them. |
| LINT-003 | A condition on any other claim of the GitHub provider that AWS's list does not include (`event_name`, `repository_owner`, ...). |
| LINT-004 | A job that runs on `pull_request_target` and has, or may have, `id-token: write`. From 2 December 2026, GitHub blocks `pull_request_target` by default in public repositories. oidcwhy does not know whether the repository is public, so it reports every such job. |
| TAG-001 | With `--session-tags`: a `configure-aws-credentials` step that sends, or may send, session tags (role chaining, an access key, or `id-token: none`, without `role-skip-session-tagging: true`). It says the role assumption fails when the trust policy passed with `--policy` is that role's and no `Allow` covers `sts:TagSession`, and UNKNOWN when oidcwhy cannot check. On the GitHub OIDC path the action sends no session tags. |
| TAG-002 | With `--session-tags`: literal `custom-tags`, `inline-session-policy` or `managed-session-policies` over a limit that can be counted offline (50 session tags, 128/256-character keys and values, 2,048 characters, 10 ARNs). `PackedPolicyTooLarge` can still happen below them, and oidcwhy cannot compute that size. |

Real output (synthetic fixtures):

```text
$ oidcwhy lint --policy testdata/policies/lint-workflow-ref.json --workflow testdata/workflows/lint/.github/workflows/triage.yml --repo-facts testdata/repofacts/new-service-full.yaml

LINT-001 warning: policy statement #1 AllowByWorkflow
  at       StringEquals token.actions.githubusercontent.com:workflow_ref
  message  GitHub emits workflow_ref, but AWS's list of condition keys for GitHub does not include
           it. What STS does with an unlisted key is not documented, so oidcwhy treats this
           condition as UNKNOWN [KEY-003]. job_workflow_ref and workflow are different claims and
           are in AWS's list: job_workflow_ref is the reference path of the reusable workflow for
           jobs that call one, and workflow is the workflow's name.

LINT-004 warning: workflow testdata/workflows/lint/.github/workflows/triage.yml, job label
  at       on: pull_request_target
  message  The job has id-token: write [PERM-001]. From 2 December 2026, according to GitHub's
           changelog of 2 November 2026, GitHub Actions blocks pull_request_target by default in
           public repositories, unless an Actions event policy allows it. Private and internal
           repositories and GitHub Enterprise Server are not affected. oidcwhy does not know
           whether the repository is public, so it reports every such job.

summary: 2 warnings
scope: warnings about inputs oidcwhy cannot evaluate or that GitHub changes. A warning never
changes a verdict, and this is not a security review [LINT-001 to LINT-004]
```

Every rule ID is explained, with its source, in [docs/rules.md](docs/rules.md).

### GitHub Action

`action.yml` is a composite action. It downloads the oidcwhy binary of the release named by its `version` input (default `v0.1.1`), checks the archive against the release's `checksums.txt`, extracts the binary, and runs `oidcwhy explain` with the inputs below. It needs no AWS credentials; the job only needs `contents: read`, which is also what reading the release asset of this private repository takes. oidcwhy itself makes no network calls.

**Fallback to building from source.** When the download does not produce a working binary, the action sets up Go with `actions/setup-go` (pinned to a commit SHA) and builds oidcwhy from its own source, as it always did. That happens when the release does not exist or cannot be read, when the archive or its checksum does not match, when the binary does not run or reports another version, and on any runner that is not Linux or macOS on x86-64 or ARM64 (Windows runners included, because the action's script is written for a POSIX shell). It also happens on request, with `build-from-source: true`. Each fallback prints a `::notice::` saying why, and the `binary-source` output says which path was taken, `release` or `source`. Building downloads the Go module dependency (`go.yaml.in/yaml/v4`) from the Go module proxy, checked against `go.sum`. An invalid `version` or `build-from-source` is an input error (exit 2), not a fallback. `checksums.txt` comes from the same release as the archive, so the check says the download is intact, not where it came from.

```yaml
permissions:
  contents: read

jobs:
  oidcwhy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: ./   # inside this repository; see the note below
        with:
          policy: trust-policy.json            # or get-role output, or terraform show -json output
          role-arn: arn:aws:iam::123456789012:role/example-deploy
          workflows: |
            .github/workflows/deploy.yml
          repo-facts: repo.yaml
          format: sarif                         # text, json or sarif
          output: oidcwhy.sarif                 # empty prints the report to the log
```

Inputs: `policy` (required), `workflows` (one path per line) with `repo-facts`, or `claims`; `called` (one `USES=FILE` per line), `ref`, `role-arn`, `tf-address`, `format` (default `sarif`), `output` (default `oidcwhy.sarif`), `fail-on-findings` (default `true`: fail the step when any context is DENY or UNKNOWN; an input error always fails it), `version` (default `v0.1.1`, the release to download), `token` (default `${{ github.token }}`, used only to download that release asset), `build-from-source` (default `false`) and `go-version` (default `1.27.5`, the toolchain in `go.mod`, used only for a fallback build). Outputs: `exit-code` (0, 1 or 2, as for the command, or an unexpected exit code if oidcwhy crashed, was killed or could not start), `report` (the report path, when `output` is set and oidcwhy exits 0 or 1) and `binary-source` (`release` or `source`). `output` must be a path relative to the workspace, on one line and without `..` components. The file itself must not be a symbolic link, even one that points inside the workspace, and no directory in its path may be a symbolic link that leads out of the workspace (a directory symlink that stays inside is accepted); the action checks it, and that it can create a file in its directory, before oidcwhy runs, and an invalid `output` is an input error (exit 2). The report is written to a temporary file in the same directory and replaces `output` only when oidcwhy exits 0 or 1, so an input error leaves an existing file unchanged. If `output` already exists, the new report keeps its permission mode; a new report is readable by everyone. The temporary file is removed when the step ends. On Linux, the action reaches the directory through a file descriptor (fixed number 9) opened before oidcwhy runs, so the temporary file is removed even if that directory was renamed or replaced by a symbolic link during the run. The descriptor is closed for the oidcwhy binary (`9<&-` on both invocations): the binary does not inherit it, and it stays open in the script of the action until the cleanup. macOS has no `/proc`, so on macOS the temporary file is removed by its path only, and the same happens if opening the descriptor fails: if the directory is renamed during the run, the temporary file can be left behind there (the step still ends with the exit code of oidcwhy). The permission mode of an existing report is read from the permission string of `ls -ld`, which is the same on Linux and macOS; if it cannot be read, the new report is readable by everyone. The script of the action is written for bash 3.2, the bash of the macOS runners: it does not use `{var}` redirections or other bash 4 features. If the script stops before reaching its end because of a shell error, the step fails with exit 2 instead of passing. With `output` empty, the report goes to the log; oidcwhy writes no line there that the runner takes as a workflow command (OUT-004 in [docs/rules.md](docs/rules.md)). Any exit code other than 0, 1 or 2 (for example 126 or 127 if the binary cannot run, or 137 or 143 if it is killed) is reported as an unexpected exit code, not as an input error; the step fails with that code, `exit-code` holds it, and `report` is not set. Inputs reach the script as environment variables and are passed as separate arguments, never interpolated into the script.

Pin the action to a full commit SHA. This repository is private: for now the action works only inside this repository, with `uses: ./` (as in `.github/workflows/action-test.yml`), and the release assets it downloads can only be read with a token for this repository. Other repositories cannot use `uses: p3rformative/oidcwhy@<commit SHA>` unless the repository's Actions access settings are changed to share it with them ([GitHub Docs: sharing actions from a private repository](https://docs.github.com/en/actions/how-tos/reuse-automations/share-across-private-repositories)). The workflow `.github/workflows/action-test.yml` runs the action on the synthetic fixtures in CI. Uploading the SARIF file to GitHub code scanning (which needs `security-events: write` and `github/codeql-action/upload-sarif`) has not been tested with oidcwhy. In SARIF, `SRCROOT` is the working directory of the step, not the root of the repository, so run the action from the root of the repository (the default) to keep locations and fingerprints stable ([docs/output.md](docs/output.md)).

## Limits and non-goals

- **Not a replacement for IAM Access Analyzer** or a full IAM simulator. The evaluator covers a documented subset of IAM: the string condition operators, `IfExists`, `Null`, and `ForAllValues`/`ForAnyValue` where the docs define the result, on the GitHub condition keys AWS lists. An unsupported operator or key is `UNKNOWN`, never ALLOW. It checks the trust policy only.
- **No LLM** anywhere in the verdict.
- **No signed JWTs.** oidcwhy does not accept, verify, or decode compact JWTs. If a file or flag value looks like a JWT, it is rejected with a clear error and is not printed, logged, or written. A valid token can be replayed until it expires. Decoded claims in JSON or YAML are accepted by `oidcwhy explain --claims`. The check is a pattern for the compact serialization, meant to stop an accidental paste; it is not a secret scanner and does not stop someone who disguises a token. It does not detect (IN-001):
  - a compact JWS whose payload does not start with `ey` or `ew` (base64 of `{` followed by `"`, a space or a line break), such as a plain-text, array or binary payload, a payload that starts with a space or a byte order mark, or a nested JWT;
  - a compact JWS whose payload is `{}` (`e30`);
  - the JWS JSON serialization, a token with its dots percent-encoded or replaced, a token split across lines, and a token inside another base64 string;
  - anything that is not a JWT, such as a GitHub or AWS access key.
- **Limits.** An input file over 1 MiB, a trust policy over 8,192 characters (whitespace not counted), a claims file over 64 KiB, and more than 10,000 job contexts are input errors (exit 2). A report over 64 MiB is not printed (exit 2): a run at the 10,000-context limit measured 9.7 MB as text and 28.6 MB as JSON. In text output each value is cut to 256 characters and each list to 8 values. A claim or policy value longer than 2,048 bytes is not compared (UNKNOWN), and glob matching stops after 100,000,000 steps per run (the comparisons left are UNKNOWN). `oidcwhy help` lists all of them; each is explained in EXP-003 in [docs/rules.md](docs/rules.md).
- **GitHub Actions → AWS only.** IRSA/EKS, other CI providers, and other clouds are out of scope for the MVP.
- **Not in the MVP:** CloudTrail events and resource control policies. Session tags are checked only by `oidcwhy lint --session-tags` (TAG-001, TAG-002); `PackedPolicyTooLarge` itself is not predicted. Pull requests from forks are modeled only as far as FORK-001 to FORK-003 go (`--pr-from-fork`); the GitHub Action has no input for it.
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
