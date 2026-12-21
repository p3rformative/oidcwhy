# Comment drafts for aws-actions/configure-aws-credentials

**Nothing here has been posted.** These are drafts for Jorge to read, edit and
post himself, or to throw away. No comment was written to any repository, and
oidcwhy itself makes no network calls.

Each draft follows two rules:

- **The diagnosis comes first, the tool last.** Someone who reads only the
  first paragraph should already know why their role assumption fails and what
  to change. The tool is a postscript, never the point.
- **The authorship is declared.** Every draft says, in its own words, that the
  author of the comment wrote oidcwhy. A reader must not have to work that out.

## Before posting

Read these first; they change whether a draft is worth posting at all.

- **All three issues are closed.** #454 was closed after 17 comments (opened
  June 2022), #1888 after 1 comment, #1938 after 3. A comment on a closed issue
  still reaches everyone watching it and still turns up in a search for the
  error, which is the point here, but it is not a conversation. If a draft
  reads as if it expects a reply, cut that part.
- **The repository is private.** Every draft links to
  `github.com/p3rformative/oidcwhy`, and that link 404s for everyone until the
  repository is public. Do not post any of these before making it public, or
  the comment is an advertisement for a page nobody can open.
- **#454 is from 2022 and its second half is out of date.** See the note in
  that draft: AWS now lists `ref` as a condition key, so the fix the reporter
  said did not work is documented today. Posting a correction to a four-year-old
  thread is a judgement call; the first half (the environment `sub`) is what
  people still land on that issue for.
- The outputs below are the real output of `oidcwhy` on the synthetic fixtures
  in `testdata/outreach/`, not written by hand.
  `TestOutreachDraftsMatchRealOutput` in `internal/cli` re-runs every command
  and fails if a block here drifts from what the build prints. The repository,
  owner and numeric IDs in the fixtures are the `octo-org` / `octo-repo`
  examples of GitHub's own documentation, not anyone's real account.

---

## Draft 1 — [#454](https://github.com/aws-actions/configure-aws-credentials/issues/454), "OIDC Token claims issue in AWS if we have environments in GitHub repo"

> For anyone landing here from a search: the reason a `ref:refs/heads/main`
> trust policy stops working as soon as a job names an `environment` is that
> GitHub sends **one** `sub`, and the environment replaces the ref in it. The
> job does not send both. A policy written for the branch therefore matches
> nothing:
>
> ```text
> $ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/environment-deploy.yml --policy testdata/outreach/policy-454-ref-branch.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-454.yaml
>
> testdata/outreach/workflows/.github/workflows/environment-deploy.yml  job deploy  event push  ref refs/heads/main  environment Production
>   id-token   write [PERM-001]
>   verdict    DENY [EVAL-002] implicit deny: no Allow statement applies
>   statement  #1 AllowMainBranch (Allow): does not apply
>     condition  StringEquals token.actions.githubusercontent.com:aud  match [COND-002]
>     condition  StringEquals token.actions.githubusercontent.com:sub  NO MATCH [COND-002]
>       policy   repo:octo-org/octo-repo:ref:refs/heads/main
>       claim    repo:octo-org/octo-repo:environment:Production [SUB-004 SFX-001]
>       basis    created_at 2022-01-10T09:00:00Z is before 2026-07-15; use_immutable_subject is false
>       note     assumes no rename or transfer after 2026-07-15; pass renamed_at or transferred_at if one happened
>
> summary: 1 context: 0 ALLOW, 1 DENY, 0 UNKNOWN, 0 skipped
> scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs
> and other policy types are not checked [EXP-002]
> ```
>
> The claim is `repo:octo-org/octo-repo:environment:Production`, so the branch
> never appears in `sub` for that job. Matching the branch needs the `ref`
> claim as a condition of its own.
>
> On the part of this thread that says the `ref` claim does not reach AWS:
> that is no longer true. AWS's
> [available keys for OIDC federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif)
> lists `ref` on its GitHub tab today, along with `environment`, `repository`,
> `repository_id`, `repository_owner_id`, `workflow`, `job_workflow_ref`,
> `actor` and `actor_id`. So the policy the first comment proposed does work
> now, with `StringLike` on `sub` and `StringEquals` on `ref`:
>
> ```text
> $ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/environment-deploy.yml --policy testdata/outreach/policy-454-ref-claim.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-454.yaml
>
> testdata/outreach/workflows/.github/workflows/environment-deploy.yml  job deploy  event push  ref refs/heads/main  environment Production
>   id-token   write [PERM-001]
>   verdict    ALLOW [EVAL-004] Allow statement #1 applies and no Deny applies (trust policy only)
>   statement  #1 AllowAnySubjectOnMain (Allow): applies
>     condition  StringEquals token.actions.githubusercontent.com:aud  match [COND-002]
>     condition  StringEquals token.actions.githubusercontent.com:ref  match [COND-002]
>     condition  StringLike token.actions.githubusercontent.com:sub  match [COND-003]
>
> summary: 1 context: 1 ALLOW, 0 DENY, 0 UNKNOWN, 0 skipped
> scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs
> and other policy types are not checked [EXP-002]
> ```
>
> Two things that bite after this one is fixed: `environment` is matched
> exactly, capitals included (`Production` is not `production`), and `sub`
> encodes a literal `:` inside a value as `%3A`.
>
> The output above is from oidcwhy, a small offline CLI I wrote because I kept
> hitting this. It reads the workflow, works out the `sub` each job will send,
> and says which condition does not match. It is MIT, it makes no network calls
> and needs no AWS credentials: <https://github.com/p3rformative/oidcwhy>.
> Being the author, I am obviously not a neutral party about it; the two
> documentation links above stand on their own.

---

## Draft 2 — [#1888](https://github.com/aws-actions/configure-aws-credentials/issues/1888), "GitHub OIDC now uses immutable subject claims"

> Confirming this, and with one correction to the subject format in the issue,
> because the exact shape matters when you are editing a trust policy.
>
> The immutable format puts an ID on **both** the owner and the repository, not
> only the owner:
>
> ```text
> repo:OWNER@OWNER-ID/REPO@REPO-ID:ref:refs/heads/BRANCH
> ```
>
> For a repository created after 15 July 2026:
>
> ```text
> $ oidcwhy sub --repo-facts testdata/outreach/facts-1888.yaml --event push --ref refs/heads/main
>
> repo:     octo-org/octo-repo
> context:  event=push ref=refs/heads/main
> format:   immutable [SUB-002] created_at 2026-07-20 is after 2026-07-15
> sub:      repo:octo-org@9001/octo-repo@9002:ref:refs/heads/main
> ```
>
> Against the trust policy the README still suggests, that is a denial, and the
> only thing wrong is the format:
>
> ```text
> $ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/branch-deploy.yml --policy testdata/outreach/policy-1888.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-1888.yaml
>
> testdata/outreach/workflows/.github/workflows/branch-deploy.yml  job deploy  event push  ref refs/heads/main
>   id-token   write [PERM-001]
>   verdict    DENY [EVAL-002] implicit deny: no Allow statement applies
>   statement  #1 AllowMainBranch (Allow): does not apply
>     condition  StringEquals token.actions.githubusercontent.com:aud  match [COND-002]
>     condition  StringEquals token.actions.githubusercontent.com:sub  NO MATCH [COND-002]
>       policy   repo:octo-org/octo-repo:ref:refs/heads/main
>       claim    repo:octo-org@9001/octo-repo@9002:ref:refs/heads/main [SUB-002 SFX-003]
>       basis    created_at 2026-07-20 is after 2026-07-15
>       why      the policy uses the legacy sub format but the claim uses the immutable format; otherwise the values match [EXP-004]
>
> summary: 1 context: 0 ALLOW, 1 DENY, 0 UNKNOWN, 0 skipped
> scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs
> and other policy types are not checked [EXP-002]
> ```
>
> Three traps worth knowing before you edit a policy:
>
> - `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` returns
>   `use_immutable_subject`, and that field records only an **opt-in**. A
>   repository created after the cutoff can report `false` and still send the
>   immutable format. The creation date decides it, not that flag.
> - It is not only new repositories: a **rename or a transfer** after 15 July
>   2026 moves an old repository to the immutable format too. That is
>   [#1938](https://github.com/aws-actions/configure-aws-credentials/issues/1938).
> - The IDs are the numeric owner and repository IDs (`.owner.id` and `.id`
>   from `GET /repos/{owner}/{repo}`), so `StringLike` with `repo:OWNER@*/REPO@*:...`
>   survives the change without hard-coding them.
>
> The tool printing that is oidcwhy, which I wrote: an offline MIT CLI that
> reads your workflows and trust policy and names the condition that fails.
> <https://github.com/p3rformative/oidcwhy>. The authoritative source for any of
> the above is GitHub's own changelog and the
> [OIDC reference](https://docs.github.com/en/actions/reference/security/oidc),
> not me.

---

## Draft 3 — [#1938](https://github.com/aws-actions/configure-aws-credentials/issues/1938), "Renaming a repo causes sts:assumeRole to fail due to conditions"

> The suffix does not get dropped: the rename is permanent as far as the
> subject claim goes. A rename or transfer after 15 July 2026 moves the
> repository to the immutable subject format for good, so a
> `repo:ORG/*` pattern will never match it again.
>
> The reason `StringLike` still fails is easy to miss: the `@ID` lands inside
> the **owner** segment, before the `/`, so it breaks the pattern at the very
> first segment, not at the repository name.
>
> ```text
> $ oidcwhy explain --workflow testdata/outreach/workflows/.github/workflows/branch-deploy.yml --policy testdata/outreach/policy-1938.json --role-arn arn:aws:iam::123456789012:role/octo-deploy --repo-facts testdata/outreach/facts-1938.yaml
>
> testdata/outreach/workflows/.github/workflows/branch-deploy.yml  job deploy  event push  ref refs/heads/main
>   id-token   write [PERM-001]
>   verdict    DENY [EVAL-002] implicit deny: no Allow statement applies
>   statement  #1 AllowAnyRepoOfTheOrg (Allow): does not apply
>     condition  StringEquals token.actions.githubusercontent.com:aud  match [COND-002]
>     condition  StringLike token.actions.githubusercontent.com:sub  NO MATCH [COND-003]
>       policy   repo:octo-org/*
>       claim    repo:octo-org@123456/repo-name@67890:ref:refs/heads/main [SUB-002 SFX-003]
>       basis    renamed_at 2026-08-20 is after 2026-07-15
>       why      the policy uses the legacy sub format but the claim uses the immutable format; otherwise the values match [EXP-004]
>
> summary: 1 context: 0 ALLOW, 1 DENY, 0 UNKNOWN, 0 skipped
> scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs
> and other policy types are not checked [EXP-002]
> ```
>
> `repo:octo-org/*` does not match `repo:octo-org@123456/...`, because
> `octo-org@123456` is not `octo-org`. A pattern that covers the organization
> whatever happens to it is:
>
> ```json
> "StringLike": {
>   "token.actions.githubusercontent.com:sub": [
>     "repo:octo-org/*",
>     "repo:octo-org@*/*"
>   ]
> }
> ```
>
> Keeping both means the policy also works for the repositories of the
> organization that have not been renamed yet. Worth knowing as well: the
> GitHub API exposes no rename or transfer date, so there is no field you can
> read to find out which of your repositories have already moved. If you want
> something stable to match on instead, `repository_id` and
> `repository_owner_id` are separate condition keys AWS lists, and neither
> changes on a rename.
>
> Full disclosure: I wrote the tool in that output. It is oidcwhy, an offline
> MIT CLI that predicts the claims a job will send and checks them against the
> trust policy: <https://github.com/p3rformative/oidcwhy>. The behaviour itself
> is GitHub's, documented in the
> [changelog](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)
> and the [OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).
