# Machine-readable output of `oidcwhy explain`

`oidcwhy explain --format json` and `oidcwhy explain --format sarif` print the same verdicts as the text report, with the same exit codes: 0 if every checked context is ALLOW, 1 if any is DENY or UNKNOWN, 2 on an input error. On an input error nothing is printed to stdout. Rules: OUT-001, OUT-002 and OUT-003 in [rules.md](rules.md).

Both formats cut values as the text report does (EXP-003): every string copied from the input is cut to 256 characters, with the suffix `… (+N characters)`. In JSON, the lists `policy_values` and claim `values` keep their first 8 values, and `policy_values_more` and `values_more` say how many were left out (the text report writes `(+N more)`; in a JSON array that marker would look like a value). The JSON output of `oidcwhy claims` is not cut.

Every value comes from input that passed the JWT check (IN-001). In addition, text that has the shape of a compact JWS or JWE (`ey…`/`ew…`, then two dots, in base64url or standard base64) is replaced with `(redacted-token-like)` in every report, before values are cut (OUT-003), with these limits:

- A match is kept when all its pieces between `/` and `.` are short path components, such as `example-org/new-service/.github/workflows/deploy.yml`, unless the match has a JOSE header: bytes that start with `{` and parse as a JSON object with a member named exactly `alg`. That test covers a token with any algorithm, even a short invented one, and a token after text that ends in `ey` or `ew` (`key/`, `new-`, `survey-`, `example-org/new-service/`): the text before the header is kept and the token is redacted. A match with more than 8 places that could start a header, and none that decodes, is redacted.
- The header is decoded as base64url, standard base64 or a mix of both, with or without `=` padding.
- A header without `alg` is not a JOSE header (RFC 7515, section 4.1.1), and `ALG` is not `alg`. By decision, a match with such a header is kept if its pieces are all short path components, and redacted otherwise. So a token whose header has no `alg` and is 16 characters or fewer in base64 (for example `{"a":1}`) is printed.
- It covers IN-001 "Not detected" items 1 and 2. It does not cover item 3 (a token with dots percent-encoded or replaced, a token inside another base64 string, a token split across lines, the JWS JSON serialization) or item 4.
- Every line on stderr goes through the same redaction and OUT-004 (OUT-003, OUT-004).

A report larger than 64 MiB is not printed (exit 2), in any format. JSON is larger than text for the same run: for a synthetic workflow with 10,000 contexts and long names, near the 1 MiB input limit, text took 15.3 MB and JSON 33.2 MB (before values were cut, JSON went over 64 MiB and exited 2 while text exited 0). A run whose text report fits can still have a JSON report over the cap; it then exits 2 and prints nothing.

## JSON (`oidcwhy.explain/v1`)

The report is one JSON object. Fields marked *optional* are left out when they are empty, false or zero. Fields may be added in a later version without changing `schema`; a field that is removed or renamed, or whose meaning changes, gets a new `schema` value. Consumers should ignore fields they do not know.

Tri-state values (`applies`, `result`) are the strings `"true"`, `"false"` or `"unknown"`.

### Top level

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Always `"oidcwhy.explain/v1"` for this format. |
| `tool` | object | `name` (`"oidcwhy"`) and `version` (the build version). |
| `input` | string | `"workflows"` (contexts predicted from `--workflow`) or `"claims"` (one context from `--claims`). |
| `scope` | string | What the verdict covers: the trust policy only (EXP-002). |
| `contexts` | array | One object per job context, in the order of the text report. Empty when the workflows produce no job context. |
| `summary` | object | Counts: `contexts`, `allow`, `deny`, `unknown`, `skipped`, and `budget_exhausted` (UNKNOWN results caused by the glob step budget, EXP-003). |

### Context

| Field | Type | Meaning |
|---|---|---|
| `workflow` | string, optional | Workflow path as given. Absent for `--claims`. |
| `job` | string, optional | Job ID. |
| `called_job` | string, optional | Job ID inside the called reusable workflow. |
| `uses` | string, optional | The job's `uses` value, for a job that calls a reusable workflow. |
| `event` | string, optional | Trigger. |
| `pr_from_fork` | boolean, optional | True when the context describes a pull request from a fork (`--pr-from-fork`, FORK-001 in [rules.md](rules.md)). |
| `ref` | string, optional | The predicted ref, when there is exactly one. |
| `environment` | string, optional | The predicted environment, when there is exactly one. |
| `id_token` | string, optional | The job's `id-token` permission as predicted, with the rule behind it in `id_token_rule`. |
| `id_token_rule` | string, optional | See `id_token`. |
| `verdict` | string | `"ALLOW"`, `"DENY"`, `"UNKNOWN"`, or `"SKIPPED"` (not evaluated, EXP-001). |
| `rule` | string | The rule behind the verdict: `EVAL-001` to `EVAL-004`, or `EXP-001` for SKIPPED. |
| `reason` | string | Why, in words. For SKIPPED, why the context was not evaluated. |
| `budget_exhausted` | boolean, optional | True when a comparison in this context was left UNKNOWN because the glob step budget ran out (EXP-003). |
| `statements` | array, optional | One object per policy statement. Absent for SKIPPED. |
| `notes` | array of strings, optional | Notes about the prediction of this context. |

### Statement

| Field | Type | Meaning |
|---|---|---|
| `index` | number | Position in the policy, from 1. |
| `sid` | string, optional | The statement's `Sid`. |
| `effect` | string | `Effect` as written. |
| `applies` | tri-state | Whether the statement applies to the request. |
| `effect_reason` | string, optional | Why the effect cannot be evaluated, when it cannot. |
| `principal` | object | `result` (tri-state) and `reason`. `inferred` is true, and `inference_note` says why, when a Deny can apply only through a `"*"` principal (POL-003). |
| `action` | object | `result` (tri-state) and `reason`. |
| `unsupported` | array of strings, optional | Elements oidcwhy does not evaluate; each makes the statement UNKNOWN (POL-005). |
| `conditions` | array, optional | One object per condition key and operator. |
| `notes` | array of strings, optional | Notes about the statement. |

The `inferred` and `inference_note` fields belong to `principal`; `principal` and `action` have no other fields.

### Condition

| Field | Type | Meaning |
|---|---|---|
| `operator` | string | Condition operator as written. |
| `key` | string | Condition key as written. |
| `result` | tri-state | Whether the condition holds. |
| `rule` | string | The rule behind the result. |
| `reason` | string, optional | Why, when the result needs explaining. |
| `policy_values` | array of strings, optional | The values in the policy: at most 8, each cut to 256 characters. |
| `policy_values_more` | number, optional | How many policy values were left out of `policy_values`. |
| `problem` | string, optional | Why the policy values cannot be evaluated (COND-009). |
| `claim` | object, optional | The request value of the key, below. |
| `hint` | string, optional | Why a `sub` comparison fails because of the `sub` format, when that is the cause. |

### Claim

| Field | Type | Meaning |
|---|---|---|
| `name` | string, optional | The token claim the key maps to. |
| `kind` | string | `"present"`, `"absent"`, `"ambiguous"` (one of several values) or `"unknown"`. |
| `values` | array of strings, optional | The value, the possible values, or the members of a multivalued key: at most 8, each cut to 256 characters. |
| `values_more` | number, optional | How many values were left out of `values`. |
| `multi` | boolean, optional | True for a multivalued key such as `amr`. |
| `rules` | array of strings, optional | Rules behind the value. |
| `notes` | array of strings, optional | Notes about the value. |
| `reason` | string, optional | The decision behind a predicted value, for example why `sub` has this format. |

A test checks that every field the fixtures emit is listed on this page (`TestJSONFieldsDocumented`).

### Example

This is real output, checked by a test (`TestOutputDocExampleMatches`):

```text
$ oidcwhy explain --workflow testdata/workflows/readme/.github/workflows/deploy.yml --policy testdata/policies/legacy-sub.json --role-arn arn:aws:iam::123456789012:role/example-deploy --repo-facts testdata/repofacts/new-service-full.yaml --format json

{
  "schema": "oidcwhy.explain/v1",
  "tool": {
    "name": "oidcwhy",
    "version": "0.0.0-dev"
  },
  "input": "workflows",
  "scope": "trust policy only. The OIDC provider's audience list, SCPs, RCPs and other policy types are not checked [EXP-002]",
  "contexts": [
    {
      "workflow": "testdata/workflows/readme/.github/workflows/deploy.yml",
      "job": "deploy",
      "event": "push",
      "ref": "refs/heads/main",
      "environment": "production",
      "id_token": "write",
      "id_token_rule": "PERM-001",
      "verdict": "DENY",
      "rule": "EVAL-002",
      "reason": "implicit deny: no Allow statement applies",
      "statements": [
        {
          "index": 1,
          "sid": "AllowDeploy",
          "effect": "Allow",
          "applies": "false",
          "principal": {
            "result": "true",
            "reason": "Federated GitHub OIDC provider in the role's account [POL-003 POL-007]"
          },
          "action": {
            "result": "true",
            "reason": "matches sts:AssumeRoleWithWebIdentity [POL-004]"
          },
          "conditions": [
            {
              "operator": "StringEquals",
              "key": "token.actions.githubusercontent.com:aud",
              "result": "true",
              "rule": "COND-002",
              "policy_values": [
                "sts.amazonaws.com"
              ],
              "claim": {
                "name": "aud",
                "kind": "present",
                "values": [
                  "sts.amazonaws.com"
                ],
                "rules": [
                  "AUD-001"
                ],
                "notes": [
                  "configure-aws-credentials default audience"
                ]
              }
            },
            {
              "operator": "StringEquals",
              "key": "token.actions.githubusercontent.com:sub",
              "result": "false",
              "rule": "COND-002",
              "policy_values": [
                "repo:example-org/new-service:environment:production"
              ],
              "claim": {
                "name": "sub",
                "kind": "present",
                "values": [
                  "repo:example-org@1001/new-service@3003:environment:production"
                ],
                "rules": [
                  "SUB-002",
                  "SFX-001"
                ],
                "reason": "created_at 2026-08-03 is after 2026-07-15"
              },
              "hint": "the policy uses the legacy sub format but the claim uses the immutable format; otherwise the values match [EXP-004]"
            }
          ]
        }
      ]
    }
  ],
  "summary": {
    "contexts": 1,
    "allow": 0,
    "deny": 1,
    "unknown": 0,
    "skipped": 0,
    "budget_exhausted": 0
  }
}
```

## SARIF 2.1.0

`--format sarif` prints a SARIF 2.1.0 log with one run.

- **Results.** One result per DENY or UNKNOWN context, with `kind` `"fail"`. DENY has `level` `"error"`, UNKNOWN has `level` `"warning"`. ALLOW and SKIPPED contexts are not results; their counts are in the run's `properties.oidcwhy.summary`, with the same fields as the JSON `summary`. A run where every checked context is ALLOW has an empty `results` array.
- **Rules.** `ruleId` is the verdict's rule (`EVAL-001` explicit deny, `EVAL-002` implicit deny, `EVAL-003` unknown). `tool.driver.rules` lists the rules the results use, and `ruleIndex` points into it. `helpUri` points at docs/rules.md.
- **Message.** The verdict, its reason, the context (job, event, ref, environment), and up to 8 conditions that do not hold. Every string from the input in it (statement effect, condition operator and key, claim and policy values, job, event, ref, environment) is cut to 256 characters as in text output, after token-like text is redacted (OUT-003).
- **Location.** The workflow file, or for `--claims` the policy file, as `physicalLocation.artifactLocation`: a `uri` relative to the directory oidcwhy runs in, with `uriBaseId` `"SRCROOT"`, whether the path was given relative or absolute. A file outside that directory gets a URI that starts with `../`. The run's `originalUriBaseIds` declares `SRCROOT` with a description and no `uri`, so the log does not depend on the machine; the consumer decides where `SRCROOT` is. `SRCROOT` is the working directory of oidcwhy, not the root of the repository, and symbolic links in the path are not resolved. The same file gets a different URI, and a different fingerprint, when oidcwhy runs from another directory; run it from the root of the repository to keep them stable. Only when no relative path exists (a file on another Windows drive) is the URI an absolute `file:` URI without `uriBaseId`. There is no `region`: oidcwhy does not keep line numbers.
- **Fingerprint.** `partialFingerprints["oidcwhyContext/v2"]` is a SHA-256 of the rule, the location (`uriBaseId` and `uri`), job, called job, event, predicted ref and environment, and `uses`, so the same context keeps the same fingerprint between runs, with relative or absolute paths.
- **Properties.** Each result's `properties` has the `verdict` and, for workflows, `workflow` (the location `uri`), `job`, `event`, and `called_job`, `ref`, `environment` when known, each cut to 256 characters.

### How the SARIF output is validated

- **In the repository** (`go test`): `TestSARIFStructure` checks the parts of the format oidcwhy fills: `version` `"2.1.0"`, the `$schema` URI, one run, the driver name, `ruleIndex` pointing at the result's rule, `kind` and `level`, one location with a relative URI that parses. `TestSARIFSameForRelativeAndAbsolutePaths` checks that relative and absolute paths give the same log. `TestExplainFormatGoldens` compares the output of four runs with the files in `testdata/golden`. These tests do not use the OASIS JSON schema.
- **Outside the repository**: the golden files and other outputs (an all-ALLOW run, absolute paths, a file outside the working directory, a 10,000-context run, values with redacted tokens) were validated against the official OASIS schema, `sarif-schema-2.1.0.json` from `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/`, with Python `jsonschema` 4.23.0 (Draft 4 validator, URI formats checked). The schema and the validator are not in the repository and are not dependencies of oidcwhy.

The JSON schema validates the shape of the log, not every rule in the SARIF specification. Two rules of the [specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html) that the schema does not check are covered by `TestSARIFStructure`: a result whose `level` is not `"none"` has `kind` `"fail"` (section 3.27.9), and `ruleIndex` points at the rule named by `ruleId`.

Uploading this SARIF to GitHub code scanning has not been tested. Results have no `region`, and their URIs are relative to `SRCROOT`, which the log leaves to the consumer; how a consumer resolves them has not been checked.

### Example

This is real output, checked by a test (`TestOutputDocExampleMatches`):

```text
$ oidcwhy explain --workflow testdata/workflows/readme/.github/workflows/deploy.yml --policy testdata/policies/legacy-sub.json --role-arn arn:aws:iam::123456789012:role/example-deploy --repo-facts testdata/repofacts/new-service-full.yaml --format sarif

{
  "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "oidcwhy",
          "version": "0.0.0-dev",
          "informationUri": "https://github.com/p3rformative/oidcwhy",
          "rules": [
            {
              "id": "EVAL-002",
              "name": "ImplicitDeny",
              "shortDescription": {
                "text": "No Allow statement in the trust policy applies, so the role cannot be assumed (implicit deny)."
              },
              "helpUri": "https://github.com/p3rformative/oidcwhy/blob/main/docs/rules.md",
              "defaultConfiguration": {
                "level": "error"
              }
            }
          ]
        }
      },
      "originalUriBaseIds": {
        "SRCROOT": {
          "description": {
            "text": "The directory oidcwhy ran in; artifact URIs are relative to it."
          }
        }
      },
      "results": [
        {
          "ruleId": "EVAL-002",
          "ruleIndex": 0,
          "kind": "fail",
          "level": "error",
          "message": {
            "text": "DENY [EVAL-002] implicit deny: no Allow statement applies. Context: job deploy, event push, ref refs/heads/main, environment production. Statement #1 (Allow): StringEquals token.actions.githubusercontent.com:sub is NO MATCH; claim repo:example-org@1001/new-service@3003:environment:production [SUB-002 SFX-001]; policy repo:example-org/new-service:environment:production."
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "testdata/workflows/readme/.github/workflows/deploy.yml",
                  "uriBaseId": "SRCROOT"
                }
              }
            }
          ],
          "partialFingerprints": {
            "oidcwhyContext/v2": "5ea9960e7c2fb08773204596fbcfb3544defcbad76d39531261e19e0448b8f34"
          },
          "properties": {
            "environment": "production",
            "event": "push",
            "job": "deploy",
            "ref": "refs/heads/main",
            "verdict": "DENY",
            "workflow": "testdata/workflows/readme/.github/workflows/deploy.yml"
          }
        }
      ],
      "properties": {
        "oidcwhy": {
          "input": "workflows",
          "scope": "trust policy only. The OIDC provider's audience list, SCPs, RCPs and other policy types are not checked [EXP-002]",
          "summary": {
            "contexts": 1,
            "allow": 0,
            "deny": 1,
            "unknown": 0,
            "skipped": 0,
            "budget_exhausted": 0
          }
        }
      }
    }
  ]
}
```
