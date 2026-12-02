# Machine-readable output of `oidcwhy explain`

`oidcwhy explain --format json` and `oidcwhy explain --format sarif` print the same verdicts as the text report, with the same exit codes: 0 if every checked context is ALLOW, 1 if any is DENY or UNKNOWN, 2 on an input error. On an input error nothing is printed to stdout. Rules: OUT-001 and OUT-002 in [rules.md](rules.md).

Both formats share the limits of the text report (EXP-003), with one difference: values are not cut to 256 characters in JSON, as in the JSON output of `oidcwhy claims`. A report larger than 64 MiB is not printed (exit 2). Every value comes from input that passed the JWT check (IN-001).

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
| `policy_values` | array of strings, optional | The values in the policy. |
| `problem` | string, optional | Why the policy values cannot be evaluated (COND-009). |
| `claim` | object, optional | The request value of the key, below. |
| `hint` | string, optional | Why a `sub` comparison fails because of the `sub` format, when that is the cause. |

### Claim

| Field | Type | Meaning |
|---|---|---|
| `name` | string, optional | The token claim the key maps to. |
| `kind` | string | `"present"`, `"absent"`, `"ambiguous"` (one of several values) or `"unknown"`. |
| `values` | array of strings, optional | The value, the possible values, or the members of a multivalued key. |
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
- **Message.** The verdict, its reason, the context (job, event, ref, environment), and up to 8 conditions that do not hold, with the claim and policy values cut to 256 characters as in text output.
- **Location.** The workflow file, or for `--claims` the policy file, as `physicalLocation.artifactLocation.uri`: a relative path stays a relative URI reference, an absolute path becomes a `file:` URI. There is no `region`: oidcwhy does not keep line numbers.
- **Fingerprint.** `partialFingerprints["oidcwhyContext/v1"]` is a SHA-256 of the rule, workflow path, job, called job, event, predicted ref and environment, and `uses`, so the same context keeps the same fingerprint between runs.
- **Properties.** Each result's `properties` has the `verdict` and, for workflows, `workflow`, `job`, `event`, and `called_job`, `ref`, `environment` when known.

### How the SARIF output is validated

- **In the repository** (`go test`): `TestSARIFStructure` checks the parts of the format oidcwhy fills: `version` `"2.1.0"`, the `$schema` URI, one run, the driver name, `ruleIndex` pointing at the result's rule, `kind` and `level`, one location with a URI that parses (a `file:` URI for an absolute path). `TestExplainFormatGoldens` compares the output of four runs with the files in `testdata/golden`. These tests do not use the OASIS JSON schema.
- **Outside the repository**: the golden files and other outputs (an all-ALLOW run, absolute paths, a 10,000-context run) were validated against the official OASIS schema, `sarif-schema-2.1.0.json` from `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/`, with Python `jsonschema` 4.23.0 (Draft 4 validator, URI formats checked). The schema and the validator are not in the repository and are not dependencies of oidcwhy.

The JSON schema validates the shape of the log, not every rule in the SARIF specification. Two rules of the [specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html) that the schema does not check are covered by `TestSARIFStructure`: a result whose `level` is not `"none"` has `kind` `"fail"` (section 3.27.9), and `ruleIndex` points at the rule named by `ruleId`.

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
                  "uri": "testdata/workflows/readme/.github/workflows/deploy.yml"
                }
              }
            }
          ],
          "partialFingerprints": {
            "oidcwhyContext/v1": "20025400aa21c73497f4211760d85aec2dfcc9f65bf840acf3385d8db7b64645"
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
