// Package cli implements the oidcwhy command line.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/explain"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/subclaim"
)

// Exit codes (README): 0 OK, 1 findings, 2 input error.
const (
	exitOK    = 0
	exitInput = 2
)

// Version is set at build time with -ldflags "-X .../internal/cli.Version=...".
var Version = "0.0.0-dev"

// usage is the help text. The limits in it are built from the constants the
// code enforces, so the text cannot drift (EXP-003).
var usage = fmt.Sprintf(`oidcwhy: which claim fails, and why.

Usage:
  oidcwhy sub --repo-facts FILE --event EVENT [--ref REF] [--environment NAME] [--format text|json]
  oidcwhy claims --workflow FILE [--workflow FILE ...] --repo-facts FILE [--called USES=FILE ...] [--ref REF] [--pr-from-fork] [--format text|json]
  oidcwhy explain --policy FILE [--tf-address ADDRESS] [--role-arn ARN] --workflow FILE [--workflow FILE ...] --repo-facts FILE
                  [--called USES=FILE ...] [--ref REF] [--pr-from-fork] [--format text|json|sarif]
  oidcwhy explain --policy FILE [--tf-address ADDRESS] [--role-arn ARN] --claims FILE [--format text|json|sarif]
  oidcwhy lint [--policy FILE [--tf-address ADDRESS]] [--workflow FILE ... --repo-facts FILE [--called USES=FILE ...]]
               [--session-tags]
  oidcwhy version

Commands:
  sub       Predict the default OIDC "sub" claim for one job context.
  claims    Predict a documented subset of the OIDC claims of every job x trigger x
            environment x ref in workflows (at most %s contexts per run).
            --pr-from-fork describes pull request events as pull requests from
            a fork: same claims, and id-token is unknown where GitHub may make
            it read only (docs/rules.md, FORK-001 to FORK-003).
  explain   Check those claims, or decoded claims from --claims (never a token),
            against an IAM trust policy, using a documented subset of IAM. Says which
            condition fails and why. Without the role's ARN (--role-arn, Role.Arn in
            get-role output, or arn in Terraform output) the provider's account
            cannot be checked and the result is UNKNOWN. --format json prints the
            report described in docs/output.md; --format sarif prints SARIF 2.1.0
            with one result per DENY or UNKNOWN context. Exit 0 if every checked
            context is ALLOW, 1 if any is DENY or UNKNOWN, 2 on an input error.
  lint      Warn about policy conditions on claims AWS does not list for GitHub
            (workflow_ref, repo_property_*, others) and about jobs with id-token
            that run on pull_request_target. Text output only. Exit 0 if there is
            no warning, 1 if there is any, 2 on an input error. --session-tags
            also checks configure-aws-credentials steps: session tags sent to a
            role whose trust policy does not allow sts:TagSession, and tag and
            session policy limits (docs/rules.md, TAG-001 and TAG-002).
  version   Print the version.

--policy takes a trust policy document, the output of "aws iam get-role", or the
output of "terraform show -json" (a state or a saved plan). From Terraform output
oidcwhy reads only the assume_role_policy and arn of one aws_iam_role; pass
--tf-address when there is more than one. That output can hold secrets in plain
text; oidcwhy prints none of it, and rejects the file if anything in it looks like
a JWT.

Limits (an input over a limit is an input error, exit 2, unless noted):
  input files    %s MiB each (policy, workflows, repo facts, claims, Terraform output)
  JSON nesting   32 levels; in Terraform output, 32 for the selected role and its
                 policy and 512 for the whole file
  trust policy   %s characters, whitespace not counted (IAM's maximum); %d statements
  claims file    %d KiB; %d top-level claims; lists of %d values
  contexts       %s per run
  report         %d MiB for claims, explain and lint; a larger report is not printed (exit 2)
  output         each value cut to %d characters and each list to %d values, in
                 text and in the JSON and SARIF of explain (the JSON of claims is
                 not cut); text shaped like a JWT is printed as (redacted-token-like)
  explain        also stops before evaluating when contexts x policy size is over %s
                 or the comparison cost is over %s steps (docs/rules.md, EXP-003)
  comparisons    a claim or policy value longer than %s bytes is not compared
                 (that comparison is UNKNOWN); glob matching has a budget of %s
                 steps per run, after which comparisons are UNKNOWN (not exit 2)

`, thousands(claims.MaxContexts), strconv.Itoa(input.MaxInputBytes>>20),
	thousands(iam.MaxPolicyChars), iam.MaxStatements,
	input.MaxClaimsBytes>>10, input.MaxClaims, input.MaxClaimsValues,
	thousands(claims.MaxContexts), MaxOutputBytes>>20, MaxShownChars, MaxShownValues,
	thousands(explain.MaxWork), thousands(explain.MaxCompareSteps),
	thousands(iam.MaxCompareLen), thousands(iam.DefaultGlobSteps))

// thousands formats n with commas, as the docs write limits.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	// Every line on stderr goes through OUT-003 and OUT-004, because many
	// messages quote input: a file name, an event, a value from a file.
	errw := &sanitizingWriter{w: stderr}
	defer errw.flush()
	return dispatch(args, stdout, errw)
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	// Reject a token anywhere on the command line before anything can echo
	// it: command names, flag names, flag values, and file paths.
	for _, a := range args {
		if err := input.RejectJWTString(a); err != nil {
			fmt.Fprintln(stderr, "oidcwhy:", err)
			return exitInput
		}
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitInput
	}
	switch args[0] {
	case "sub":
		return runSub(args[1:], stdout, stderr)
	case "claims":
		return runClaims(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "oidcwhy", Version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	case "explain":
		return runExplain(args[1:], stdout, stderr)
	case "lint":
		return runLint(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "oidcwhy: unknown command\n\n%s", usage)
		return exitInput
	}
}

func runSub(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sub", flag.ContinueOnError)
	// Silence the flag package: its errors quote the offending argument.
	fs.SetOutput(io.Discard)
	factsPath := fs.String("repo-facts", "", "repo facts file (JSON or YAML)")
	event := fs.String("event", "", "workflow trigger, for example push or pull_request")
	ref := fs.String("ref", "", "full git ref, for example refs/heads/main")
	env := fs.String("environment", "", "environment the job references, if any")
	format := fs.String("format", "text", "output format: text or json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintln(stderr, "oidcwhy sub: invalid or unknown flag; run \"oidcwhy help\"")
		return exitInput
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "oidcwhy sub: unexpected argument(s); use flags only\n")
		return exitInput
	}
	if *factsPath == "" {
		fmt.Fprintln(stderr, "oidcwhy sub: --repo-facts is required")
		return exitInput
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintln(stderr, "oidcwhy sub: --format must be text or json")
		return exitInput
	}
	facts, err := input.LoadRepoFacts(*factsPath)
	if err != nil {
		fmt.Fprintln(stderr, "oidcwhy sub:", err)
		return exitInput
	}
	ctx := subclaim.Context{Event: *event, Ref: *ref, Environment: *env}
	pred, err := subclaim.Predict(facts, ctx)
	if err != nil {
		fmt.Fprintln(stderr, "oidcwhy sub:", err)
		return exitInput
	}
	if *format == "json" {
		var jb bytes.Buffer
		enc := json.NewEncoder(&jb)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Repo    string              `json:"repo"`
			Context subclaim.Context    `json:"context"`
			Result  subclaim.Prediction `json:"result"`
		}{facts.Owner + "/" + facts.Repo, ctx, pred}); err != nil {
			fmt.Fprintln(stderr, "oidcwhy sub:", err)
			return exitInput
		}
		stdout.Write(sanitizeOutput(jb.Bytes())) // OUT-003, OUT-004
		return exitOK
	}
	var b bytes.Buffer
	writeText(&b, facts, ctx, pred)
	stdout.Write(sanitizeOutput(b.Bytes())) // OUT-003, OUT-004
	return exitOK
}

func writeText(w io.Writer, f input.RepoFacts, c subclaim.Context, p subclaim.Prediction) {
	ctx := "event=" + c.Event
	if c.Ref != "" {
		ctx += " ref=" + c.Ref
	}
	if c.Environment != "" {
		ctx += " environment=" + c.Environment
	}
	fmt.Fprintf(w, "repo:     %s/%s\n", f.Owner, f.Repo)
	fmt.Fprintf(w, "context:  %s\n", ctx)
	fmt.Fprintf(w, "format:   %s [%s] %s\n", p.Decision.Format, p.Decision.Rule, p.Decision.Reason)
	switch p.Status {
	case subclaim.Predicted:
		fmt.Fprintf(w, "sub:      %s\n", p.Candidates[0])
	case subclaim.Ambiguous:
		fmt.Fprintln(w, "sub:      UNKNOWN, one of:")
		for _, c := range p.Candidates {
			fmt.Fprintf(w, "            %s\n", c)
		}
	default:
		fmt.Fprintln(w, "sub:      UNKNOWN (not predicted)")
	}
	notes := append(append([]string{}, p.Decision.Notes...), p.Notes...)
	for _, n := range notes {
		fmt.Fprintf(w, "note:     %s\n", n)
	}
}
