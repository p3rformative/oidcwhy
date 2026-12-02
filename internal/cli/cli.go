// Package cli implements the oidcwhy command line.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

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

const usage = `oidcwhy: which claim fails, and why.

Usage:
  oidcwhy sub --repo-facts FILE --event EVENT [--ref REF] [--environment NAME] [--format text|json]
  oidcwhy claims --workflow FILE [--workflow FILE ...] --repo-facts FILE [--called USES=FILE ...] [--ref REF] [--format text|json]
  oidcwhy explain --policy FILE [--role-arn ARN] --workflow FILE [--workflow FILE ...] --repo-facts FILE [--called USES=FILE ...] [--ref REF]
  oidcwhy explain --policy FILE [--role-arn ARN] --claims FILE
  oidcwhy version

Commands:
  sub       Predict the default OIDC "sub" claim for one job context.
  claims    Predict a documented subset of the OIDC claims of every job x trigger x
            environment x ref in workflows (at most 10,000 contexts per run).
  explain   Check those claims, or decoded claims from --claims (never a token),
            against an IAM trust policy, using a documented subset of IAM. Says which
            condition fails and why. Without the role's ARN (--role-arn, or
            Role.Arn in get-role output) the provider's account cannot be checked
            and the result is UNKNOWN. Text output only. Exit 0 if every checked
            context is ALLOW, 1 if any is DENY or UNKNOWN, 2 on an input error.
  version   Print the version.

Planned, not in this build: JSON and SARIF output for "explain", and lint rules.
`

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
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
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Repo    string              `json:"repo"`
			Context subclaim.Context    `json:"context"`
			Result  subclaim.Prediction `json:"result"`
		}{facts.Owner + "/" + facts.Repo, ctx, pred}); err != nil {
			fmt.Fprintln(stderr, "oidcwhy sub:", err)
			return exitInput
		}
		return exitOK
	}
	writeText(stdout, facts, ctx, pred)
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
