package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/lint"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

const lintScopeNote = "scope: warnings about inputs oidcwhy cannot evaluate or that GitHub changes. A warning never\n" +
	"changes a verdict, and this is not a security review [LINT-001 to LINT-004]"

// lintTagsScopeNote replaces lintScopeNote with --session-tags.
const lintTagsScopeNote = "scope: warnings about inputs oidcwhy cannot evaluate or that GitHub changes. A warning never\n" +
	"changes a verdict, and this is not a security review [LINT-001 to LINT-004, TAG-001, TAG-002]"

func runLint(args []string, realStdout, stderr io.Writer) int {
	out := &cappedBuffer{}
	code := lintTo(args, out, realStdout, stderr)
	if code == exitInput {
		return code
	}
	if err := out.flush(realStdout); err != nil {
		fmt.Fprintln(stderr, "oidcwhy lint:", err)
		return exitInput
	}
	return code
}

func lintTo(args []string, stdout, realStdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // flag errors quote the argument; print our own message
	var wfPaths, calledArgs multiFlag
	fs.Var(&wfPaths, "workflow", "workflow file (repeatable)")
	fs.Var(&calledArgs, "called", "reusable workflow as USES=FILE (repeatable)")
	factsPath := fs.String("repo-facts", "", "repo facts file (JSON or YAML)")
	policyPath := fs.String("policy", "", "trust policy JSON, aws iam get-role output, or terraform show -json output")
	tfAddress := fs.String("tf-address", "", "aws_iam_role address in terraform show -json output")
	tags := fs.Bool("session-tags", false, "also check session tags of configure-aws-credentials steps (TAG-001, TAG-002)")
	fail := func(msg any) int { fmt.Fprintln(stderr, "oidcwhy lint:", msg); return exitInput }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(realStdout, usage)
			return exitOK
		}
		return fail("invalid or unknown flag; run \"oidcwhy help\"")
	}
	switch {
	case fs.NArg() > 0:
		return fail("unexpected argument(s); use flags only")
	case *policyPath == "" && len(wfPaths) == 0:
		return fail("pass --policy, --workflow (with --repo-facts), or both")
	case len(wfPaths) == 0 && (len(calledArgs) > 0 || *factsPath != ""):
		return fail("--called and --repo-facts need --workflow")
	case len(wfPaths) > 0 && *factsPath == "":
		return fail("--repo-facts is required with --workflow")
	case *tags && len(wfPaths) == 0:
		return fail("--session-tags needs --workflow")
	}

	var findings []lint.Finding
	var polp *iam.Policy
	if *policyPath != "" {
		data, err := input.ReadFile(*policyPath)
		if err != nil {
			return fail(fmt.Sprintf("--policy: %v", err))
		}
		pol, err := iam.ParsePolicyInput(data, *tfAddress)
		if err != nil {
			return fail(fmt.Sprintf("--policy: %v", err))
		}
		findings = append(findings, lint.Policy(pol)...)
		polp = &pol
	}
	if len(wfPaths) > 0 {
		facts, err := input.LoadRepoFacts(*factsPath)
		if err != nil {
			return fail(err)
		}
		var wfs []workflow.Workflow
		for i, p := range wfPaths {
			w, err := loadWorkflow(p)
			if err != nil {
				return fail(fmt.Sprintf("--workflow #%d: %v", i+1, err))
			}
			wfs = append(wfs, w)
		}
		called := map[string]workflow.Workflow{}
		for i, a := range calledArgs {
			uses, file, ok := strings.Cut(a, "=")
			if !ok || uses == "" || file == "" {
				return fail(fmt.Sprintf("--called #%d must be USES=FILE", i+1))
			}
			w, err := loadWorkflow(file)
			if err != nil {
				return fail(fmt.Sprintf("--called #%d: %v", i+1, err))
			}
			called[uses] = w
		}
		ctxs, err := claims.Predict(facts, wfs, claims.Options{Called: called})
		if err != nil {
			return fail(err)
		}
		findings = append(findings, lint.Contexts(ctxs)...)
		if *tags {
			findings = append(findings, lint.SessionTags(ctxs, polp)...)
		}
	}

	for _, f := range findings {
		fmt.Fprintf(stdout, "%s warning: %s\n", f.Rule, clip(f.Where))
		fmt.Fprintf(stdout, "  at       %s\n", clip(f.Subject))
		fmt.Fprintf(stdout, "  message  %s\n\n", wrap(f.Message, 88, "           "))
	}
	noun := "warnings"
	if len(findings) == 1 {
		noun = "warning"
	}
	scope := lintScopeNote
	if *tags {
		scope = lintTagsScopeNote
	}
	fmt.Fprintf(stdout, "summary: %d %s\n%s\n", len(findings), noun, scope)
	if len(findings) > 0 {
		return exitFindings
	}
	return exitOK
}

// wrap breaks fixed message text at width columns; continuation lines start
// with indent.
func wrap(s string, width int, indent string) string {
	var b strings.Builder
	col := 0
	for i, w := range strings.Fields(s) {
		switch {
		case i == 0:
		case col+1+len(w) > width:
			b.WriteString("\n" + indent)
			col = 0
		default:
			b.WriteByte(' ')
			col++
		}
		b.WriteString(w)
		col += len(w)
	}
	return b.String()
}
