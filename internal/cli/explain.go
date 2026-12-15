package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/explain"
	"github.com/p3rformative/oidcwhy/internal/iam"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

const exitFindings = 1

// principalInferenceNote is printed when a Deny can apply only through "*"
// (POL-003). It names the verdict only when the Deny surely applies: a Deny
// that may apply makes the result UNKNOWN (EVAL-003), not DENY.
func principalInferenceNote(applies iam.Tri) string {
	const base = "AWS does not explicitly document that this Deny covers the caller of AssumeRoleWithWebIdentity; " +
		"oidcwhy reads \"*\" as all principals, "
	if applies == iam.True {
		return base + "so this Deny applies and the verdict is DENY [POL-003]"
	}
	return base + "so this Deny may apply and the result cannot be ALLOW [POL-003]"
}

const scopeNote = "scope: trust policy only. The OIDC provider's audience list, SCPs, RCPs\n" +
	"and other policy types are not checked [EXP-002]"

func runExplain(args []string, realStdout, stderr io.Writer) int {
	out := &cappedBuffer{}
	code := explainTo(args, out, realStdout, stderr)
	if code == exitInput {
		return code
	}
	if err := out.flush(realStdout); err != nil {
		fmt.Fprintln(stderr, "oidcwhy explain:", err)
		return exitInput
	}
	return code
}

// explainTo writes the report to stdout (a capped buffer); help goes to
// realStdout directly.
func explainTo(args []string, stdout io.Writer, realStdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // flag errors quote the argument; print our own message
	var wfPaths, calledArgs multiFlag
	fs.Var(&wfPaths, "workflow", "workflow file (repeatable)")
	fs.Var(&calledArgs, "called", "reusable workflow as USES=FILE (repeatable)")
	factsPath := fs.String("repo-facts", "", "repo facts file (JSON or YAML)")
	ref := fs.String("ref", "", "full git ref to use wherever the workflow does not decide it")
	policyPath := fs.String("policy", "", "trust policy JSON, aws iam get-role output, or terraform show -json output")
	tfAddress := fs.String("tf-address", "", "aws_iam_role address in terraform show -json output")
	format := fs.String("format", "text", "text, json or sarif")
	claimsPath := fs.String("claims", "", "decoded claims (JSON or YAML), never a token")
	roleARN := fs.String("role-arn", "", "ARN of the role the trust policy belongs to (checks the provider's account)")
	fork := fs.Bool("pr-from-fork", false, "describe pull request events as pull requests from a fork (FORK-001)")
	fail := func(msg any) int { fmt.Fprintln(stderr, "oidcwhy explain:", msg); return exitInput }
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
	case *policyPath == "":
		return fail("--policy is required")
	case *claimsPath != "" && (len(wfPaths) > 0 || len(calledArgs) > 0 || *factsPath != "" || *ref != "" || *fork):
		return fail("--claims cannot be combined with --workflow, --called, --repo-facts, --ref or --pr-from-fork")
	case *claimsPath == "" && len(wfPaths) == 0:
		return fail("pass --workflow (with --repo-facts) or --claims")
	case *claimsPath == "" && *factsPath == "":
		return fail("--repo-facts is required with --workflow")
	case *format != "text" && *format != "json" && *format != "sarif":
		return fail("--format must be text, json or sarif")
	}
	pdata, err := input.ReadFile(*policyPath)
	if err != nil {
		return fail(fmt.Sprintf("--policy: %v", err))
	}
	pol, err := iam.ParsePolicyInput(pdata, *tfAddress)
	if err != nil {
		return fail(fmt.Sprintf("--policy: %v", err))
	}
	if *roleARN != "" {
		switch {
		case !iam.ValidRoleARN(*roleARN):
			return fail("--role-arn must be an IAM role ARN (arn:aws:iam::ACCOUNT:role/NAME)")
		case pol.RoleARNRaw != "" && pol.RoleARNRaw != *roleARN:
			return fail("--role-arn does not match the role ARN in --policy (Role.Arn, or arn in the Terraform output)")
		}
		pol.RoleARN = *roleARN
	}

	if *claimsPath != "" {
		c, err := input.LoadClaims(*claimsPath)
		if err != nil {
			return fail(fmt.Sprintf("--claims: %v", err))
		}
		r, err := explain.Claims(pol, c)
		if err != nil {
			return fail(err)
		}
		if *format != "text" {
			rep := report{claims: true, policyPath: *policyPath, pol: pol, outs: []explain.Outcome{{Result: &r}}}
			return rep.write(stdout, *format)
		}
		fmt.Fprintln(stdout, "decoded claims")
		writeResult(stdout, pol, r)
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, scopeNote)
		if r.Verdict != iam.Allow {
			return exitFindings
		}
		return exitOK
	}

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
	ctxs, err := claims.Predict(facts, wfs, claims.Options{Ref: *ref, Called: called, PRFromFork: *fork})
	if err != nil {
		return fail(err)
	}
	outs, err := explain.Contexts(pol, ctxs)
	if err != nil {
		return fail(err)
	}
	if *format != "text" {
		rep := report{policyPath: *policyPath, pol: pol, outs: outs}
		return rep.write(stdout, *format)
	}
	if len(outs) == 0 {
		fmt.Fprintln(stdout, "no job contexts (workflows that only declare workflow_call get their claims from the caller)")
		return exitOK
	}
	for i, o := range outs {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		writeContextHeader(stdout, o.Context)
		if o.Result == nil {
			fmt.Fprintf(stdout, "  verdict    SKIPPED [EXP-001] %s\n", o.Skipped)
		} else {
			writeResult(stdout, pol, *o.Result)
		}
		for _, n := range o.Context.Notes {
			fmt.Fprintf(stdout, "  note: %s\n", n)
		}
	}
	s := explain.Summarize(outs)
	fmt.Fprintln(stdout)
	noun := "contexts"
	if len(outs) == 1 {
		noun = "context"
	}
	fmt.Fprintf(stdout, "summary: %d %s: %d ALLOW, %d DENY, %d UNKNOWN, %d skipped\n",
		len(outs), noun, s.Allow, s.Deny, s.Unknown, s.Skipped)
	if s.BudgetExhausted > 0 {
		fmt.Fprintf(stdout, "budget: the glob step budget ran out; %d of the UNKNOWN results are UNKNOWN because of it [EXP-003]\n",
			s.BudgetExhausted)
	}
	fmt.Fprintln(stdout, scopeNote)
	if s.Deny+s.Unknown > 0 {
		return exitFindings
	}
	return exitOK
}

func writeContextHeader(w io.Writer, c claims.Context) {
	job := c.Job
	if c.CalledJob != "" {
		job += " -> " + c.CalledJob
	}
	h := fmt.Sprintf("%s  job %s  event %s%s", c.Workflow, job, c.Event, forkLabel(c))
	if v := c.Claims["ref"]; v.Status == claims.Predicted {
		h += "  ref " + clip(v.Values[0])
	}
	if v := c.Claims["environment"]; v.Status == claims.Predicted {
		h += "  environment " + clip(v.Values[0])
	}
	fmt.Fprintln(w, h)
	if c.Uses != "" {
		fmt.Fprintf(w, "  uses       %s\n", clip(c.Uses))
	}
	fmt.Fprintf(w, "  id-token   %s [%s]\n", c.IDToken, c.IDTokenRule)
}

func triWord(t iam.Tri) string {
	switch t {
	case iam.True:
		return "match"
	case iam.False:
		return "NO MATCH"
	}
	return "UNKNOWN"
}

func writeResult(w io.Writer, p iam.Policy, r iam.Result) {
	fmt.Fprintf(w, "  verdict    %s [%s] %s\n", r.Verdict, r.Rule, r.Reason)
	for _, s := range r.Statements {
		name := fmt.Sprintf("#%d", s.Index)
		if s.Sid != "" {
			name += " " + s.Sid
		}
		state := map[iam.Tri]string{iam.True: "applies", iam.False: "does not apply", iam.Unknown: "may apply (unknown)"}[s.Applies]
		fmt.Fprintf(w, "  statement  %s (%s): %s\n", name, s.Effect, state)
		if s.EffectReason != "" {
			fmt.Fprintf(w, "    effect     UNKNOWN %s\n", s.EffectReason)
		}
		// The inference matters only if the Deny can apply at all.
		inferred := s.PrincipalInferred && s.Applies != iam.False
		if s.Principal != iam.True || inferred {
			fmt.Fprintf(w, "    principal  %s %s\n", triWord(s.Principal), s.PrincipalReason)
		}
		if inferred {
			fmt.Fprintf(w, "      [INF]    %s\n", principalInferenceNote(s.Applies))
		}
		if s.Action != iam.True {
			fmt.Fprintf(w, "    action     %s %s\n", triWord(s.Action), s.ActionReason)
		}
		for _, u := range s.Unsupported {
			fmt.Fprintf(w, "    element    UNKNOWN %s [POL-005]\n", u)
		}
		for _, c := range s.Conditions {
			fmt.Fprintf(w, "    condition  %s %s  %s [%s]\n", c.Operator, c.Key, triWord(c.Result), c.Rule)
			// Details for conditions that do not match, and for the conditions
			// of a Deny that applies (they show why it applies).
			if c.Result == iam.True && (s.Effect != "Deny" || s.Applies != iam.True) {
				continue
			}
			if len(c.Values) > 0 {
				fmt.Fprintf(w, "      policy   %s\n", clipList(c.Values, " | "))
			}
			if c.Value.Kind != "" {
				fmt.Fprintf(w, "      claim    %s\n", claimText(c.Value))
			}
			if c.Value.Reason != "" {
				fmt.Fprintf(w, "      basis    %s\n", c.Value.Reason)
			}
			if h := explain.SubFormatHint(p, c); h != "" {
				fmt.Fprintf(w, "      why      %s\n", h)
			}
			for _, n := range c.Value.Notes {
				fmt.Fprintf(w, "      note     %s\n", n)
			}
			if c.Reason != "" {
				fmt.Fprintf(w, "      result   %s\n", c.Reason)
			}
		}
		for _, n := range s.Notes {
			fmt.Fprintf(w, "    note: %s\n", n)
		}
	}
	if r.BudgetExhausted {
		fmt.Fprintf(w, "  note: the run's glob step budget (%d steps) ran out; comparisons after that point are UNKNOWN [EXP-003]\n",
			iam.DefaultGlobSteps)
	}
}

func claimText(v iam.KeyValue) string {
	rules := ""
	if len(v.Rules) > 0 {
		rules = " [" + strings.Join(v.Rules, " ") + "]"
	}
	switch v.Kind {
	case iam.Present:
		if v.Multi || len(v.Values) != 1 {
			return "[" + clipList(v.Values, ", ") + "]" + rules
		}
		return clip(v.Values[0]) + rules
	case iam.Ambiguous:
		return "one of " + clipList(v.Values, " | ") + rules
	case iam.Absent:
		return "(not in the token)" + rules
	}
	return "UNKNOWN" + rules
}
