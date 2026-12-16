package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/p3rformative/oidcwhy/internal/claims"
	"github.com/p3rformative/oidcwhy/internal/input"
	"github.com/p3rformative/oidcwhy/internal/workflow"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func loadWorkflow(path string) (workflow.Workflow, error) {
	data, err := input.ReadFile(path)
	if err != nil {
		return workflow.Workflow{}, err
	}
	return workflow.Parse(data, path)
}

func runClaims(args []string, realStdout, stderr io.Writer) int {
	out := &cappedBuffer{}
	code := claimsTo(args, out, realStdout, stderr)
	if code == exitInput {
		return code
	}
	if err := out.flush(realStdout); err != nil {
		fmt.Fprintln(stderr, "oidcwhy claims:", err)
		return exitInput
	}
	return code
}

func claimsTo(args []string, stdout, realStdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("claims", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // flag errors quote the argument; print our own message
	var wfPaths, calledArgs multiFlag
	fs.Var(&wfPaths, "workflow", "workflow file (repeatable)")
	fs.Var(&calledArgs, "called", "reusable workflow as USES=FILE, where USES is the exact uses: string (repeatable)")
	factsPath := fs.String("repo-facts", "", "repo facts file (JSON or YAML) for the calling repository")
	ref := fs.String("ref", "", "full git ref to use wherever the workflow does not decide it")
	format := fs.String("format", "text", "output format: text or json")
	fork := fs.Bool("pr-from-fork", false, "describe pull request events as pull requests from a fork (FORK-001)")
	fail := func(msg any) int { fmt.Fprintln(stderr, "oidcwhy claims:", msg); return exitInput }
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
	case len(wfPaths) == 0:
		return fail("at least one --workflow is required")
	case *factsPath == "":
		return fail("--repo-facts is required")
	case *format != "text" && *format != "json":
		return fail("--format must be text or json")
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
	if *format == "json" {
		if err := writeClaimsJSON(stdout, facts.Owner+"/"+facts.Repo, ctxs); err != nil {
			return fail(err)
		}
		return exitOK
	}
	writeClaimsText(stdout, ctxs)
	return exitOK
}

// writeClaimsJSON writes the same bytes as json.Encoder with a two-space
// indent, one context at a time, and stops at the first write error. With a
// cappedBuffer that is the output cap, so a report over the cap is never
// built whole in memory (B4).
func writeClaimsJSON(w io.Writer, repo string, ctxs []claims.Context) error {
	r, err := json.Marshal(repo)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "{\n  \"repo\": %s,\n  \"contexts\": ", r); err != nil {
		return err
	}
	switch {
	case ctxs == nil:
		_, err = io.WriteString(w, "null")
	case len(ctxs) == 0:
		_, err = io.WriteString(w, "[]")
	default:
		_, err = io.WriteString(w, "[\n")
		for i := 0; err == nil && i < len(ctxs); i++ {
			var b []byte
			if b, err = json.MarshalIndent(ctxs[i], "    ", "  "); err != nil {
				break
			}
			sep := ",\n"
			if i == len(ctxs)-1 {
				sep = "\n"
			}
			_, err = io.WriteString(w, "    "+string(b)+sep)
		}
		if err == nil {
			_, err = io.WriteString(w, "  ]")
		}
	}
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, "\n}\n")
	return err
}

func writeClaimsText(w io.Writer, ctxs []claims.Context) {
	if len(ctxs) == 0 {
		fmt.Fprintln(w, "no job contexts (workflows that only declare workflow_call get their claims from the caller)")
		return
	}
	for i, c := range ctxs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		job := c.Job
		if c.CalledJob != "" {
			job += " -> " + c.CalledJob
		}
		fmt.Fprintf(w, "%s  job %s  event %s%s\n", c.Workflow, job, c.Event, forkLabel(c))
		if c.Uses != "" {
			fmt.Fprintf(w, "  uses                 %s\n", clip(c.Uses))
		}
		fmt.Fprintf(w, "  id-token             %s [%s]\n", c.IDToken, c.IDTokenRule)
		for _, name := range claims.Names {
			v := c.Claims[name]
			rules := "[" + strings.Join(v.Rules, " ") + "]"
			if v.Status != claims.Predicted && len(v.Notes) > 0 {
				rules += " (" + strings.Join(v.Notes, "; ") + ")"
			}
			switch v.Status {
			case claims.Predicted:
				fmt.Fprintf(w, "  %-20s %s %s\n", name, clip(v.Values[0]), rules)
			case claims.Ambiguous:
				fmt.Fprintf(w, "  %-20s one of %s %s\n", name, clipList(v.Values, " | "), rules)
			case claims.Absent:
				fmt.Fprintf(w, "  %-20s (absent) %s\n", name, rules)
			default:
				fmt.Fprintf(w, "  %-20s UNKNOWN %s\n", name, rules)
			}
		}
		for _, n := range c.Notes {
			fmt.Fprintf(w, "  note: %s\n", n)
		}
	}
}

// forkLabel marks the header of a context that describes a pull request from
// a fork (FORK-001). It is empty otherwise, so the output without
// --pr-from-fork does not change.
func forkLabel(c claims.Context) string {
	if c.PRFromFork {
		return "  pull request from a fork"
	}
	return ""
}
