package iam

import "strings"

// ActionCovers reports whether some Allow statement, and whether some Deny
// statement, of p has an Action that covers action (TAG-001). Matching is the
// one of POL-004: case-insensitive, with * and ? wildcards. A statement
// without a readable Action (no Action, NotAction, a value that is not a
// string, a value over MaxCompareLen, or an exhausted glob budget) gives
// Unknown for its effect. Principals, conditions and every other element are
// not evaluated: the caller must say so.
func ActionCovers(p Policy, action string) (allow, deny Tri) {
	allow, deny = False, False
	b := NewBudget(DefaultGlobSteps)
	want := strings.ToLower(action)
	for _, s := range p.Statements {
		res := False
		switch {
		case !s.HasAction || s.ActionBad:
			res = Unknown
		default:
			for _, a := range s.Actions {
				if len(a) > MaxCompareLen {
					res = or(res, Unknown)
					continue
				}
				m, ok := b.glob(strings.ToLower(a), want)
				switch {
				case !ok:
					res = or(res, Unknown)
				case m:
					res = True
				}
			}
		}
		switch s.Effect {
		case "Allow":
			allow = or(allow, res)
		case "Deny":
			deny = or(deny, res)
		default:
			// POL-002: an Effect that is neither Allow nor Deny can be either.
			allow, deny = or(allow, and(res, Unknown)), or(deny, and(res, Unknown))
		}
	}
	return allow, deny
}
