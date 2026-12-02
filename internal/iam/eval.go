package iam

import (
	"fmt"
	"regexp"
	"strings"
)

// Tri is a three-valued result. UNKNOWN never turns into a match: AND and OR
// follow Kleene logic (EVAL-003).
type Tri int8

const (
	False Tri = iota
	True
	Unknown
)

func (t Tri) String() string {
	switch t {
	case True:
		return "true"
	case False:
		return "false"
	default:
		return "unknown"
	}
}

// MarshalText makes Tri readable in JSON.
func (t Tri) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

func and(a, b Tri) Tri {
	switch {
	case a == False || b == False:
		return False
	case a == Unknown || b == Unknown:
		return Unknown
	}
	return True
}

func or(a, b Tri) Tri {
	switch {
	case a == True || b == True:
		return True
	case a == Unknown || b == Unknown:
		return Unknown
	}
	return False
}

func not(a Tri) Tri {
	switch a {
	case True:
		return False
	case False:
		return True
	}
	return Unknown
}

func boolTri(b bool) Tri {
	if b {
		return True
	}
	return False
}

// Kind says whether a condition key is in the request context.
type Kind string

const (
	Present   Kind = "present"
	Absent    Kind = "absent"
	NotKnown  Kind = "unknown"
	Ambiguous Kind = "ambiguous" // present, with one of several possible values
)

// KeyValue is the request-context value of one condition key.
type KeyValue struct {
	Kind Kind `json:"kind"`
	// Values holds the single value (Present), the possible values
	// (Ambiguous), or the members of a multivalued key such as amr.
	Values []string `json:"values,omitempty"`
	Multi  bool     `json:"multi,omitempty"`
	Claim  string   `json:"claim,omitempty"` // the token claim the key maps to
	Rules  []string `json:"rules,omitempty"` // rules behind the claim value
	Notes  []string `json:"notes,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// Request supplies the value of a supported GitHub condition key, by the
// key's claim name as AWS lists it (for example "sub" or "aud").
type Request interface {
	Key(name string) KeyValue
}

// Provider is the GitHub OIDC provider host. Condition keys are this host, a
// colon, and the claim name (KEY-002).
const Provider = "token.actions.githubusercontent.com"

// KeyInfo describes one condition key AWS lists for GitHub tokens.
type KeyInfo struct {
	Multi bool // AWS documents the key as multivalued
}

// GitHubKeys are the keys AWS lists for GitHub (KEY-002): the Default tab
// (amr, aud, email, oaud, sub) and the GitHub tab of "Available keys for AWS
// OIDC federation".
var GitHubKeys = map[string]KeyInfo{
	"amr": {Multi: true}, "aud": {}, "email": {}, "oaud": {}, "sub": {},
	"actor": {}, "actor_id": {}, "job_workflow_ref": {}, "repository": {},
	"repository_id": {}, "repository_owner_id": {}, "workflow": {}, "ref": {},
	"environment": {}, "enterprise_id": {},
}

// githubKey returns the claim name for a supported key. Key names are not
// case-sensitive (KEY-001).
func githubKey(key string) (name string, info KeyInfo, ok bool) {
	k := strings.ToLower(key)
	prefix := Provider + ":"
	if !strings.HasPrefix(k, prefix) {
		return "", KeyInfo{}, false
	}
	name = strings.TrimPrefix(k, prefix)
	info, ok = GitHubKeys[name]
	return name, info, ok
}

// Verdict of a trust policy for one request.
type Verdict string

const (
	Allow       Verdict = "ALLOW"
	Deny        Verdict = "DENY"
	VerdictUnkn Verdict = "UNKNOWN"
)

// CondResult is the evaluation of one condition.
type CondResult struct {
	Condition
	Result Tri      `json:"result"`
	Rule   string   `json:"rule"`
	Reason string   `json:"reason,omitempty"`
	Value  KeyValue `json:"value"`
}

// StatementResult is the evaluation of one statement.
type StatementResult struct {
	Index           int          `json:"index"`
	Sid             string       `json:"sid,omitempty"`
	Effect          string       `json:"effect"`
	Applies         Tri          `json:"applies"`
	EffectReason    string       `json:"effect_reason,omitempty"`
	Principal       Tri          `json:"principal"`
	PrincipalReason string       `json:"principal_reason"`
	Action          Tri          `json:"action"`
	ActionReason    string       `json:"action_reason"`
	Unsupported     []string     `json:"unsupported,omitempty"`
	Conditions      []CondResult `json:"conditions,omitempty"`
	Notes           []string     `json:"notes,omitempty"`
}

// Result is the trust policy verdict for one request.
type Result struct {
	Verdict    Verdict           `json:"verdict"`
	Rule       string            `json:"rule"`
	Reason     string            `json:"reason"`
	Statements []StatementResult `json:"statements"`
}

const assumeAction = "sts:assumerolewithwebidentity"

var githubProviderARN = regexp.MustCompile(`^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):oidc-provider/token\.actions\.githubusercontent\.com$`)

// Evaluate applies the policy to one AssumeRoleWithWebIdentity request from a
// GitHub token (EVAL-001..004).
func Evaluate(p Policy, req Request) Result {
	res := Result{}
	var allowT, allowU, denyT, denyU []int
	for _, s := range p.Statements {
		sr := evalStatement(p, s, req)
		res.Statements = append(res.Statements, sr)
		switch {
		case sr.Effect == "Allow" && sr.Applies == True:
			allowT = append(allowT, s.Index)
		case sr.Effect == "Allow" && sr.Applies == Unknown:
			allowU = append(allowU, s.Index)
		case sr.Effect == "Deny" && sr.Applies == True:
			denyT = append(denyT, s.Index)
		case sr.Effect == "Deny" && sr.Applies == Unknown:
			denyU = append(denyU, s.Index)
		case sr.Effect != "Allow" && sr.Effect != "Deny" && sr.Applies != False:
			// An unrecognized Effect could be either; it blocks ALLOW and DENY alike.
			allowU = append(allowU, s.Index)
			denyU = append(denyU, s.Index)
		}
	}
	switch {
	case len(denyT) > 0:
		res.Verdict, res.Rule = Deny, "EVAL-001"
		res.Reason = "explicit deny: " + list(denyT) + " " + verb(denyT) + ", and an explicit deny overrides any allow"
	case len(denyU) > 0 && (len(allowT) > 0 || len(allowU) > 0):
		res.Verdict, res.Rule = VerdictUnkn, "EVAL-003"
		res.Reason = "Deny " + list(denyU) + " may apply; whether it does is unknown, so the result cannot be ALLOW"
	case len(allowT) > 0:
		res.Verdict, res.Rule = Allow, "EVAL-004"
		res.Reason = "Allow " + list(allowT) + " " + verb(allowT) + " and no Deny applies (trust policy only)"
	case len(allowU) > 0:
		res.Verdict, res.Rule = VerdictUnkn, "EVAL-003"
		res.Reason = "no Allow statement surely applies; whether " + list(allowU) + " applies is unknown"
	default:
		res.Verdict, res.Rule = Deny, "EVAL-002"
		res.Reason = "implicit deny: no Allow statement applies"
	}
	return res
}

func verb(idx []int) string {
	if len(idx) == 1 {
		return "applies"
	}
	return "apply"
}

func list(idx []int) string {
	parts := make([]string, len(idx))
	for i, n := range idx {
		parts[i] = fmt.Sprintf("#%d", n)
	}
	if len(parts) == 1 {
		return "statement " + parts[0]
	}
	return "statements " + strings.Join(parts, ", ")
}

func evalStatement(p Policy, s Statement, req Request) StatementResult {
	sr := StatementResult{Index: s.Index, Sid: s.Sid, Effect: s.Effect, Unsupported: s.Unsupported}
	applies := True
	if s.Effect != "Allow" && s.Effect != "Deny" {
		sr.EffectReason = "Effect must be Allow or Deny (case sensitive) [POL-002]"
	}
	sr.Principal, sr.PrincipalReason = evalPrincipal(p, s)
	applies = and(applies, sr.Principal)
	sr.Action, sr.ActionReason = evalAction(s)
	applies = and(applies, sr.Action)
	if len(s.Unsupported) > 0 {
		applies = and(applies, Unknown)
	}
	hasSub := false
	for _, c := range s.Conditions {
		cr := evalCondition(p, c, req)
		sr.Conditions = append(sr.Conditions, cr)
		applies = and(applies, cr.Result)
		if name, _, ok := githubKey(c.Key); ok && name == "sub" {
			hasSub = true
		}
	}
	sr.Applies = applies
	if s.Effect == "Allow" && sr.Principal == True && !hasSub {
		sr.Notes = append(sr.Notes, "IAM rejects creating or updating a trust policy for the GitHub provider "+
			"without a token.actions.githubusercontent.com:sub condition [POL-006]")
	}
	return sr
}

// evalPrincipal implements POL-003 and POL-007.
func evalPrincipal(pol Policy, s Statement) (Tri, string) {
	p := s.Principal
	switch {
	case !p.Present:
		return Unknown, "no Principal element [POL-003]"
	case p.Bad:
		return Unknown, "Principal has a value that is not a string [POL-003]"
	case p.Star:
		return Unknown, "a \"*\" principal is not evaluated [POL-003]"
	}
	result, reason := False, "no Federated principal for the GitHub OIDC provider [POL-003]"
	for _, f := range p.Federated {
		m := githubProviderARN.FindStringSubmatch(f)
		switch {
		case m != nil:
			r, why := sameAccount(pol.RoleARN, m[1], m[2])
			if r == True {
				return True, why
			}
			result, reason = or(result, r), why
		case strings.Contains(f, ":oidc-provider/"+Provider+"/"):
			result, reason = or(result, Unknown), "Federated provider with a custom GitHub issuer path is not modeled [POL-003]"
		case strings.EqualFold(f, Provider):
			result, reason = or(result, Unknown), "Federated value is the provider host, not its ARN [POL-003]"
		}
	}
	if result == False && s.Effect != "Allow" {
		// In a Deny (or an unrecognized Effect), a principal oidcwhy does not
		// model might still cover the request, so it cannot rule the statement out.
		return Unknown, "principal not modeled; in a Deny it cannot be ruled out [POL-003]"
	}
	return result, reason
}

var roleAccount = regexp.MustCompile(`^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):role/`)

// sameAccount implements POL-007: the provider ARN must be in the role's
// partition and account. Without the role ARN the account cannot be checked.
func sameAccount(roleARN, partition, account string) (Tri, string) {
	if roleARN == "" {
		return Unknown, "the role's account is unknown, so the provider ARN's account (" + account +
			") cannot be checked; pass get-role output (Role.Arn) or --role-arn [POL-007]"
	}
	m := roleAccount.FindStringSubmatch(roleARN)
	if m == nil {
		return Unknown, "the role ARN cannot be read [POL-007]"
	}
	if m[1] != partition || m[2] != account {
		return Unknown, "the provider ARN is in account " + account + " (" + partition + "), the role in account " +
			m[2] + " (" + m[1] + "); the docs do not say how STS treats that [POL-007]"
	}
	return True, "Federated GitHub OIDC provider in the role's account [POL-003 POL-007]"
}

// evalAction implements POL-004.
func evalAction(s Statement) (Tri, string) {
	switch {
	case !s.HasAction:
		return Unknown, "no Action element [POL-004]"
	case s.ActionBad:
		return Unknown, "Action has a value that is not a string [POL-004]"
	}
	for _, a := range s.Actions {
		if glob(strings.ToLower(a), assumeAction) {
			return True, "matches sts:AssumeRoleWithWebIdentity [POL-004]"
		}
	}
	return False, "does not include sts:AssumeRoleWithWebIdentity [POL-004]"
}

// operator is a parsed condition operator name.
type operator struct {
	set      string // "", "ForAllValues" or "ForAnyValue"
	base     string
	ifExists bool
	negated  bool
	fold     bool
	like     bool
	null     bool
}

var stringBases = map[string]operator{
	"StringEquals":              {},
	"StringNotEquals":           {negated: true},
	"StringEqualsIgnoreCase":    {fold: true},
	"StringNotEqualsIgnoreCase": {negated: true, fold: true},
	"StringLike":                {like: true},
	"StringNotLike":             {negated: true, like: true},
}

// parseOperator recognizes the operators of COND-002, COND-005..007.
// Operator names are matched exactly; other spellings are not documented.
func parseOperator(name string) (operator, bool) {
	if name == "Null" {
		return operator{base: "Null", null: true}, true
	}
	op := operator{}
	rest := name
	for _, q := range []string{"ForAllValues", "ForAnyValue"} {
		if strings.HasPrefix(rest, q+":") {
			op.set, rest = q, strings.TrimPrefix(rest, q+":")
		}
	}
	if strings.HasSuffix(rest, "IfExists") {
		op.ifExists, rest = true, strings.TrimSuffix(rest, "IfExists")
	}
	b, ok := stringBases[rest]
	if !ok {
		return operator{}, false
	}
	if op.set != "" && op.ifExists {
		// The docs do not say how a set operator combines with IfExists.
		return operator{}, false
	}
	b.set, b.base, b.ifExists = op.set, rest, op.ifExists
	return b, true
}

func evalCondition(p Policy, c Condition, req Request) CondResult {
	cr := CondResult{Condition: c, Result: Unknown}
	if c.Problem != "" {
		cr.Rule, cr.Reason = "COND-009", c.Problem
		return cr
	}
	op, ok := parseOperator(c.Operator)
	if !ok {
		cr.Rule = "COND-010"
		cr.Reason = "operator " + c.Operator + " is not supported; AWS lists the GitHub keys as working with string operators"
		return cr
	}
	name, info, ok := githubKey(c.Key)
	if !ok {
		cr.Rule = "KEY-003"
		if strings.HasPrefix(strings.ToLower(c.Key), Provider+":") {
			cr.Reason = "AWS does not list this claim as a condition key for GitHub; what STS does with it is not documented"
		} else {
			cr.Reason = "this key is not a GitHub OIDC condition key; oidcwhy does not model it"
		}
		return cr
	}
	kv := req.Key(name)
	kv.Multi = info.Multi
	cr.Value = kv
	cr.Result, cr.Rule, cr.Reason = apply(p, op, c.Values, kv)
	return cr
}

// apply evaluates one operator against the key's value.
func apply(p Policy, op operator, policyVals []string, kv KeyValue) (Tri, string, string) {
	if op.null {
		return applyNull(policyVals, kv)
	}
	switch kv.Kind {
	case NotKnown:
		return Unknown, "KEY-004", "the claim value is unknown"
	case Absent:
		switch {
		case op.set == "ForAllValues":
			return True, "COND-007", "ForAllValues is true when the key is not in the request"
		case op.set == "ForAnyValue":
			return False, "COND-007", "ForAnyValue is false when the key is not in the request"
		case op.ifExists:
			return True, "COND-005", "IfExists is true when the key is not in the request"
		case op.negated:
			return True, "COND-004", "a negated operator is true when the key is not in the request"
		}
		return False, "COND-004", "the key is not in the request, so the condition is false"
	}
	if kv.Multi {
		if op.set == "" {
			return Unknown, "COND-007", "multivalued key used without ForAllValues or ForAnyValue"
		}
		if len(kv.Values) == 0 {
			return Unknown, "COND-007", "the multivalued key has no values; the docs do not say how that compares"
		}
		res := boolTri(op.set == "ForAllValues")
		for _, m := range kv.Values {
			r := base(p, op, policyVals, m)
			if op.set == "ForAllValues" {
				res = and(res, r)
			} else {
				res = or(res, r)
			}
		}
		return res, "COND-007", ""
	}
	if op.set != "" {
		return Unknown, "COND-007", "AWS says not to use " + op.set + " with single-valued keys and does not document the result"
	}
	rule := "COND-002"
	if op.like {
		rule = "COND-003"
	}
	if op.ifExists {
		rule = "COND-005"
	}
	if len(kv.Values) == 0 {
		return Unknown, "KEY-004", "the claim has no value"
	}
	// One value, or one of several possible values (ambiguous prediction):
	// the result is known only if every possibility agrees.
	var res Tri
	for i, v := range kv.Values {
		r := base(p, op, policyVals, v)
		if i == 0 {
			res = r
		} else if r != res {
			res = Unknown
		}
	}
	if res == Unknown {
		return Unknown, rule, unknownReason(p, op, policyVals, kv)
	}
	return res, rule, ""
}

// base compares one request value with the policy values: OR for positive
// operators, NOR for negated ones (COND-001).
func base(p Policy, op operator, policyVals []string, v string) Tri {
	m := False
	for _, pv := range policyVals {
		m = or(m, match(p, op, pv, v))
	}
	if op.negated {
		return not(m)
	}
	return m
}

// MaxCompareLen bounds the length of a policy value or claim value that is
// compared; longer values evaluate to UNKNOWN (EXP-003).
const MaxCompareLen = 2048

func hasVariable(p Policy, pv string) bool {
	return p.Version == "2012-10-17" && strings.Contains(pv, "${")
}

func match(p Policy, op operator, pv, v string) Tri {
	if hasVariable(p, pv) {
		return Unknown // policy variable (COND-008)
	}
	if len(pv) > MaxCompareLen || len(v) > MaxCompareLen {
		return Unknown
	}
	switch {
	case op.like:
		return boolTri(glob(pv, v))
	case op.fold:
		if !isASCII(pv) || !isASCII(v) {
			return Unknown
		}
		return boolTri(strings.EqualFold(pv, v))
	default:
		return boolTri(pv == v)
	}
}

func unknownReason(p Policy, op operator, policyVals []string, kv KeyValue) string {
	for _, pv := range policyVals {
		if hasVariable(p, pv) {
			return "a policy value uses a policy variable (${...}), which oidcwhy does not resolve"
		}
		if len(pv) > MaxCompareLen {
			return fmt.Sprintf("a policy value is longer than %d characters", MaxCompareLen)
		}
	}
	for _, v := range kv.Values {
		if len(v) > MaxCompareLen {
			return fmt.Sprintf("the claim value is longer than %d characters", MaxCompareLen)
		}
	}
	if op.fold {
		return "case-insensitive comparison of non-ASCII text is not documented"
	}
	if kv.Kind == Ambiguous {
		return "the result depends on which of the possible claim values GitHub sends"
	}
	return "the result cannot be decided offline"
}

// applyNull implements COND-006.
func applyNull(policyVals []string, kv KeyValue) (Tri, string, string) {
	if kv.Kind == NotKnown {
		return Unknown, "COND-006", "whether the claim is in the token is unknown"
	}
	present := kv.Kind != Absent
	res := False
	for _, pv := range policyVals {
		switch pv {
		case "true":
			res = or(res, boolTri(!present))
		case "false":
			res = or(res, boolTri(present))
		default:
			res = or(res, Unknown)
		}
	}
	return res, "COND-006", ""
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// glob matches the whole string s against pattern, where * matches any
// sequence of characters and ? matches exactly one (COND-003). It backtracks
// only to the last *, so the cost is at most len(pattern) × len(s); inputs
// are bounded by MaxCompareLen. Runs over runes.
func glob(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	pi, ti := 0, 0
	star, mark := -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// Weight is the evaluation cost of one request against the policy, used to
// bound work before evaluating many contexts (EXP-003).
func (p Policy) Weight() int {
	w := 0
	for _, s := range p.Statements {
		w += 1 + len(s.Actions)
		for _, c := range s.Conditions {
			w += 1 + len(c.Values)
		}
	}
	return w
}

// Compare applies a single-valued string operator to one request value. It
// returns Unknown for operators it cannot apply that way (Null, set operators,
// unsupported operators).
func Compare(p Policy, operator string, policyVals []string, v string) Tri {
	op, ok := parseOperator(operator)
	if !ok || op.null || op.set != "" {
		return Unknown
	}
	return base(p, op, policyVals, v)
}

// Cost is an upper bound on the comparison steps Evaluate performs for req:
// for every condition, the sum over policy values and claim values of
// (len(policy value)+1) × (len(claim value)+1), which bounds glob matching,
// plus the same for actions. It saturates at limit+1, so it cannot overflow
// (EXP-003). It reads only lengths.
func (p Policy) Cost(req Request, limit int) int {
	cost := 0
	add := func(a, b int) bool {
		if a > 0 && b > (limit-cost)/a {
			cost = limit + 1
			return false
		}
		cost += a * b
		return true
	}
	for _, s := range p.Statements {
		for _, a := range s.Actions {
			if !add(len(a)+1, len(assumeAction)+1) {
				return cost
			}
		}
		for _, c := range s.Conditions {
			pl := 0
			for _, v := range c.Values {
				pl += len(v) + 1
			}
			vl := 1
			if name, _, ok := githubKey(c.Key); ok {
				for _, v := range req.Key(name).Values {
					vl += len(v) + 1
				}
			}
			if !add(pl+1, vl) {
				return cost
			}
		}
	}
	return cost
}
