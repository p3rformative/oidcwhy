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

// ProviderClaim reports whether key is a condition key of the GitHub OIDC
// provider (token.actions.githubusercontent.com:NAME, case-insensitive,
// KEY-001), the claim name in lower case, and whether AWS lists it (KEY-002).
func ProviderClaim(key string) (name string, listed, ok bool) {
	k := strings.ToLower(key)
	if !strings.HasPrefix(k, Provider+":") {
		return "", false, false
	}
	name = strings.TrimPrefix(k, Provider+":")
	_, listed = GitHubKeys[name]
	return name, listed, true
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
	Index           int    `json:"index"`
	Sid             string `json:"sid,omitempty"`
	Effect          string `json:"effect"`
	Applies         Tri    `json:"applies"`
	EffectReason    string `json:"effect_reason,omitempty"`
	Principal       Tri    `json:"principal"`
	PrincipalReason string `json:"principal_reason"`
	// PrincipalInferred is true when a Deny applies to the caller only through
	// a "*" principal. AWS does not document that case for
	// AssumeRoleWithWebIdentity; the verdict is unchanged (POL-003).
	PrincipalInferred bool         `json:"principal_inferred,omitempty"`
	Action            Tri          `json:"action"`
	ActionReason      string       `json:"action_reason"`
	Unsupported       []string     `json:"unsupported,omitempty"`
	Conditions        []CondResult `json:"conditions,omitempty"`
	Notes             []string     `json:"notes,omitempty"`
}

// Result is the trust policy verdict for one request.
type Result struct {
	Verdict    Verdict           `json:"verdict"`
	Rule       string            `json:"rule"`
	Reason     string            `json:"reason"`
	Statements []StatementResult `json:"statements"`
	// BudgetExhausted is true when the run's glob step budget ran out and at
	// least one comparison in this evaluation was left UNKNOWN (EXP-003).
	BudgetExhausted bool `json:"budget_exhausted,omitempty"`
}

const assumeAction = "sts:assumerolewithwebidentity"

// githubProviderARN is the exact ARN of the GitHub OIDC provider in one of
// the three documented partitions (POL-003, POL-007). The host is
// case-sensitive.
var githubProviderARN = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::([0-9]{12}):oidc-provider/token\.actions\.githubusercontent\.com$`)

// otherProviderARN is a well-formed OIDC or SAML provider ARN; used only
// after the GitHub ARN and anything mentioning githubusercontent.com have
// been handled.
var otherProviderARN = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::[0-9]{12}:(oidc|saml)-provider/[^*?\s]+$`)

// builtinIdPs are the identity providers AWS lists for Federated without an
// ARN (POL-003).
var builtinIdPs = map[string]bool{
	"accounts.google.com": true, "graph.facebook.com": true, "www.amazon.com": true,
	"cognito-identity.amazonaws.com": true,
}

// Evaluate applies the policy to one AssumeRoleWithWebIdentity request from a
// GitHub token (EVAL-001..004), with a fresh glob step budget of
// DefaultGlobSteps.
func Evaluate(p Policy, req Request) Result {
	return EvaluateWithBudget(p, req, NewBudget(DefaultGlobSteps))
}

// EvaluateWithBudget is Evaluate with a step budget shared by the whole run:
// pass the same Budget for every context. Once the budget runs out, every
// later comparison is UNKNOWN (EXP-003).
func EvaluateWithBudget(p Policy, req Request, b *Budget) Result {
	p.budget = b
	before := b.denied
	res := evaluate(p, req)
	if b.denied > before {
		res.BudgetExhausted = true
	}
	return res
}

func evaluate(p Policy, req Request) Result {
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
	sr.PrincipalInferred = sr.Principal == True && sr.PrincipalReason == denyWildcardReason
	applies = and(applies, sr.Principal)
	sr.Action, sr.ActionReason = evalAction(p, s)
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

// evalPrincipal implements POL-003 and POL-007. Every entry is classified
// and the results are combined with Kleene OR. The default is UNKNOWN: an
// entry is False only on the listed branches, and never in a Deny, so a Deny
// is never ruled out by a form oidcwhy does not model.
func evalPrincipal(pol Policy, s Statement) (Tri, string) {
	p := s.Principal
	allow := s.Effect == "Allow"
	switch {
	case !p.Present:
		return Unknown, "no Principal element [POL-003]"
	case p.Bad:
		return Unknown, "Principal has a value that is not a string [POL-003]"
	case p.Star:
		return wildcardAll(allow)
	case len(p.Entries) == 0:
		return Unknown, "Principal has no entries [POL-003]"
	}
	result, reason := False, ""
	wildcard := false
	for _, e := range p.Entries {
		r, why := evalPrincipalEntry(pol, e, allow)
		switch {
		case r == True && why == denyWildcardReason:
			// Keep looking: an entry the docs cover (the GitHub provider)
			// is a better reason than the "*" inference. Same verdict.
			wildcard = true
		case r == True:
			return True, why
		case r == Unknown && result != Unknown:
			result, reason = Unknown, why
		case r == False && reason == "":
			reason = why
		}
	}
	if wildcard {
		return True, denyWildcardReason
	}
	return result, reason
}

// denyWildcardReason is the principal reason of a Deny that applies through
// "*". evalStatement compares against it to set PrincipalInferred.
const denyWildcardReason = "a \"*\" principal covers all principals, including the caller of AssumeRoleWithWebIdentity [POL-003]"

// wildcardAll is "*" or {"AWS": "*"}: all principals. In a Deny it covers the
// web identity caller; in an Allow it never makes a statement apply. The
// verdicts here are fixed by the project owner's decision (POL-003): do not
// change them; only the reason text may change.
func wildcardAll(allow bool) (Tri, string) {
	if allow {
		return Unknown, "a \"*\" principal in an Allow grants access to everyone; oidcwhy never turns it into ALLOW [POL-003]"
	}
	return True, denyWildcardReason
}

func evalPrincipalEntry(pol Policy, e PrincipalEntry, allow bool) (Tri, string) {
	switch e.Key {
	case "AWS", "Federated", "Service", "CanonicalUser":
	default:
		return Unknown, "principal type " + e.Key + " is not a documented principal type [POL-003]"
	}
	if e.Key == "AWS" && e.Value == "*" {
		return wildcardAll(allow)
	}
	if strings.ContainsAny(e.Value, "*?") {
		return Unknown, "a wildcard in a " + e.Key + " principal is not documented [POL-003]"
	}
	notModeled := func(what string) (Tri, string) {
		if allow {
			return False, what + " is not the GitHub OIDC provider [POL-003]"
		}
		return Unknown, what + " is not modeled; in a Deny it cannot be ruled out [POL-003]"
	}
	if e.Key != "Federated" {
		return notModeled("an " + e.Key + " principal")
	}
	if m := githubProviderARN.FindStringSubmatch(e.Value); m != nil {
		return sameAccount(pol, m[1], m[2])
	}
	low := strings.ToLower(e.Value)
	switch {
	case strings.Contains(low, ":oidc-provider/"+Provider+"/"):
		return Unknown, "Federated provider with a custom GitHub issuer path is not modeled [POL-003]"
	case low == Provider:
		return Unknown, "Federated value is the provider host, not its ARN [POL-003]"
	case strings.Contains(low, "githubusercontent.com"):
		return Unknown, "Federated value mentions githubusercontent.com but is not the exact GitHub provider ARN [POL-003]"
	case builtinIdPs[e.Value] || otherProviderARN.MatchString(e.Value):
		return notModeled("another identity provider")
	}
	return Unknown, "Federated value is not a recognized provider [POL-003]"
}

var roleAccount = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):iam::([0-9]{12}):role/`)

// sameAccount implements POL-007: the provider ARN must be in the role's
// partition and account. Without the role ARN the account cannot be checked.
func sameAccount(pol Policy, partition, account string) (Tri, string) {
	roleARN := pol.RoleARN
	if roleARN == "" && pol.RoleARNInvalid {
		return Unknown, pol.roleARNSource() + " is not an IAM role ARN, so the provider ARN's account (" + account +
			") cannot be checked [POL-007]"
	}
	if roleARN == "" {
		return Unknown, "the role's account is unknown, so the provider ARN's account (" + account +
			") cannot be checked; pass --role-arn, get-role output (Role.Arn) or Terraform output with a known arn [POL-007]"
	}
	m := roleAccount.FindStringSubmatch(roleARN)
	if m == nil {
		return Unknown, "the role ARN cannot be read [POL-007]"
	}
	if m[1] != partition || m[2] != account {
		return Unknown, "the provider ARN is in account " + account + " (" + partition + "), the role in account " +
			m[2] + " (" + m[1] + "); AWS says they must be in the same account and does not say how STS treats " +
			"a mismatch [POL-007]"
	}
	return True, "Federated GitHub OIDC provider in the role's account [POL-003 POL-007]"
}

// evalAction implements POL-004.
func evalAction(p Policy, s Statement) (Tri, string) {
	switch {
	case !s.HasAction:
		return Unknown, "no Action element [POL-004]"
	case s.ActionBad:
		return Unknown, "Action has a value that is not a string [POL-004]"
	}
	res := False
	why := "does not include sts:AssumeRoleWithWebIdentity [POL-004]"
	for _, a := range s.Actions {
		if len(a) > MaxCompareLen {
			res, why = or(res, Unknown), fmt.Sprintf("an Action value is longer than %d bytes [EXP-003]", MaxCompareLen)
			continue
		}
		m, ok := p.budget.glob(strings.ToLower(a), assumeAction)
		switch {
		case !ok:
			res, why = or(res, Unknown), budgetReason
		case m:
			return True, "matches sts:AssumeRoleWithWebIdentity [POL-004]"
		}
	}
	return res, why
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
		if strings.ContainsRune(pv, '?') && !isASCII(v) {
			return Unknown // what one character is in non-ASCII text is not documented (COND-003)
		}
		m, ok := p.budget.glob(pv, v)
		if !ok {
			return Unknown
		}
		return boolTri(m)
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
			return fmt.Sprintf("a policy value is longer than %d bytes", MaxCompareLen)
		}
	}
	for _, v := range kv.Values {
		if len(v) > MaxCompareLen {
			return fmt.Sprintf("the claim value is longer than %d bytes", MaxCompareLen)
		}
	}
	if p.budget.Exhausted() {
		return budgetReason
	}
	if op.fold {
		return "case-insensitive comparison of non-ASCII text is not documented"
	}
	if op.like {
		for _, v := range kv.Values {
			if !isASCII(v) {
				return "with ? in the pattern, what one character is in non-ASCII text is not documented"
			}
		}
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

// DefaultGlobSteps is the glob step budget of one run (EXP-003).
const DefaultGlobSteps = 100_000_000

const budgetReason = "the run's glob step budget is exhausted, so this comparison was not made [EXP-003]"

// Budget counts glob steps for a whole run: every context, every statement,
// and --claims share one. Once it runs out, every later comparison reports
// not ok, and the caller makes it UNKNOWN. A nil Budget is unlimited.
type Budget struct {
	left   int64
	denied int // comparisons refused after exhaustion
}

// NewBudget returns a budget of n steps.
func NewBudget(n int64) *Budget { return &Budget{left: n} }

// Exhausted reports whether the budget has run out.
func (b *Budget) Exhausted() bool { return b != nil && b.left < 0 }

func (b *Budget) spend(n int) bool {
	if b == nil {
		return true
	}
	if b.left < 0 {
		return false
	}
	b.left -= int64(n)
	return b.left >= 0
}

// glob matches the whole string s against pattern, where * matches any
// sequence of characters, including none, and ? matches exactly one
// (COND-003). Nothing else is special. It works on runes.
//
// Before the loop it rejects in linear time: values shorter than the
// pattern's non-* characters, a pattern without * whose length differs, and a
// prefix before the first * or suffix after the last * that does not match.
// The remaining middle is matched greedily, backtracking only to the last *,
// which costs at most len(pattern) × len(value) steps; each step is charged
// to the budget. ok is false when the budget runs out: the result is then
// unknown and must not be read as a match or a mismatch.
func (b *Budget) glob(pattern, s string) (match, ok bool) {
	if b.Exhausted() {
		b.denied++
		return false, false
	}
	p, t := []rune(pattern), []rune(s)
	if !b.spend(len(p) + len(t)) {
		b.denied++
		return false, false
	}
	first, last, fixed := -1, -1, 0
	for i, r := range p {
		if r == '*' {
			if first < 0 {
				first = i
			}
			last = i
		} else {
			fixed++
		}
	}
	if len(t) < fixed {
		return false, true
	}
	eq := func(pr, tr rune) bool { return pr == '?' || pr == tr }
	if first < 0 {
		if len(t) != len(p) {
			return false, true
		}
		for i := range p {
			if !eq(p[i], t[i]) {
				return false, true
			}
		}
		return true, true
	}
	pre, suf := p[:first], p[last+1:]
	for i := range pre {
		if !eq(pre[i], t[i]) {
			return false, true
		}
	}
	for i := range suf {
		if !eq(suf[i], t[len(t)-len(suf)+i]) {
			return false, true
		}
	}
	// Middle: p[first:last+1] starts and ends with *.
	p, t = p[first:last+1], t[len(pre):len(t)-len(suf)]
	pi, ti := 0, 0
	star, mark := -1, 0
	for ti < len(t) {
		if !b.spend(1) {
			b.denied++
			return false, false
		}
		switch {
		case pi < len(p) && p[pi] != '*' && eq(p[pi], t[ti]):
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
			return false, true
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p), true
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
