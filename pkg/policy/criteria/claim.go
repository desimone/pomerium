package criteria

import (
	"github.com/open-policy-agent/opa/ast"

	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/policy/rules"
)

var claimBody = ast.Body{
	ast.MustParseExpr(`
		session := get_session(input.session.id)
	`),
	ast.MustParseExpr(`
		all_claims := get_claims(session)
	`),
	ast.MustParseExpr(`
		values := object_get(all_claims, rule_path, [])
	`),
}

type claimCriterion struct {
	g *Generator
}

func (claimCriterion) DataType() CriterionDataType {
	return CriterionDataTypeStringListMatcher
}

func (claimCriterion) Name() string {
	return "claim"
}

func (c claimCriterion) GenerateRule(subPath string, data parser.Value) (*ast.Rule, []*ast.Rule, error) {
	var body ast.Body
	body = append(body, ast.Assign.Expr(ast.VarTerm("rule_path"), ast.NewTerm(ast.MustInterfaceToValue(subPath))))
	body = append(body, claimBody...)

	err := matchStringList(&body, ast.VarTerm("values"), data)
	if err != nil {
		return nil, nil, err
	}

	rule := NewCriterionSessionRule(c.g, c.Name(),
		ReasonClaimOK, ReasonClaimUnauthorized,
		body)
	return rule, claimRules(), nil
}

func claimRules() []*ast.Rule {
	return []*ast.Rule{
		rules.GetSession(),
		rules.GetUser(),
		rules.MustParse(`
get_claims(session) := object.get(session, "claims", {}) if {
	object.get(session, "idp_id", "") != ""
} else := object.union(session_claims, user_claims) if {
	session_claims := object.get(session, "claims", {})
	user_claims := object.get(get_user(session), "claims", {})
}
`),
		rules.ObjectGet(),
	}
}

// Claim returns a Criterion on allowed IDP claims.
func Claim(generator *Generator) Criterion {
	return claimCriterion{g: generator}
}

func init() {
	Register(Claim)
}
