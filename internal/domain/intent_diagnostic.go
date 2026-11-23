package domain

type IntentDiagnosticCode string

const (
	IntentShadowedByUnconditional  IntentDiagnosticCode = "shadowed-by-unconditional-rule"
	IntentShadowedByIdenticalMatch IntentDiagnosticCode = "shadowed-by-identical-match"
	IntentDisjointAddressFamilies  IntentDiagnosticCode = "disjoint-address-families"
	IntentIncompatiblePortProtocol IntentDiagnosticCode = "incompatible-port-protocol"
	IntentDuplicateMatchValue      IntentDiagnosticCode = "duplicate-match-value"
)

// IntentLocation identifies a value in the strictly decoded original rule.
// Index is zero-based within Field, not an index in the normalized result.
type IntentLocation struct {
	Field string
	Index int
}

// IntentDiagnostic is a limited, provable observation. RuleID identifies the
// affected rule; RelatedRuleID is set only for an earlier shadowing rule.
// Fields identifies relevant match fields. Locations identifies original
// duplicate entries when applicable. Absence of diagnostics is not proof
// that the intent is safe, complete, valid for a platform, or installable.
type IntentDiagnostic struct {
	Code          IntentDiagnosticCode
	RuleID        string
	RelatedRuleID string
	Fields        []string
	Locations     []IntentLocation
}
