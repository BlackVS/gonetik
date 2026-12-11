package domain

import "strings"

// Chain is one of RouterOS's release chains.
//
// It lives beside UpdateCampaign.Channel because that is the field it governs.
//
// One table rather than a list plus a predicate: those were two literals
// encoding one fact, so adding a chain classified it by omission — it would
// appear in a picker and be treated as non-production with no compile error
// and nothing to review. Each way a chain can be unsuitable is a FIELD here,
// so a new one defaults to the safe answer and a surface asks the table rather
// than restating it.
type Chain struct {
	Name string
	// Production: safe for an unattended campaign to follow when nobody named
	// a version. `testing` ships every few weeks with only basic internal
	// testing and `development` is explicitly for enthusiasts; MikroTik says
	// neither belongs in production.
	Production bool
	// Pickable: safe to offer in a dropdown. `upgrade` is not — it takes a v6
	// device to v7 and there is no route back — so naming it stays a deliberate
	// act at a command line.
	//
	// Opt-IN, so a chain added without classifying it is left out of every
	// picker rather than silently offered. A field rather than a name each
	// surface matches, so renaming a chain cannot turn a guard off.
	Pickable bool
}

// Chains is every chain gonetik accepts, in the order an operator picking one
// would consider them.
func Chains() []Chain {
	return []Chain{
		{Name: "stable", Production: true, Pickable: true},
		{Name: "long-term", Production: true, Pickable: true},
		{Name: "testing", Pickable: true},
		{Name: "development", Pickable: true},
		{Name: "upgrade"}, // one-way v6 to v7: never in a picker
	}
}

// ChainNames is every chain gonetik accepts — the set to validate against.
func ChainNames() []string {
	out := make([]string, 0, len(Chains()))
	for _, c := range Chains() {
		out = append(out, c.Name)
	}
	return out
}

// ProductionChain reports whether an unattended campaign may follow this chain
// when no version was pinned. An unknown name is not one of them.
func ProductionChain(name string) bool {
	for _, c := range Chains() {
		if c.Name == name {
			return c.Production
		}
	}
	return false
}

// KnownChain reports whether gonetik accepts this chain name at all.
func KnownChain(name string) bool {
	for _, c := range Chains() {
		if c.Name == name {
			return true
		}
	}
	return false
}

// PickableChains is every chain a surface may offer in a picker: the ones a
// wrong click does not strand a device on.
func PickableChains() []string {
	out := make([]string, 0, len(Chains()))
	for _, c := range Chains() {
		if c.Pickable {
			out = append(out, c.Name)
		}
	}
	return out
}

// ChainChoices renders the accepted names for help text and error messages:
// "stable, long-term, testing, development or upgrade". Generated so the
// prose cannot drift from the table the code uses.
func ChainChoices() string {
	n := ChainNames()
	if len(n) == 1 {
		return n[0]
	}
	return strings.Join(n[:len(n)-1], ", ") + " or " + n[len(n)-1]
}
