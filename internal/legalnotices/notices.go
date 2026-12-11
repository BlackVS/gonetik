// Package legalnotices makes redistribution notices available without local state.
package legalnotices

import _ "embed"

// Text contains the reviewed licenses and notices bundled with this binary.
//
//go:embed THIRD_PARTY_NOTICES.txt
var Text string
