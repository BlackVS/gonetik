package rosexport

import "testing"

func TestExportDiagnosticsRespectStrings(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       bool
	}{
		{"diagnostic", "/ip service\n #error exporting /private (timeout)\n", true},
		{"case", "\t#ERROR exporting /private\r", true},
		{"wrapped", "/system identity\nset name=\"prefix\\\n    #error-not-a-diagnostic\"\n", false},
		{"escaped quote", "set source=\"prefix\\\"\\\n    #error literal\"\n", false},
		{"quoted hash", "set name=\"#error literal\"\n", false},
		{"comment quote", "# ignored quote \"\\\n#error exporting /private\n", true},
		{"inline comment quote", "set name=router # ignored \"\n#error exporting /private\n", true},
		{"error after string", "set name=\"prefix\\\n #error literal\"\n#error exporting /private\n", true},
		{"escaped backslash then close", "set name=\"prefix\\\\\"\n#error exporting /private\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasError(tc.text); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
