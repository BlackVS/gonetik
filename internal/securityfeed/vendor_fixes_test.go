package securityfeed

import "testing"

func TestVendorFixHintsAreExplicitAndTrainSpecific(t *testing.T) {
	text := `<p>Older releases include 7.1 and 6.49.1.</p><p><strong>Fix status:</strong></p><ul><li>v7 stable - fixed, since 7.25.1</li><li>v7 long-term - fixed, since 7.24.6</li><li>v6 stable / long-term - not affected</li></ul>`
	fixes := vendorFixedReleases(text)
	if len(fixes) != 2 {
		t.Fatalf("fixes %+v", fixes)
	}
	r := Record{FixedReleases: fixes}
	if got := SameTrainFixes(r, "7.24.2"); len(got) != 1 || got[0].Version != "7.24.6" {
		t.Fatalf("wrong train %+v", got)
	}
	if len(SameTrainFixes(r, "unknown")) != 0 {
		t.Fatal("unknown train guessed")
	}
	if Match(r, "7.24.2") != Unassessed {
		t.Fatal("fix hint inferred affected range")
	}
	if len(vendorFixedReleases(`<p>Examples:</p><ul><li>7.24.6 (long-term)</li></ul>`)) != 0 {
		t.Fatal("unrelated list treated as a fix")
	}
	if len(vendorFixedReleases(`<p>This issue is fixed in:</p><ul><li>7.24 (stable)</li><li>7.23.3 (long-term)</li></ul>`)) != 2 {
		t.Fatal("explicit fixed list missed")
	}
}
