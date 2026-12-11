package retention

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

func ExamplePreview() {
	items := []Artifact{
		artifact(3, "2026-10-26T00:00:00Z"),
		artifact(2, "2026-10-19T00:00:00Z"),
		artifact(1, "2026-10-12T00:00:00Z"),
	}
	decisions, err := Preview(Policy{KeepLast: 1, Weekly: 1, Timezone: "UTC"}, items)
	if err != nil {
		panic(err)
	}
	for _, d := range decisions {
		fmt.Println(d.Artifact.ID, d.Keep, d.Reasons)
	}
	// Output:
	// 3 true [keep_last newest_binary]
	// 2 true [keep_weekly]
	// 1 false [outside_policy]
}

func artifact(id int64, date string) Artifact {
	t, err := time.Parse(time.RFC3339, date)
	if err != nil {
		panic(err)
	}
	return Artifact{ID: id, DeviceID: 1, Kind: Binary, TakenAt: t}
}

func kept(t *testing.T, p Policy, in []Artifact) []int64 {
	t.Helper()
	out, err := Preview(p, in)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, d := range out {
		if len(d.Reasons) == 0 {
			t.Fatal("missing explanation")
		}
		if d.Keep {
			ids = append(ids, d.Artifact.ID)
		}
	}
	return ids
}

func TestSequentialCalendarPreview(t *testing.T) {
	in := []Artifact{
		artifact(10, "2026-10-26T12:00:00Z"), artifact(9, "2026-10-26T11:00:00Z"),
		artifact(8, "2026-10-19T12:00:00Z"), artifact(7, "2026-10-18T12:00:00Z"),
		artifact(6, "2026-10-17T12:00:00Z"), artifact(5, "2026-10-01T12:00:00Z"),
		artifact(4, "2026-09-30T12:00:00Z"), artifact(3, "2026-09-01T12:00:00Z"),
		artifact(2, "2026-08-01T12:00:00Z"), artifact(1, "2025-12-31T12:00:00Z"),
	}
	p := Policy{KeepLast: 1, Weekly: 2, Monthly: 1, Yearly: 1, Timezone: "UTC"}
	if got := kept(t, p, in); !reflect.DeepEqual(got, []int64{10, 8, 7, 4, 1}) {
		t.Fatal(got)
	}
	original := slices.Clone(in)
	first, _ := Preview(p, in)
	if !reflect.DeepEqual(in, original) {
		t.Fatal("input changed")
	}
	slices.Reverse(in)
	second, _ := Preview(p, in)
	if !reflect.DeepEqual(first, second) {
		t.Fatal("input ordering affected preview")
	}
}

func TestSparseWeeklyHistory(t *testing.T) {
	var in []Artifact
	for i, date := range []string{"2026-10-26", "2026-10-19", "2026-10-12", "2026-10-05", "2026-09-21", "2026-09-07", "2026-08-24", "2026-08-10", "2026-07-27"} {
		in = append(in, artifact(int64(9-i), date+"T00:00:00Z"))
	}
	if got := kept(t, Policy{KeepLast: 4, Weekly: 4, Timezone: "UTC"}, in); !reflect.DeepEqual(got, []int64{9, 8, 7, 6, 5, 4, 3, 2}) {
		t.Fatal(got)
	}
}

func TestOverlappingCalendarPeriods(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policy     Policy
		dates      []string
		wantKeep   []bool
		wantReason []string
	}{
		{"month after covered week", Policy{KeepLast: 1, Weekly: 1, Monthly: 2, Timezone: "UTC"},
			[]string{"2026-11-01", "2026-10-31", "2026-09-10"},
			[]bool{true, true, true}, []string{"keep_last", "keep_monthly", "keep_weekly"}},
		{"year after covered week", Policy{KeepLast: 1, Weekly: 1, Yearly: 2, Timezone: "UTC"},
			[]string{"2021-01-01", "2020-12-31", "2019-09-10"},
			[]bool{true, true, true}, []string{"keep_last", "keep_yearly", "keep_weekly"}},
		{"selected week duplicate stays removed", Policy{KeepLast: 1, Weekly: 1, Monthly: 2, Timezone: "UTC"},
			[]string{"2026-11-08", "2026-11-01", "2026-10-31", "2026-09-10"},
			[]bool{true, true, false, true}, []string{"keep_last", "keep_weekly", "covered_weekly", "keep_monthly"}},
		{"covered week without later rule", Policy{KeepLast: 1, Weekly: 1, Timezone: "UTC"},
			[]string{"2026-11-01", "2026-10-31", "2026-09-10"},
			[]bool{true, false, true}, []string{"keep_last", "outside_policy", "keep_weekly"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var in []Artifact
			for i, date := range tc.dates {
				in = append(in, artifact(int64(len(tc.dates)-i), date+"T12:00:00Z"))
			}
			out, err := Preview(tc.policy, in)
			if err != nil {
				t.Fatal(err)
			}
			for i, d := range out {
				if d.Artifact.ID != in[i].ID || d.Keep != tc.wantKeep[i] || d.Reasons[0] != tc.wantReason[i] {
					t.Errorf("artifact %d: keep=%v reasons=%v; want keep=%v reason=%s", d.Artifact.ID, d.Keep, d.Reasons, tc.wantKeep[i], tc.wantReason[i])
				}
			}
		})
	}
}

func TestCalendarBoundaries(t *testing.T) {
	in := []Artifact{artifact(3, "2021-01-04T00:30:00Z"), artifact(2, "2021-01-03T23:30:00Z"), artifact(1, "2020-12-31T12:00:00Z")}
	for _, tc := range []struct {
		zone string
		want []int64
	}{
		{"UTC", []int64{3, 2}}, {"America/New_York", []int64{3}},
	} {
		if got := kept(t, Policy{Weekly: 2, Timezone: tc.zone}, in); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s: %v", tc.zone, got)
		}
	}
	// Both sides of the DST fall-back remain in the same local calendar week.
	dst := []Artifact{artifact(2, "2026-11-01T06:30:00Z"), artifact(1, "2026-11-01T05:30:00Z")}
	if got := kept(t, Policy{Weekly: 2, Timezone: "America/New_York"}, dst); !reflect.DeepEqual(got, []int64{2}) {
		t.Fatal(got)
	}
}

func TestProtectionAndGrouping(t *testing.T) {
	in := []Artifact{artifact(10, "2026-10-26T00:00:00Z"), artifact(11, "2026-01-01T00:00:00Z"), artifact(9, "2025-01-01T00:00:00Z")}
	for i := range in {
		in[i].Kind = Text
	}
	in[2].RollbackReferenced = true
	mode := in[0]
	mode.ID = 12
	mode.Sensitive = true
	device := in[0]
	device.ID = 13
	device.DeviceID = 2
	binary := in[0]
	binary.Kind = Binary
	in = append(in, mode, device, binary)
	out, err := Preview(Policy{KeepLast: 1, Timezone: "UTC"}, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range out {
		if !d.Keep {
			t.Fatalf("lost protected or independently selected artifact: %+v", d)
		}
		if d.Artifact.ID == 11 && !slices.Contains(d.Reasons, "newest_text_baseline") {
			t.Fatal(d)
		}
		if d.Artifact.ID == 9 && !slices.Contains(d.Reasons, "rollback_reference") {
			t.Fatal(d)
		}
	}
	// An old protected backup adds to the selected history, not a hard cap.
	in = []Artifact{artifact(3, "2026-10-01T00:00:00Z"), artifact(2, "2026-09-01T00:00:00Z"), artifact(1, "2026-08-01T00:00:00Z")}
	in[2].RollbackReferenced = true
	if got := kept(t, Policy{KeepLast: 1, Timezone: "UTC"}, in); !reflect.DeepEqual(got, []int64{3, 1}) {
		t.Fatal(got)
	}
}

func TestDisabledAndStableTies(t *testing.T) {
	in := []Artifact{artifact(1, "2026-10-26T00:00:00Z"), artifact(2, "2026-10-26T00:00:00Z")}
	if got := kept(t, Policy{Timezone: "UTC"}, in); !reflect.DeepEqual(got, []int64{2, 1}) {
		t.Fatal(got)
	}
	if got := kept(t, Policy{KeepLast: 1, Timezone: "UTC"}, in); !reflect.DeepEqual(got, []int64{2}) {
		t.Fatal(got)
	}
	// With only a calendar rule, a sole binary backup still survives.
	if got := kept(t, Policy{Yearly: 1, Timezone: "UTC"}, in[:1]); !reflect.DeepEqual(got, []int64{1}) {
		t.Fatal(got)
	}
}

func TestInvalidInputReturnsNoDecisions(t *testing.T) {
	valid := artifact(1, "2026-10-26T00:00:00Z")
	for _, p := range []Policy{{Timezone: "UTC", KeepLast: -1}, {Timezone: "UTC", Weekly: -1}, {Timezone: "UTC", Monthly: -1}, {Timezone: "UTC", Yearly: -1}, {}, {Timezone: "Local"}, {Timezone: "Not/AZone"}} {
		out, err := Preview(p, []Artifact{valid})
		if err == nil || out != nil {
			t.Fatalf("accepted policy %+v", p)
		}
	}
	for _, change := range []func(*Artifact){
		func(a *Artifact) { a.ID = 0 }, func(a *Artifact) { a.DeviceID = 0 }, func(a *Artifact) { a.Kind = "unknown" },
		func(a *Artifact) { a.TakenAt = time.Time{} }, func(a *Artifact) { a.Sensitive = true },
	} {
		a := valid
		change(&a)
		out, err := Preview(Policy{Timezone: "UTC"}, []Artifact{a})
		if err == nil || out != nil {
			t.Fatalf("accepted artifact %+v", a)
		}
	}
	out, err := Preview(Policy{Timezone: "UTC"}, []Artifact{valid, valid})
	if err == nil || out != nil {
		t.Fatal("accepted duplicate")
	}
}
