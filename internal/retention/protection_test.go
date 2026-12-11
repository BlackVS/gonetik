package retention

import (
	"reflect"
	"testing"
)

func TestProtectedArtifactsOutsideCalendarBuckets(t *testing.T) {
	items := []Artifact{artifact(5, "2026-10-26T12:00:00Z"), artifact(4, "2026-10-26T11:00:00Z"), artifact(3, "2026-10-19T12:00:00Z"), artifact(2, "2026-10-19T11:00:00Z"), artifact(1, "2026-10-12T12:00:00Z")}
	items[0].Protected = true
	items[2].Protected = true
	if got := kept(t, Policy{KeepLast: 1, Weekly: 1, Timezone: "UTC"}, items); !reflect.DeepEqual(got, []int64{5, 4, 3, 2}) {
		t.Fatal(got)
	}
	if got := kept(t, Policy{KeepLast: 1, Timezone: "UTC"}, items[:1]); !reflect.DeepEqual(got, []int64{5}) {
		t.Fatal(got)
	}
}
