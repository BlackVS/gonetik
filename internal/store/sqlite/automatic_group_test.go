package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"github.com/BlackVS/gonetik/internal/domain"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func automaticGroup(t *testing.T, s *Store) DeviceGroup {
	t.Helper()
	groups, err := s.ListGroups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var found []DeviceGroup
	for _, g := range groups {
		if g.Automatic() {
			found = append(found, g)
		}
	}
	if len(found) != 1 || found[0].ID <= 0 || found[0].IsCanary {
		t.Fatalf("automatic identity: %+v", groups)
	}
	return found[0]
}

func TestAutomaticGroupMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	files, _ := migrations.ReadDir("migrations")
	for _, file := range files {
		if file.Name() >= "0029_" {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`INSERT INTO schema_migrations VALUES (?, ?)`, strings.TrimSuffix(file.Name(), ".sql"), now()); err != nil {
			t.Fatal(err)
		}
	}
	old := &Store{db: db}
	ctx := context.Background()
	explicit, err := old.CreateGroup(ctx, "Default", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = old.CreateGroup(ctx, "Default (automatic)", false); err != nil {
		t.Fatal(err)
	}
	// The pre-migration fixture cannot use new membership methods.
	if _, err = db.Exec(`INSERT INTO devices (id,name,address,created_at,updated_at) VALUES (1,'legacy','x',?,?)`, now(), now()); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO device_group_members VALUES (?,1)`, explicit); err != nil {
		t.Fatal(err)
	}
	jid, err := old.CreateJobDef(ctx, domain.JobDefinition{Name: "unresolved", Kind: domain.JobConfigBackup, CronExpr: "0 0 * * 0", Targets: domain.TargetSelector{Groups: []string{"Default (automatic) 2"}}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := old.JobDefByID(ctx, jid)
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	g := automaticGroup(t, st)
	if g.Name != "Default (automatic) 3" || g.Members != 0 {
		t.Fatalf("collision: %+v", g)
	}
	after, err := st.JobDefByID(ctx, jid)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("definition changed: %+v %v", after, err)
	}
	id, err := st.GroupByName(ctx, "Default")
	if err != nil || id != explicit {
		t.Fatal("explicit identity changed")
	}
	members, err := st.GroupDeviceIDs(ctx, id)
	if err != nil || !members[1] {
		t.Fatal("explicit members changed")
	}
	ids, err := st.ResolveTargets(ctx, after.Targets)
	if err != nil || len(ids) != 0 {
		t.Fatalf("unresolved selector activated: %v %v", ids, err)
	}
	st.Close()
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if again := automaticGroup(t, st); again != g {
		t.Fatalf("reopen changed identity: %+v", again)
	}
}

func TestAutomaticMembershipAndTargets(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	g := automaticGroup(t, st)
	a, err := st.CreateGroup(ctx, "Default", false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateGroup(ctx, "Other", false)
	if err != nil {
		t.Fatal(err)
	}
	d1, err := st.CreateDevice(ctx, domain.Device{Name: "a", Address: "x", Tags: []string{"tag"}})
	if err != nil {
		t.Fatal(err)
	}
	d2, _, err := st.RegisterDevice(ctx, domain.Device{Name: "b", Address: "x"}, []int64{a, b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	check := func(sel domain.TargetSelector, want ...int64) {
		t.Helper()
		got, err := st.ResolveTargets(ctx, sel)
		if err != nil || !reflect.DeepEqual(append([]int64{}, got...), append([]int64{}, want...)) {
			t.Fatalf("targets: %v want %v, %v", got, want, err)
		}
	}
	sel := domain.TargetSelector{Groups: []string{g.Name}}
	check(sel, d1)
	check(domain.TargetSelector{}, d1, d2)
	check(domain.TargetSelector{Groups: []string{g.Name, "Default"}, Devices: []int64{d1}, Tags: []string{"tag"}}, d1, d2)
	if ids, err := st.DeviceGroupIDs(ctx, d1); err != nil || len(ids) != 0 {
		t.Fatal("derived membership leaked into explicit selection")
	}
	if err := st.SetDeviceGroups(ctx, d1, []int64{a}); err != nil {
		t.Fatal(err)
	}
	check(sel)
	if err := st.SetDeviceGroups(ctx, d1, []int64{g.ID}); !errors.Is(err, ErrAutomaticGroup) {
		t.Fatal(err)
	}
	check(sel)
	if _, _, err := st.RegisterDevice(ctx, domain.Device{Name: "invalid", Address: "x"}, []int64{g.ID}, nil); !errors.Is(err, ErrAutomaticGroup) {
		t.Fatal(err)
	}
	devices, _ := st.ListDevices(ctx)
	if len(devices) != 2 {
		t.Fatal("failed registration left a device")
	}
	if _, err := st.RemoveGroupMember(ctx, a, d2); err != nil {
		t.Fatal(err)
	}
	check(sel)
	if _, err := st.RemoveGroupMember(ctx, b, d2); err != nil {
		t.Fatal(err)
	}
	check(sel, d2)
	if got := automaticGroup(t, st); got.Members != 1 {
		t.Fatalf("count: %+v", got)
	}
	if err := st.DeleteDevice(ctx, d2); err != nil {
		t.Fatal(err)
	}
	check(sel)
	if err := st.SetDeviceGroups(ctx, d1, nil); err != nil {
		t.Fatal(err)
	}
	check(sel, d1)
	members, err := st.GroupDeviceIDs(ctx, g.ID)
	if err != nil || len(members) != 1 || !members[d1] {
		t.Fatalf("effective read: %v %v", members, err)
	}
}

func TestAutomaticGroupProtection(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	g := automaticGroup(t, st)
	d, err := st.CreateDevice(ctx, domain.Device{Name: "a", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := st.CreateGroup(ctx, "explicit", false)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.AddGroupMember(ctx, e, d); err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCampaign(ctx, domain.UpdateCampaign{Name: "c", TargetVersion: "7.25"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []func() error{
		func() error { return st.DeleteGroup(ctx, g.ID) }, func() error { return st.AddGroupMember(ctx, g.ID, d) },
		func() error { _, err := st.RemoveGroupMember(ctx, g.ID, d); return err },
		func() error {
			_, err := st.CreateCampaign(ctx, domain.UpdateCampaign{Name: "bad", TargetVersion: "7.25", CanaryGroupID: g.ID})
			return err
		},
	} {
		if err := f(); !errors.Is(err, ErrAutomaticGroup) {
			t.Fatalf("store guard: %v", err)
		}
	}
	cases := []struct {
		q    string
		args []any
	}{
		{`DELETE FROM device_groups WHERE id=?`, []any{g.ID}},
		{`UPDATE device_groups SET name='renamed' WHERE id=?`, []any{g.ID}},
		{`UPDATE device_groups SET id=100 WHERE id=?`, []any{g.ID}},
		{`UPDATE device_groups SET kind='explicit' WHERE id=?`, []any{g.ID}},
		{`UPDATE device_groups SET is_canary=1 WHERE id=?`, []any{g.ID}},
		{`UPDATE device_groups SET kind='ungrouped' WHERE id=?`, []any{e}},
		{`INSERT OR REPLACE INTO device_groups (id,name) VALUES (?,'replacement')`, []any{g.ID}},
		{`INSERT OR REPLACE INTO device_groups (name) VALUES (?)`, []any{g.Name}},
		{`UPDATE OR REPLACE device_groups SET name=? WHERE id=?`, []any{g.Name, e}},
		{`INSERT OR IGNORE INTO device_group_members VALUES (?,?)`, []any{g.ID, d}},
		{`UPDATE device_group_members SET group_id=? WHERE group_id=?`, []any{g.ID, e}},
		{`UPDATE update_campaigns SET canary_group_id=? WHERE id=?`, []any{g.ID, c}},
		{`INSERT INTO update_campaigns (name,target_version,state,canary_group_id,created_at) VALUES ('bad','7.25','draft',?,?)`, []any{g.ID, now()}},
	}
	for _, tc := range cases {
		if _, err := st.db.Exec(tc.q, tc.args...); err == nil {
			t.Fatalf("unguarded SQL: %s", tc.q)
		}
	}
	if got := automaticGroup(t, st); got != g {
		t.Fatalf("guard changed identity: %+v", got)
	}
}

func TestAutomaticScheduleCoverageKeepsQueuedWork(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	g := automaticGroup(t, st)
	d, err := st.CreateDevice(ctx, domain.Device{Name: "a", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	def, err := st.CreateJobDef(ctx, domain.JobDefinition{Name: "auto", Kind: domain.JobConfigBackup, CronExpr: "0 0 * * *", Enabled: true, Targets: domain.TargetSelector{Groups: []string{g.Name}}})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	_ = coverageRun(t, st, d, def, domain.JobConfigBackup, domain.JobQueued, at)
	snapshot := coverageSnapshot(t, st, d, false, at)
	before, err := st.GetSnapshotMeta(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	runBefore, err := st.ListRuns(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		rows, err := st.BackupCoverage(ctx, at)
		if err != nil || len(rows) != 1 || len(rows[0].Schedules) != want || len(rows[0].Artifacts) != 1 {
			t.Fatalf("coverage: %+v %v", rows, err)
		}
	}
	check(1)
	explicit, err := st.CreateGroup(ctx, "assigned", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddGroupMember(ctx, explicit, d); err != nil {
		t.Fatal(err)
	}
	check(0)
	definition, err := st.JobDefByID(ctx, def)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := st.ResolveTargets(ctx, definition.Targets)
	if err != nil || len(ids) != 0 {
		t.Fatalf("future dispatch: %v %v", ids, err)
	}
	after, err := st.GetSnapshotMeta(ctx, snapshot)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("artifact changed")
	}
	runAfter, err := st.ListRuns(ctx, 10)
	if err != nil || !reflect.DeepEqual(runBefore, runAfter) {
		t.Fatal("queued work changed")
	}
	if err := st.SetDeviceGroups(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	check(1)
	defs, err := st.ListJobDefs(ctx)
	if err != nil || len(defs) != 1 || !reflect.DeepEqual(defs[0], definition) {
		t.Fatal("definitions changed")
	}
}
