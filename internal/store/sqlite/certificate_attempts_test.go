package sqlite

import (
	"context"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

func newAttemptPublication(t *testing.T, private, missing bool) (*publicationFixture, string) {
	t.Helper()
	var id string
	f := newPublicationFixtureWithPrepare(t, private, func(f *publicationFixture) error {
		plan := []CertificateAttemptSelection{{Selection: f.i.Metadata().Selection}}
		if missing {
			other := plan[0]
			other.Selection.SHA256[0] ^= 255
			plan = append(plan, other)
		}
		var e error
		id, e = f.j.BeginCertificateAttempt(context.Background(), plan)
		if e != nil {
			return e
		}
		return f.j.PrepareCertificateAttemptItem(context.Background(), id, 0, f.i, f.source)
	})
	return f, id
}

func TestCertificateAttemptPublicPrivateComplete(t *testing.T) {
	for _, private := range []bool{false, true} {
		f, id := newAttemptPublication(t, private, false)
		ctx := context.Background()
		// Identical preparation is safe, but cannot move the link to another slot.
		if e := f.j.PrepareCertificateAttemptItem(ctx, id, 0, f.i, f.source); e != nil {
			t.Fatal(e)
		}
		if _, e := f.j.PublishCertificate(ctx, f.a, f.blobs); e != nil {
			t.Fatal(e)
		}
		a, e := f.j.FinishCertificateAttempt(ctx, id)
		if e != nil || a.State != "captured" || a.FinishedAt == "" || len(a.Items) != 1 || !a.Items[0].Published || a.Items[0].Requirements.ChainKnown || a.Items[0].Requirements.ServicesKnown {
			t.Fatal("collection or uncertainty lost", a, e)
		}
		if _, e = f.j.FinishCertificateAttempt(ctx, id); e != nil {
			t.Fatal("finish retry", e)
		}
		if e = f.st.Close(); e != nil {
			t.Fatal(e)
		}
		f.st, e = Open(f.path)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.st.DeleteDevice(ctx, f.binding.DeviceID); e != nil {
			t.Fatal(e)
		}
		a, e = f.st.GetCertificateAttempt(ctx, id)
		if e != nil || a.CurrentDeviceID != nil || a.Binding != f.binding || a.State != "captured" || !a.Items[0].Published {
			t.Fatal("detached history", e)
		}
		if _, e = f.verify(t); e != nil {
			t.Fatal("artifact lost", e)
		}
		c, e := f.st.GetCertificateCapture(ctx, f.i.Metadata().OperationID)
		if e != nil || c.Files[0].Cleanup != certcapture.CleanupPending {
			t.Fatal("remote cleanup lost", e)
		}
	}
}

func TestCertificateAttemptMissingSelectionRemainsIncomplete(t *testing.T) {
	f, id := newAttemptPublication(t, false, true)
	ctx := context.Background()
	if _, e := f.j.PublishCertificate(ctx, f.a, f.blobs); e != nil {
		t.Fatal(e)
	}
	a, e := f.j.FinishCertificateAttempt(ctx, id)
	if e != nil || a.State != "incomplete" || len(a.Items) != 2 || !a.Items[0].Published || a.Items[1].Published || a.Items[1].OperationID != "" {
		t.Fatal("missing selection hidden", a, e)
	}
	i, e := certcapture.NewIntent(f.binding, a.Items[1].Selection)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.j.PrepareCertificateAttemptItem(ctx, id, 1, i, f.source); e == nil {
		t.Fatal("terminal attempt extended")
	}
	if _, e = f.st.GetCertificateCapture(ctx, i.Metadata().OperationID); e == nil {
		t.Fatal("failed link leaked capture")
	}
	if _, e = f.verify(t); e != nil {
		t.Fatal("success discarded", e)
	}
}

func TestCertificateAttemptInvalidManifest(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	valid := CertificateAttemptSelection{Selection: f.intent(t, certcontainer.PublicOnly).Metadata().Selection}
	for _, name := range []string{"empty", "many", "duplicate", "zero", "mode", "approval", "requirements", "lease", "pin", "instance", "cancel", "database"} {
		t.Run(name, func(t *testing.T) {
			plan := []CertificateAttemptSelection{valid}
			ctx := ctx
			switch name {
			case "empty":
				plan = nil
			case "many":
				plan = make([]CertificateAttemptSelection, 65)
			case "duplicate":
				plan = append(plan, valid)
			case "zero":
				plan[0].Selection.SHA256 = [32]byte{}
			case "mode":
				plan[0].Selection.Mode = 99
			case "approval":
				plan[0].Selection.AllowPrivateCA = true
			case "requirements":
				plan[0].Requirements.Services = []string{"unexpected"}
			case "lease":
				mustCertificateExec(t, f.st, `UPDATE device_locks SET expires_at='2000-01-01T00:00:00Z'`)
				defer mustCertificateExec(t, f.st, `UPDATE device_locks SET expires_at='2099-01-01T00:00:00Z'`)
			case "pin":
				old := f.j.pin
				f.j.pin = "wrong"
				defer func() { f.j.pin = old }()
			case "instance":
				old := f.j.binding
				f.j.binding.InstanceID = strings.Repeat("a", 32)
				defer func() { f.j.binding = old }()
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "database":
				mustCertificateExec(t, f.st, `CREATE TRIGGER reject_attempt BEFORE INSERT ON certificate_attempts BEGIN SELECT RAISE(ABORT,'PRIVATE-ATTEMPT'); END`)
				defer mustCertificateExec(t, f.st, `DROP TRIGGER reject_attempt`)
			}
			if id, e := f.j.BeginCertificateAttempt(ctx, plan); e == nil || id != "" {
				t.Fatal("invalid manifest accepted", e)
			}
		})
	}
	var n int
	if e := f.st.db.QueryRow(`SELECT count(*) FROM certificate_attempts`).Scan(&n); e != nil || n != 0 {
		t.Fatal("failed manifest persisted", e)
	}
}

func TestCertificateAttemptPreparationBindingAndRollback(t *testing.T) {
	for _, name := range []string{"selection", "mode", "requirements", "position", "older", "link-write"} {
		t.Run(name, func(t *testing.T) {
			f := newCertificateJournalFixture(t)
			ctx := context.Background()
			i := f.intent(t, certcontainer.PublicOnly)
			plan := CertificateAttemptSelection{Selection: i.Metadata().Selection}
			if name == "selection" {
				plan.Selection.SHA256[0] ^= 255
			}
			if name == "mode" {
				plan.Selection.Mode = certcontainer.PrivateKeyRequired
			}
			if name == "requirements" {
				plan.Requirements.ServicesKnown = true
			}
			if name == "older" {
				if e := f.j.Prepare(ctx, i, f.source); e != nil {
					t.Fatal(e)
				}
			}
			id, e := f.j.BeginCertificateAttempt(ctx, []CertificateAttemptSelection{plan})
			if e != nil {
				t.Fatal(e)
			}
			pos := 0
			if name == "position" {
				pos = 1
			}
			if name == "link-write" {
				mustCertificateExec(t, f.st, `CREATE TRIGGER reject_link BEFORE INSERT ON certificate_attempt_items BEGIN SELECT RAISE(ABORT,'PRIVATE-LINK'); END`)
			}
			e = f.j.PrepareCertificateAttemptItem(ctx, id, pos, i, f.source)
			if e == nil || strings.Contains(e.Error(), "PRIVATE") {
				t.Fatal("bad link accepted or leaked", e)
			}
			a, e := f.st.GetCertificateAttempt(ctx, id)
			if e != nil || a.Items[0].OperationID != "" {
				t.Fatal("partial link", e)
			}
			if name != "older" {
				if _, e = f.st.GetCertificateCapture(ctx, i.Metadata().OperationID); e == nil {
					t.Fatal("preparation not atomic")
				}
			}
		})
	}
}

func TestCertificateAttemptCompetingPreparations(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	i1, i2 := f.intent(t, certcontainer.PublicOnly), f.intent(t, certcontainer.PublicOnly)
	id, e := f.j.BeginCertificateAttempt(ctx, []CertificateAttemptSelection{{Selection: i1.Metadata().Selection}})
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, i := range []*certcapture.Intent{i1, i2} {
		wg.Add(1)
		go func() { defer wg.Done(); results <- f.j.PrepareCertificateAttemptItem(ctx, id, 0, i, f.source) }()
	}
	wg.Wait()
	close(results)
	successes := 0
	for e := range results {
		if e == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal("slot claimed more or less than once", successes)
	}
	var n int
	if e = f.st.db.QueryRow(`SELECT count(*) FROM certificate_captures`).Scan(&n); e != nil || n != 1 {
		t.Fatal("loser capture survived", e)
	}
}

func TestCertificateAttemptFinishFencesPublication(t *testing.T) {
	f, id := newAttemptPublication(t, false, false)
	ctx := context.Background()
	fault := publicationFaultStore{Store: f.blobs, get: func(idBlob string, w io.Writer) error {
		e := f.blobs.Get(idBlob, w)
		a, finishErr := f.j.FinishCertificateAttempt(ctx, id)
		if finishErr != nil || a.State != "incomplete" {
			t.Fatal("finish during readback", finishErr)
		}
		return e
	}}
	if _, e := f.j.publishCertificate(ctx, f.a, fault); e == nil {
		t.Fatal("publication crossed terminal attempt")
	}
	if _, e := f.verify(t); e == nil {
		t.Fatal("failed publication usable")
	}
	a, e := f.st.GetCertificateAttempt(ctx, id)
	if e != nil || a.State != "incomplete" || a.Items[0].Published {
		t.Fatal("contradictory outcome", e)
	}
}

func TestCertificateAttemptRestartInterruptionAndFinishFailure(t *testing.T) {
	f, id := newAttemptPublication(t, false, false)
	ctx := context.Background()
	if _, e := f.j.PublishCertificate(ctx, f.a, f.blobs); e != nil {
		t.Fatal(e)
	}
	mustCertificateExec(t, f.st, `CREATE TRIGGER reject_finish BEFORE UPDATE OF state ON certificate_attempts BEGIN SELECT RAISE(ABORT,'PRIVATE-FINISH'); END`)
	if _, e := f.j.FinishCertificateAttempt(ctx, id); e == nil || strings.Contains(e.Error(), "PRIVATE") {
		t.Fatal("failed finish", e)
	}
	mustCertificateExec(t, f.st, `DROP TRIGGER reject_finish`)
	if e := f.st.Close(); e != nil {
		t.Fatal(e)
	}
	var e error
	f.st, e = Open(f.path)
	if e != nil {
		t.Fatal(e)
	}
	a, e := f.st.GetCertificateAttempt(ctx, id)
	if e != nil || a.State != "running" || !a.Items[0].Published {
		t.Fatal("restart invented completion", e)
	}
	if e = f.st.InterruptCertificateAttemptOffline(ctx, id); e == nil {
		t.Fatal("live lease ignored")
	}
	f.release(t)
	if e = f.st.InterruptCertificateAttemptOffline(ctx, id); e != nil {
		t.Fatal(e)
	}
	a, e = f.st.GetCertificateAttempt(ctx, id)
	if e != nil || a.State != "incomplete" || !a.Items[0].Published {
		t.Fatal("interrupted outcome", e)
	}
	if _, e = f.verify(t); e != nil {
		t.Fatal("published success lost", e)
	}
	if _, e = f.st.db.Exec(`DELETE FROM certificate_attempt_items WHERE attempt_id=?`, id); e == nil {
		t.Fatal("link deletion allowed")
	}
	if _, e = f.st.db.Exec(`UPDATE certificate_attempts SET manifest_json='[]' WHERE id=?`, id); e == nil {
		t.Fatal("manifest replacement allowed")
	}
	if _, e = f.st.db.Exec(`UPDATE certificate_attempts SET state='captured' WHERE id=?`, id); e == nil {
		t.Fatal("terminal outcome changed")
	}
}

func TestCertificateAttemptManifestBoundsAndDiscovery(t *testing.T) {
	f := newCertificateJournalFixture(t)
	ctx := context.Background()
	selection := f.intent(t, certcontainer.PublicOnly).Metadata().Selection
	var ids []string
	for range 2 {
		id, e := f.j.BeginCertificateAttempt(ctx, []CertificateAttemptSelection{{Selection: selection, Requirements: CertificateRequirements{ChainKnown: true, ServicesKnown: true}}})
		if e != nil {
			t.Fatal(e)
		}
		ids = append(ids, id)
	}
	page, e := f.st.ListCertificateAttemptIDs(ctx, "", 1)
	if e != nil || len(page) != 1 {
		t.Fatal(e)
	}
	next, e := f.st.ListCertificateAttemptIDs(ctx, page[0], 1)
	if e != nil || len(next) != 1 || next[0] == page[0] {
		t.Fatal("paging", e)
	}
	a, e := f.st.GetCertificateAttempt(ctx, page[0])
	if e != nil || !a.Items[0].Requirements.ChainKnown || !a.Items[0].Requirements.ServicesKnown {
		t.Fatal("known empty lost", e)
	}
	if _, e = f.st.ListCertificateAttemptIDs(ctx, "../", 1); e == nil {
		t.Fatal("invalid cursor")
	}
	plan := make([]CertificateAttemptSelection, 64)
	for n := range plan {
		plan[n].Selection = selection
		plan[n].Selection.SHA256[0] = byte(n)
		plan[n].Requirements.ServicesKnown = true
		for k := range 512 {
			plan[n].Requirements.Services = append(plan[n].Requirements.Services, strings.Repeat("s", 250)+strconv.Itoa(k))
		}
	}
	if _, e = f.j.BeginCertificateAttempt(ctx, plan); e == nil {
		t.Fatal("oversize manifest accepted")
	}
}
