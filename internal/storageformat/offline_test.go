package storageformat

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func offlineJournalFixture(t *testing.T, record Record) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "transfer.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("PRAGMA application_id=1196311379; CREATE TABLE s3_copy (id INTEGER PRIMARY KEY, record BLOB NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO s3_copy(id, record) VALUES (1, ?)", raw); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "mode=ro&immutable=1"}
	db, err = sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		after, err := os.ReadFile(path)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Error("offline inspection changed journal")
		}
	})
	return db
}

func offlineRecord() Record {
	return Record{Destination: Destination{Endpoint: "https://storage.example", Region: "local", Bucket: "backups"}, Key: "gonetik/copies/" + strings.Repeat("a", 32) + ".tar.age", SHA256: strings.Repeat("b", 64), Bytes: 1024, MinimumDays: 7}
}

func TestOfflineJournalPreservesUncertainState(t *testing.T) {
	r := offlineRecord()
	r.StoppedUnconfirmed = true
	db := offlineJournalFixture(t, r)
	got, err := ReadOfflineJournal(t.Context(), db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, r) {
		t.Fatal("uncertain outcome changed")
	}
	again, err := ReadOfflineJournal(t.Context(), db, nil)
	if err != nil || !reflect.DeepEqual(again, got) {
		t.Fatal("replay differs", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = ReadOfflineJournal(ctx, db, nil)
	if err == nil {
		t.Fatal("cancel ignored")
	}
}

func TestOfflineMultipartIdentity(t *testing.T) {
	parent := offlineRecord()
	parent.Multipart = true
	child := parent
	child.Transfer = &Transfer{Started: true}
	db := offlineJournalFixture(t, child)
	got, err := ReadOfflineJournal(t.Context(), db, &parent)
	if err != nil || !got.Transfer.Started {
		t.Fatal(err)
	}
	parent.Bytes++
	if _, err = ReadOfflineJournal(t.Context(), db, &parent); err == nil {
		t.Fatal("wrong identity accepted")
	}
}

func TestOfflineRecordRejectsMalformedProgress(t *testing.T) {
	for _, change := range []func(*Record){
		func(r *Record) { r.SHA256 = "bad" }, func(r *Record) { r.Destination.Endpoint = "http://storage.example" },
		func(r *Record) { r.Versions = []string{"v1", "v1"} }, func(r *Record) { r.VerifiedAt = time.Now() },
		func(r *Record) { r.Multipart = true; r.Transfer = &Transfer{UploadID: "u"} },
		func(r *Record) {
			r.Multipart = true
			r.Transfer = &Transfer{Started: true, UploadID: "u", Parts: []Part{{Number: 2, Size: 100, ETag: "etag", SHA256: strings.Repeat("b", 64)}}}
		},
	} {
		r := offlineRecord()
		change(&r)
		if ValidateOfflineRecord(r) == nil {
			raw, _ := json.Marshal(r)
			t.Fatal("invalid record accepted", string(raw))
		}
	}
	if err := ValidateOfflineRecord(offlineRecord()); err != nil {
		t.Fatal(err)
	}
	_, err := ReadOfflineJournal(context.Background(), nil, nil)
	if err == nil || errors.Is(err, context.Canceled) {
		t.Fatal("nil journal accepted")
	}
}
