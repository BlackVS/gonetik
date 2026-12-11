package storageformat

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSettingsJSONPreservesUnknownFields(t *testing.T) {
	old := []byte(`{"email":{"password":"old","future":{"number":9007199254740993,"secret":"opaque"}},"FutureModule":[1,2,3]}`)
	next := struct{ Email struct{ Password string } }{}
	next.Email.Password = "new"
	got, err := MergeSettingsJSON(old, next)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err = json.Unmarshal(got, &object); err != nil {
		t.Fatal(err)
	}
	if string(object["FutureModule"]) != "[1,2,3]" || !strings.Contains(string(object["Email"]), `9007199254740993`) || !strings.Contains(string(object["Email"]), `"Password":"new"`) || strings.Contains(string(got), `"password"`) {
		t.Fatalf("lossy settings update: %s", got)
	}
	for _, bad := range []string{"null", "[]", "broken"} {
		if _, err := MergeSettingsJSON([]byte(bad), next); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestUnknownSettingsFieldsDoesNotExposeValues(t *testing.T) {
	count, err := UnknownSettingsFields([]byte(`{"Email":{"password":"known","future-secret":"hidden"},"future":{"private":"hidden"}}`), struct{ Email struct{ Password string } }{})
	if err != nil || count != 2 {
		t.Fatalf("count=%d, error=%v", count, err)
	}
}
