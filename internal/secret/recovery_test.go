package secret

import (
	"bytes"
	"testing"
)

func TestRecoveryAADRejectsCrossBinding(t *testing.T) {
	box, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{"operation", "artifact", "binary-password", "archive", "member"}
	sealed, err := box.Seal([]byte("synthetic"), RecoveryAAD(fields[0], fields[1], fields[2], fields[3], fields[4]))
	if err != nil {
		t.Fatal(err)
	}
	for i := range fields {
		changed := append([]string{}, fields...)
		changed[i] += "x"
		if _, err := box.Open(sealed, RecoveryAAD(changed[0], changed[1], changed[2], changed[3], changed[4])); err == nil {
			t.Fatal("binding accepted", i)
		}
	}
	if bytes.Equal(RecoveryAAD("ab", "c", "d", "e", "f"), RecoveryAAD("a", "bc", "d", "e", "f")) {
		t.Fatal("ambiguous encoding")
	}
}
