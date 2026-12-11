package recoveryexport

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"unicode/utf8"
)

// Stored journal JSON is emitted by encoding/json for these exact Go structs.
// Round-trip structural equality rejects missing, unknown, differently cased or
// null scalar fields and wrong fixed-array lengths. Token parsing also rejects
// duplicate keys, which ordinary Unmarshal silently accepts. Input byte budgets
// are checked in SQL first; depth is independently bounded before Unmarshal.
func decodeCertificateJSON(raw []byte, out any) bool {
	if !utf8.Valid(raw) {
		return false
	}
	original, ok := certificateJSONValue(raw)
	if !ok || json.Unmarshal(raw, out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	if err != nil {
		return false
	}
	normalized, ok := certificateJSONValue(canonical)
	return ok && reflect.DeepEqual(original, normalized)
}

func certificateJSONValue(raw []byte) (any, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, bool)
	read = func(depth int) (any, bool) {
		if depth > 32 {
			return nil, false
		}
		t, err := d.Token()
		if err != nil {
			return nil, false
		}
		switch t {
		case json.Delim('{'):
			m := map[string]any{}
			for d.More() {
				key, e := d.Token()
				k, ok := key.(string)
				if e != nil || !ok {
					return nil, false
				}
				if _, exists := m[k]; exists {
					return nil, false
				}
				v, ok := read(depth + 1)
				if !ok {
					return nil, false
				}
				m[k] = v
			}
			end, e := d.Token()
			return m, e == nil && end == json.Delim('}')
		case json.Delim('['):
			a := []any{}
			for d.More() {
				v, ok := read(depth + 1)
				if !ok {
					return nil, false
				}
				a = append(a, v)
			}
			end, e := d.Token()
			return a, e == nil && end == json.Delim(']')
		default:
			if _, bad := t.(json.Delim); bad {
				return nil, false
			}
			return t, true
		}
	}
	v, ok := read(0)
	if !ok {
		return nil, false
	}
	_, err := d.Token()
	return v, err == io.EOF
}
