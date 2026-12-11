package routeros

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const captureFilesBegin = "gonetik-capture-files-v1-begin"
const captureFilesEnd = "gonetik-capture-files-v1-end"
const captureFilesCommand = `:put "` + captureFilesBegin + `"; :put [:serialize value=[/file/print as-value proplist=name,size,type] to=json options=json.no-string-conversion]; :put "` + captureFilesEnd + `"`
const captureVersionBegin = "gonetik-capture-version-v1-begin"
const captureVersionEnd = "gonetik-capture-version-v1-end"
const captureVersionCommand = `:put "` + captureVersionBegin + `"; :put [/system/resource/get version]; :put "` + captureVersionEnd + `"`
const captureExportOK = "gonetik-capture-export-v1-ok"
const captureRemoveOK = "gonetik-capture-remove-v1-ok"

type captureFile struct {
	ID, Name, Type string
	Size           int64
	SizeKnown      bool
}

func captureText(s string, limit int, empty bool) bool {
	if (!empty && s == "") || len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}
func captureFrame(data []byte, begin, end string) (string, error) {
	if len(data) > certificateMaxBytes || !utf8.Valid(data) {
		return "", ErrCertificateCaptureSource
	}
	s := strings.ReplaceAll(strings.TrimSpace(string(data)), "\r\n", "\n")
	prefix, suffix := begin+"\n", "\n"+end
	if !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, suffix) {
		return "", ErrCertificateCaptureSource
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, prefix), suffix), nil
}
func parseCaptureFiles(data []byte) ([]captureFile, error) {
	body, err := captureFrame(data, captureFilesBegin, captureFilesEnd)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(strings.NewReader(body))
	if t, e := d.Token(); e != nil || t != json.Delim('[') {
		return nil, ErrCertificateCaptureSource
	}
	out := make([]captureFile, 0)
	ids, names := map[string]bool{}, map[string]bool{}
	for d.More() {
		if len(out) == certificateMaxRecords {
			return nil, ErrCertificateCaptureSource
		}
		if t, e := d.Token(); e != nil || t != json.Delim('{') {
			return nil, ErrCertificateCaptureSource
		}
		fields := map[string]json.RawMessage{}
		for d.More() {
			t, e := d.Token()
			if e != nil {
				return nil, ErrCertificateCaptureSource
			}
			key, ok := t.(string)
			if !ok {
				return nil, ErrCertificateCaptureSource
			}
			switch key {
			case ".id", "name", "size", "type":
			default:
				return nil, ErrCertificateCaptureSource
			}
			if _, seen := fields[key]; seen {
				return nil, ErrCertificateCaptureSource
			}
			var raw json.RawMessage
			if d.Decode(&raw) != nil || len(raw) > 8192 {
				return nil, ErrCertificateCaptureSource
			}
			fields[key] = raw
		}
		if _, e := d.Token(); e != nil {
			return nil, ErrCertificateCaptureSource
		}
		var f captureFile
		if json.Unmarshal(fields[".id"], &f.ID) != nil || !captureText(f.ID, 4096, false) || json.Unmarshal(fields["name"], &f.Name) != nil || !captureText(f.Name, 4096, false) {
			return nil, ErrCertificateCaptureSource
		}
		if raw, ok := fields["type"]; ok {
			if json.Unmarshal(raw, &f.Type) != nil || !captureText(f.Type, 256, true) {
				return nil, ErrCertificateCaptureSource
			}
		}
		if raw, ok := fields["size"]; ok && !bytes.Equal(raw, []byte("null")) {
			if json.Unmarshal(raw, &f.Size) != nil || f.Size < 0 {
				return nil, ErrCertificateCaptureSource
			}
			f.SizeKnown = true
		}
		if ids[f.ID] || names[f.Name] {
			return nil, ErrCertificateCaptureSource
		}
		ids[f.ID], names[f.Name] = true, true
		out = append(out, f)
	}
	if _, e := d.Token(); e != nil {
		return nil, ErrCertificateCaptureSource
	}
	var extra any
	if !errors.Is(d.Decode(&extra), io.EOF) {
		return nil, ErrCertificateCaptureSource
	}
	return out, nil
}
