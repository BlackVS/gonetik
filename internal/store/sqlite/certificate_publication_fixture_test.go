package sqlite

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/asn1"
	"strconv"
	"strings"
)

// Synthetic modern-profile producer adapted from the loopback capture fixture.
// It uses the actual generated capture password, never a production key or file.
func publicationDER(v any) []byte {
	b, e := asn1.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func publicationSeq(parts ...[]byte) []byte {
	return publicationDER(asn1.RawValue{Tag: 16, IsCompound: true, Bytes: bytes.Join(parts, nil)})
}
func publicationOID(text string) []byte {
	var id asn1.ObjectIdentifier
	for _, s := range strings.Split(text, ".") {
		n, _ := strconv.Atoi(s)
		id = append(id, n)
	}
	return publicationDER(id)
}
func publicationWrap(oid string, value []byte) []byte {
	return publicationSeq(publicationOID(oid), publicationDER(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: value}))
}
func publicationPFX(cert, key []byte, password string, includeKey bool) []byte {
	const dataOID = "1.2.840.113549.1.7.1"
	bag := publicationWrap("1.2.840.113549.1.12.10.1.3", publicationWrap("1.2.840.113549.1.9.22.1", publicationDER(cert)))
	safes := [][]byte{publicationWrap(dataOID, publicationDER(publicationSeq(bag)))}
	if includeKey {
		salt := []byte("capture-test-salt")
		iv := bytes.Repeat([]byte{3}, 16)
		derived, _ := pbkdf2.Key(sha256.New, password, salt, 2048, 32)
		block, _ := aes.NewCipher(derived)
		plain := publicationSeq(publicationWrap("1.2.840.113549.1.12.10.1.1", key))
		padding := 16 - len(plain)%16
		plain = append(plain, bytes.Repeat([]byte{byte(padding)}, padding)...)
		encrypted := make([]byte, len(plain))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, plain)
		prf := publicationSeq(publicationOID("1.2.840.113549.2.9"), publicationDER(asn1.NullRawValue))
		algorithm := publicationSeq(publicationOID("1.2.840.113549.1.5.13"), publicationSeq(publicationSeq(publicationOID("1.2.840.113549.1.5.12"), publicationSeq(publicationDER(salt), publicationDER(2048), prf)), publicationSeq(publicationOID("2.16.840.1.101.3.4.1.42"), publicationDER(iv))))
		safes = append(safes, publicationWrap("1.2.840.113549.1.7.6", publicationSeq(publicationDER(0), publicationSeq(publicationOID(dataOID), algorithm, publicationDER(asn1.RawValue{Class: 2, Tag: 0, Bytes: encrypted})))))
	}
	auth := publicationSeq(safes...)
	fields := [][]byte{publicationDER(3), publicationWrap(dataOID, publicationDER(auth))}
	if password != "" {
		// PKCS12 SHA-256 MAC key: one output block, so no subsequent I update.
		bmp := make([]byte, 2*len(password)+2)
		for n := range len(password) {
			bmp[2*n+1] = password[n]
		}
		expand := func(in []byte) []byte {
			out := make([]byte, 64*((len(in)+63)/64))
			for n := range out {
				out[n] = in[n%len(in)]
			}
			return out
		}
		salt := []byte("capture-mac-salt")
		material := append(bytes.Repeat([]byte{3}, 64), expand(salt)...)
		material = append(material, expand(bmp)...)
		a := sha256.Sum256(material)
		for range 2047 {
			a = sha256.Sum256(a[:])
		}
		h := hmac.New(sha256.New, a[:])
		h.Write(auth)
		fields = append(fields, publicationSeq(publicationSeq(publicationSeq(publicationOID("2.16.840.1.101.3.4.2.1"), publicationDER(asn1.NullRawValue)), publicationDER(h.Sum(nil))), publicationDER(salt), publicationDER(2048)))
	}
	return publicationSeq(fields...)
}
