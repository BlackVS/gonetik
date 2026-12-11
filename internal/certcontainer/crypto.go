package certcontainer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"hash"
)

const (
	oidSHA1       = "1.3.14.3.2.26"
	oidSHA256     = "2.16.840.1.101.3.4.2.1"
	oidTripleDES  = "1.2.840.113549.1.12.1.3"
	oidPBES2      = "1.2.840.113549.1.5.13"
	oidPBKDF2     = "1.2.840.113549.1.5.12"
	oidHMACSHA256 = "1.2.840.113549.2.9"
	oidAES256     = "2.16.840.1.101.3.4.1.42"
)

func (d *decoder) charge(iterations, blocks int) error {
	if iterations < 1 {
		return ErrInvalid
	}
	if iterations > maxIterations || blocks < 1 || iterations > (maxWork-d.work)/blocks {
		return ErrLimit
	}
	d.work += iterations * blocks
	return nil
}
func validSalt(s []byte) bool { return len(s) >= 8 && len(s) <= 64 }
func (d *decoder) verifyMAC(data, message []byte) error {
	f, e := d.sequence(data, 2, 3)
	if e != nil {
		return e
	}
	digest, e := d.sequence(f[0].FullBytes, 2, 2)
	if e != nil {
		return e
	}
	algorithm, e := d.sequence(digest[0].FullBytes, 1, 2)
	if e != nil {
		return e
	}
	id, e := oid(algorithm[0])
	if e != nil {
		return e
	}
	if !nullOrAbsent(algorithm) {
		return ErrUnsupported
	}
	var makeHash func() hash.Hash
	switch id {
	case oidSHA1:
		makeHash = sha1.New
	case oidSHA256:
		makeHash = sha256.New
	default:
		return ErrUnsupported
	}
	mac, e := octets(digest[1])
	if e != nil {
		return e
	}
	salt, e := octets(f[1])
	if e != nil {
		return e
	}
	if !validSalt(salt) || len(mac) != makeHash().Size() {
		return ErrInvalid
	}
	iterations := 1
	if len(f) == 3 {
		iterations, e = number(f[2])
		if e != nil {
			return e
		}
	}
	if e = d.charge(iterations, 1); e != nil {
		return e
	}
	key := legacyKDF(makeHash, salt, d.bmp, iterations, 3, makeHash().Size())
	h := hmac.New(makeHash, key)
	_, _ = h.Write(message)
	if !hmac.Equal(mac, h.Sum(nil)) {
		return ErrInvalid
	}
	return nil
}
func (d *decoder) decrypt(algorithm, ciphertext []byte) ([]byte, error) {
	f, e := d.sequence(algorithm, 2, 2)
	if e != nil {
		return nil, e
	}
	id, e := oid(f[0])
	if e != nil {
		return nil, e
	}
	var block cipher.Block
	var iv []byte
	switch id {
	case oidTripleDES:
		params, e := d.sequence(f[1].FullBytes, 2, 2)
		if e != nil {
			return nil, e
		}
		salt, e := octets(params[0])
		if e != nil {
			return nil, e
		}
		iterations, e := number(params[1])
		if e != nil {
			return nil, e
		}
		if !validSalt(salt) {
			return nil, ErrInvalid
		}
		if len(ciphertext) == 0 || len(ciphertext)%des.BlockSize != 0 {
			return nil, ErrInvalid
		}
		if e = d.charge(iterations, 3); e != nil {
			return nil, e
		}
		key := legacyKDF(sha1.New, salt, d.bmp, iterations, 1, 24)
		iv = legacyKDF(sha1.New, salt, d.bmp, iterations, 2, 8)
		block, e = des.NewTripleDESCipher(key)
		if e != nil {
			return nil, ErrInvalid
		}
	case oidPBES2:
		block, iv, e = d.aesCipher(f[1].FullBytes, len(ciphertext))
		if e != nil {
			return nil, e
		}
	default:
		return nil, ErrUnsupported
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	padding := int(plain[len(plain)-1])
	if padding < 1 || padding > block.BlockSize() {
		return nil, ErrInvalid
	}
	if !bytes.Equal(plain[len(plain)-padding:], bytes.Repeat([]byte{byte(padding)}, padding)) {
		return nil, ErrInvalid
	}
	return plain[:len(plain)-padding], nil
}
func (d *decoder) aesCipher(data []byte, ciphertextSize int) (cipher.Block, []byte, error) {
	f, e := d.sequence(data, 2, 2)
	if e != nil {
		return nil, nil, e
	}
	kdf, e := d.sequence(f[0].FullBytes, 2, 2)
	if e != nil {
		return nil, nil, e
	}
	id, e := oid(kdf[0])
	if e != nil {
		return nil, nil, e
	}
	if id != oidPBKDF2 {
		return nil, nil, ErrUnsupported
	}
	params, e := d.sequence(kdf[1].FullBytes, 2, 4)
	if e != nil {
		return nil, nil, e
	}
	salt, e := octets(params[0])
	if e != nil {
		return nil, nil, e
	}
	iterations, e := number(params[1])
	if e != nil {
		return nil, nil, e
	}
	if !validSalt(salt) {
		return nil, nil, ErrInvalid
	}
	prfIndex := 2
	if len(params) == 2 {
		return nil, nil, ErrUnsupported
	}
	if tag(params[2], asn1.TagInteger) {
		keyLength, e := number(params[2])
		if e != nil || keyLength != 32 {
			return nil, nil, ErrUnsupported
		}
		if len(params) != 4 {
			return nil, nil, ErrUnsupported
		}
		prfIndex = 3
	} else if len(params) != 3 {
		return nil, nil, ErrInvalid
	}
	prf, e := d.sequence(params[prfIndex].FullBytes, 1, 2)
	if e != nil {
		return nil, nil, e
	}
	id, e = oid(prf[0])
	if e != nil {
		return nil, nil, e
	}
	if id != oidHMACSHA256 || !nullOrAbsent(prf) {
		return nil, nil, ErrUnsupported
	}
	enc, e := d.sequence(f[1].FullBytes, 2, 2)
	if e != nil {
		return nil, nil, e
	}
	id, e = oid(enc[0])
	if e != nil {
		return nil, nil, e
	}
	if id != oidAES256 {
		return nil, nil, ErrUnsupported
	}
	iv, e := octets(enc[1])
	if e != nil {
		return nil, nil, e
	}
	if len(iv) != aes.BlockSize || ciphertextSize == 0 || ciphertextSize%aes.BlockSize != 0 {
		return nil, nil, ErrInvalid
	}
	if e = d.charge(iterations, 1); e != nil {
		return nil, nil, e
	}
	key, e := pbkdf2.Key(sha256.New, d.password, salt, iterations, 32)
	if e != nil {
		return nil, nil, ErrInvalid
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, nil, ErrInvalid
	}
	return block, iv, nil
}

// legacyKDF implements RFC7292 Appendix B.2 for SHA-1/SHA-256 (64-byte hash
// blocks). Only callers that have admitted salt/password/iterations/output size
// and charged aggregate work may invoke it. It is not a password-storage KDF.
func legacyKDF(makeHash func() hash.Hash, salt, password []byte, iterations int, id byte, size int) []byte {
	const v = 64
	expand := func(pattern []byte) []byte {
		if len(pattern) == 0 {
			return nil
		}
		out := make([]byte, ((len(pattern)+v-1)/v)*v)
		for i := range out {
			out[i] = pattern[i%len(pattern)]
		}
		return out
	}
	i := append(expand(salt), expand(password)...)
	diversifier := bytes.Repeat([]byte{id}, v)
	h := makeHash()
	var result []byte
	for len(result) < size {
		h.Reset()
		h.Write(diversifier)
		h.Write(i)
		a := h.Sum(nil)
		for round := 1; round < iterations; round++ {
			h.Reset()
			h.Write(a)
			a = h.Sum(a[:0])
		}
		result = append(result, a...)
		// Add the repeated digest plus one to each big-endian v-byte block.
		for offset := 0; offset < len(i); offset += v {
			carry := 1
			for j := v - 1; j >= 0; j-- {
				sum := int(i[offset+j]) + int(a[j%len(a)]) + carry
				i[offset+j] = byte(sum)
				carry = sum >> 8
			}
		}
	}
	return result[:size]
}
