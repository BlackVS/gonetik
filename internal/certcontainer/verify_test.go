package certcontainer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"hash"
	"math/big"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testPassword = "gonetik-synthetic-only"

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/" + name)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestIndependentFixtures(t *testing.T) {
	for _, tc := range []struct {
		name, cert, pass string
		mode             Mode
		mac              bool
	}{
		{"rsa-legacy.p12", "rsa.der", testPassword, PrivateKeyRequired, true},
		{"rsa-modern.p12", "rsa.der", testPassword, PrivateKeyRequired, true},
		{"ec-modern.p12", "ec.der", testPassword, PrivateKeyRequired, true},
		{"rsa-public-legacy.p12", "rsa.der", "", PublicOnly, true},
		{"rsa-public-modern.p12", "rsa.der", "", PublicOnly, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixture(t, tc.name)
			pin := sha256.Sum256(fixture(t, tc.cert))
			r, e := Verify(b, tc.pass, pin, tc.mode)
			if e != nil {
				t.Fatal(e)
			}
			if r.Selected.SHA256 != pin || r.HasPrivateKey != (tc.mode == PrivateKeyRequired) || r.HasMAC != tc.mac || r.SizeBytes != len(b) || r.SHA256 != sha256.Sum256(b) || len(r.Others) != 1 || r.Others[0].SHA256 != sha256.Sum256(fixture(t, "ca.der")) {
				t.Fatal("independently produced content metadata mismatch")
			}
			if r.Selected.BasicConstraintsKnown || r.Selected.IsCA || r.Selected.KeyCertSign || !r.Others[0].BasicConstraintsKnown || !r.Others[0].IsCA {
				t.Fatal("unknown leaf constraints or additional CA metadata changed")
			}
			for _, bad := range [][]byte{b[:len(b)/2], append(append([]byte{}, b...), 0), bytes.Repeat([]byte{0xff}, len(b))} {
				r, e := Verify(bad, tc.pass, pin, tc.mode)
				if e == nil || !reflect.DeepEqual(r, Report{}) {
					t.Fatal("invalid container accepted or partial result returned")
				}
			}
			if tc.mode == PrivateKeyRequired {
				if r, e := Verify(b, "wrong-password", pin, tc.mode); !errors.Is(e, ErrInvalid) || !reflect.DeepEqual(r, Report{}) {
					t.Fatal("wrong password accepted")
				}
				broken := append([]byte{}, b...)
				broken[len(broken)-1] ^= 1
				if _, e := Verify(broken, tc.pass, pin, tc.mode); e == nil {
					t.Fatal("authenticated content corruption accepted")
				}
			}
			wrong := pin
			wrong[0] ^= 1
			if _, e := Verify(b, tc.pass, wrong, tc.mode); !errors.Is(e, ErrIdentity) {
				t.Fatal("unselected identity accepted")
			}
		})
	}
}

// Synthetic DER producers model adversarial field combinations without OpenSSL
// at test time. The checked-in OpenSSL fixtures independently test the crypto.
func marshal(v any) []byte {
	b, e := asn1.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func seq(fields ...[]byte) []byte {
	return marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(fields, nil)})
}
func objectID(s string) []byte {
	var id asn1.ObjectIdentifier
	for _, p := range strings.Split(s, ".") {
		n, e := strconv.Atoi(p)
		if e != nil {
			panic(e)
		}
		id = append(id, n)
	}
	return marshal(id)
}
func wrap(id string, data []byte) []byte {
	return seq(objectID(id), marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: data}))
}
func bmp(s string) []byte {
	out := make([]byte, 2*len(s)+2)
	for i := range len(s) {
		out[2*i+1] = s[i]
	}
	return out
}
func testPair(t *testing.T) ([]byte, []byte) {
	return testPairCurve(t, elliptic.P256())
}
func testPairCurve(t *testing.T, curve elliptic.Curve) ([]byte, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(curve, rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic.invalid"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0)}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	pkcs8, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return der, pkcs8
}
func certBag(der []byte) []byte      { return wrap(oidCertBag, wrap(oidX509, marshal(der))) }
func dataSafe(bags ...[]byte) []byte { return wrap(oidData, marshal(seq(bags...))) }
func pfx(auth []byte, mac bool, iterations int, password string) []byte {
	fields := [][]byte{marshal(3), wrap(oidData, marshal(auth))}
	if mac {
		salt := []byte("fixture-salt-1234")
		key := legacyKDF(sha256.New, salt, bmp(password), iterations, 3, 32)
		h := hmac.New(sha256.New, key)
		h.Write(auth)
		fields = append(fields, seq(seq(seq(objectID(oidSHA256), marshal(asn1.NullRawValue)), marshal(h.Sum(nil))), marshal(salt), marshal(iterations)))
	}
	return seq(fields...)
}
func aesAlgorithm(iterations, keyLength, ivLength int, salt []byte) []byte {
	prf := seq(objectID(oidHMACSHA256), marshal(asn1.NullRawValue))
	params := [][]byte{marshal(salt), marshal(iterations)}
	if keyLength != 0 {
		params = append(params, marshal(keyLength))
	}
	params = append(params, prf)
	return seq(objectID(oidPBES2), seq(seq(objectID(oidPBKDF2), seq(params...)), seq(objectID(oidAES256), marshal(make([]byte, ivLength)))))
}
func encryptedSafe(bags ...[]byte) []byte { return encryptedSafeIterations(2048, bags...) }
func encryptedSafeIterations(iterations int, bags ...[]byte) []byte {
	salt := []byte("fixture-salt-1234")
	algorithm := aesAlgorithm(iterations, 32, 16, salt)
	key, e := pbkdf2.Key(sha256.New, testPassword, salt, iterations, 32)
	if e != nil {
		panic(e)
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		panic(e)
	}
	plain := seq(bags...)
	padding := 16 - len(plain)%16
	plain = append(plain, bytes.Repeat([]byte{byte(padding)}, padding)...)
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, make([]byte, 16)).CryptBlocks(ciphertext, plain)
	return wrap(oidEncryptedData, seq(marshal(0), seq(objectID(oidData), algorithm, marshal(asn1.RawValue{Class: 2, Tag: 0, Bytes: ciphertext}))))
}
func TestMeasuredModernLayout(t *testing.T) {
	cert, key := testPair(t)
	pin := sha256.Sum256(cert)
	// RouterOS 7.24.2 puts a plain key bag INSIDE an encrypted safe. The
	// OpenSSL modern fixture instead has a shrouded key bag in a data safe.
	container := pfx(seq(dataSafe(certBag(cert), certBag(fixture(t, "ca.der"))), encryptedSafe(wrap(oidKeyBag, key))), true, 2048, testPassword)
	r, e := Verify(container, testPassword, pin, PrivateKeyRequired)
	if e != nil || !r.HasPrivateKey || len(r.Others) != 1 {
		t.Fatalf("measured encrypted-safe layout: %v", e)
	}
	// Expired fixtures remain recoverable: verification makes no time/trust claim.
	parsed, _ := x509.ParseCertificate(cert)
	if !parsed.NotAfter.Before(time.Now()) {
		t.Fatal("fixture was not expired")
	}
}

func TestStandardECCurves(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			cert, key := testPairCurve(t, curve)
			pin := sha256.Sum256(cert)
			data := pfx(seq(dataSafe(certBag(cert)), encryptedSafe(wrap(oidKeyBag, key))), true, 2048, testPassword)
			if r, e := Verify(data, testPassword, pin, PrivateKeyRequired); e != nil || !r.HasPrivateKey {
				t.Fatalf("standard curve rejected: %v", e)
			}
		})
	}
}
func TestKeyAndIdentityPolicy(t *testing.T) {
	cert, key := testPair(t)
	_, wrongKey := testPair(t)
	pin := sha256.Sum256(cert)
	for _, tc := range []struct {
		name string
		data []byte
		mode Mode
		pass string
		want error
	}{
		{"missing-key", pfx(seq(dataSafe(certBag(cert))), false, 0, ""), PrivateKeyRequired, testPassword, ErrMissingKey},
		{"public", pfx(seq(dataSafe(certBag(cert))), false, 0, ""), PublicOnly, "", nil},
		{"unexpected-key", pfx(seq(dataSafe(certBag(cert), wrap(oidKeyBag, key))), false, 0, ""), PublicOnly, "", ErrUnexpectedKey},
		{"unprotected-key", pfx(seq(dataSafe(certBag(cert), wrap(oidKeyBag, key))), true, 1, testPassword), PrivateKeyRequired, testPassword, ErrInvalid},
		{"no-mac-key", pfx(seq(dataSafe(certBag(cert), wrap(oidKeyBag, key))), false, 0, ""), PrivateKeyRequired, testPassword, ErrInvalid},
		{"two-keys", pfx(seq(dataSafe(certBag(cert)), encryptedSafe(wrap(oidKeyBag, key), wrap(oidKeyBag, key))), true, 1, testPassword), PrivateKeyRequired, testPassword, ErrAmbiguous},
		{"mismatched-key", pfx(seq(dataSafe(certBag(cert)), encryptedSafe(wrap(oidKeyBag, wrongKey))), true, 1, testPassword), PrivateKeyRequired, testPassword, ErrKeyMismatch},
		{"duplicate-cert", pfx(seq(dataSafe(certBag(cert), certBag(cert))), false, 0, ""), PublicOnly, "", ErrAmbiguous},
		{"unknown-bag", pfx(seq(dataSafe(wrap("1.2.3.4", seq()))), false, 0, ""), PublicOnly, "", ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, e := Verify(tc.data, tc.pass, pin, tc.mode)
			if !errors.Is(e, tc.want) {
				t.Fatalf("got %v want %v", e, tc.want)
			}
			if e != nil && !reflect.DeepEqual(r, Report{}) {
				t.Fatal("partial metadata on failure")
			}
		})
	}
}
func TestLimitsBeforeDerivation(t *testing.T) {
	salt := []byte("fixture-salt-1234")
	for _, tc := range []struct {
		name      string
		algorithm []byte
		want      error
	}{
		{"huge-iterations", aesAlgorithm(1<<31-1, 32, 16, salt), ErrLimit},
		{"zero-iterations", aesAlgorithm(0, 32, 16, salt), ErrInvalid},
		{"negative-iterations", aesAlgorithm(-1, 32, 16, salt), ErrInvalid},
		{"huge-key-length", aesAlgorithm(2048, 1<<30, 16, salt), ErrUnsupported},
		{"bad-iv", aesAlgorithm(2048, 32, 15, salt), ErrInvalid},
		{"huge-salt", aesAlgorithm(2048, 32, 16, make([]byte, 1000)), ErrInvalid},
		{"short-salt", aesAlgorithm(2048, 32, 16, []byte("x")), ErrInvalid},
		{"unknown-algorithm", seq(objectID("1.2.3.4"), seq()), ErrUnsupported},
		{"default-prf", seq(objectID(oidPBES2), seq(seq(objectID(oidPBKDF2), seq(marshal(salt), marshal(2048))), seq(objectID(oidAES256), marshal(make([]byte, 16))))), ErrUnsupported},
		{"legacy-huge", seq(objectID(oidTripleDES), seq(marshal(salt), marshal(1<<31-1))), ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &decoder{password: testPassword, bmp: bmp(testPassword)}
			_, e := d.decrypt(tc.algorithm, make([]byte, 16))
			if !errors.Is(e, tc.want) || d.work != 0 {
				t.Fatalf("work admitted on invalid parameters: %v, %d", e, d.work)
			}
		})
	}
	for _, n := range []int{-1, 0, 1<<31 - 1} {
		t.Run("mac-iterations-"+strconv.Itoa(n), func(t *testing.T) {
			mac := seq(seq(seq(objectID(oidSHA1), marshal(asn1.NullRawValue)), marshal(make([]byte, 20))), marshal(salt), marshal(n))
			d := &decoder{bmp: bmp(testPassword)}
			e := d.verifyMAC(mac, []byte("message"))
			if e == nil || d.work != 0 {
				t.Fatal("invalid MAC work admitted")
			}
		})
	}
	d := &decoder{}
	if d.charge(maxIterations, 3) != nil || d.charge(maxIterations, 2) != nil || !errors.Is(d.charge(1, 1), ErrLimit) {
		t.Fatal("aggregate KDF bound ignored")
	}
}
func TestEncryptedInnerKDFLimit(t *testing.T) {
	cert, _ := testPair(t)
	pin := sha256.Sum256(cert)
	inner := wrap(oidShroudedKeyBag, seq(aesAlgorithm(1<<31-1, 32, 16, []byte("fixture-salt-1234")), marshal(make([]byte, 16))))
	container := pfx(seq(dataSafe(certBag(cert)), encryptedSafe(inner)), true, 2048, testPassword)
	d := &decoder{mode: PrivateKeyRequired, password: testPassword, bmp: bmp(testPassword)}
	if e := d.read(container); !errors.Is(e, ErrLimit) || d.work != 4096 {
		t.Fatalf("inner KDF was not refused after bounded outer work: %v work=%d", e, d.work)
	}
	if r, e := Verify(container, testPassword, pin, PrivateKeyRequired); !errors.Is(e, ErrLimit) || !reflect.DeepEqual(r, Report{}) {
		t.Fatal("hidden hostile KDF accepted")
	}
}

func TestAggregateKDFLimit(t *testing.T) {
	cert, _ := testPair(t)
	safe := encryptedSafeIterations(maxIterations, certBag(cert))
	container := pfx(seq(safe, safe, safe, safe, safe), true, 1, testPassword)
	d := &decoder{mode: PrivateKeyRequired, password: testPassword, bmp: bmp(testPassword)}
	if e := d.read(container); !errors.Is(e, ErrLimit) || d.work != 80001 {
		t.Fatalf("aggregate outer KDF work not bounded: %v work=%d", e, d.work)
	}
}

func TestLegacyKDFKnownAnswers(t *testing.T) {
	// Independently generated with OpenSSL 3.2.4 `kdf ... PKCS12KDF`,
	// password BMP hex 00740065007300740000, salt hex 0102030405060708.
	for _, tc := range []struct {
		hash             func() hash.Hash
		iterations, size int
		id               byte
		want             string
	}{
		{sha1.New, 2048, 24, 1, "f559d31654951fda49f213311c1b8ebf8b35905ebdbbedf1"},
		{sha1.New, 2048, 8, 2, "a397bd4cb53d270d"},
		{sha256.New, 2048, 32, 3, "b3f5946f07e9a71591ff6627cc5645caed2866b00d965f7e92e282a6d6b93e38"},
		{sha1.New, 1, 20, 3, "3a252deeb303934ab983f82fa020779d5a0c9a10"},
	} {
		got := legacyKDF(tc.hash, []byte{1, 2, 3, 4, 5, 6, 7, 8}, bmp("test"), tc.iterations, tc.id, tc.size)
		if hex.EncodeToString(got) != tc.want {
			t.Fatal("independent PKCS12 derivation mismatch")
		}
	}
}

func TestKeySizeAdmission(t *testing.T) {
	cert, _ := testPair(t)
	pin := sha256.Sum256(cert)
	largeInteger := marshal(asn1.RawValue{Tag: asn1.TagInteger, Bytes: append([]byte{1}, make([]byte, 513)...)})
	inner := seq(marshal(0), largeInteger, marshal(65537), marshal(1), marshal(1), marshal(1), marshal(1), marshal(1), marshal(1))
	key := seq(marshal(0), seq(objectID("1.2.840.113549.1.1.1"), marshal(asn1.NullRawValue)), marshal(inner))
	container := pfx(seq(dataSafe(certBag(cert)), encryptedSafe(wrap(oidKeyBag, key))), true, 1, testPassword)
	if _, e := Verify(container, testPassword, pin, PrivateKeyRequired); !errors.Is(e, ErrLimit) {
		t.Fatalf("huge inner RSA integer reached key arithmetic: %v", e)
	}
	if _, e := Verify([]byte{0}, strings.Repeat("x", 257), pin, PrivateKeyRequired); !errors.Is(e, ErrLimit) {
		t.Fatal("password length unbounded")
	}
	if _, e := Verify([]byte{0}, "non-ascii-\u2022", pin, PrivateKeyRequired); !errors.Is(e, ErrUnsupported) {
		t.Fatal("unsupported password encoding accepted")
	}
}
func TestStructuralLimitsAndStaticErrors(t *testing.T) {
	cert, _ := testPair(t)
	pin := sha256.Sum256(cert)
	deep := marshal(asn1.NullRawValue)
	for range maxDepth + 2 {
		deep = seq(deep)
	}
	nodes := make([][]byte, maxNodes+1)
	for i := range nodes {
		nodes[i] = marshal(asn1.NullRawValue)
	}
	certs := make([][]byte, maxCertificates+1)
	for i := range certs {
		certs[i] = certBag(cert)
	}
	safes := make([][]byte, maxSafes+1)
	for i := range safes {
		safes[i] = dataSafe(certBag(cert))
	}
	for _, b := range [][]byte{make([]byte, MaxBytes+1), deep, seq(nodes...), pfx(seq(dataSafe(certs...)), false, 0, ""), pfx(seq(safes...), false, 0, "")} {
		if r, e := Verify(b, "", pin, PublicOnly); !errors.Is(e, ErrLimit) || !reflect.DeepEqual(r, Report{}) {
			t.Fatalf("structure bound: %v", e)
		}
	}
	d := &decoder{parsedBytes: maxParsedBytes}
	if !errors.Is(d.admit([]byte{0}), ErrLimit) {
		t.Fatal("aggregate DER byte bound ignored")
	}
	bad := pfx(seq(dataSafe(wrap(oidCertBag, seq(objectID(oidX509), marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: marshal([]byte("PRIVATE-SENTINEL"))}))))), false, 0, "")
	if r, e := Verify(bad, "", pin, PublicOnly); e == nil || strings.Contains(e.Error(), "SENTINEL") || !reflect.DeepEqual(r, Report{}) {
		t.Fatal("raw diagnostic or partial result exposed")
	}
	for _, mode := range []Mode{0, 3} {
		if _, e := Verify(fixture(t, "rsa-public-modern.p12"), "", pin, mode); !errors.Is(e, ErrInvalid) {
			t.Fatal("implicit key mode accepted")
		}
	}
	if _, e := Verify([]byte{0}, "", [32]byte{}, PublicOnly); !errors.Is(e, ErrInvalid) {
		t.Fatal("unknown selection identity accepted")
	}
}

func FuzzVerify(f *testing.F) {
	f.Add(fixture(f, "rsa-legacy.p12"), true)
	f.Add(fixture(f, "rsa-modern.p12"), true)
	f.Add(fixture(f, "rsa-public-modern.p12"), false)
	f.Add([]byte{0}, false)
	pin := sha256.Sum256(fixture(f, "rsa.der"))
	f.Fuzz(func(t *testing.T, data []byte, private bool) {
		mode := PublicOnly
		pass := ""
		if private {
			mode = PrivateKeyRequired
			pass = testPassword
		}
		r, e := Verify(data, pass, pin, mode)
		if e != nil && !reflect.DeepEqual(r, Report{}) {
			t.Fatal("partial verification on failure")
		}
	})
}
