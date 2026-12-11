# Synthetic PKCS12 fixtures

These certificates and keys are disposable test material generated for this
repository. They have no operational use. The private-container password is
public: `gonetik-synthetic-only`. Public-only containers use an empty password.
No RouterOS, operator or production artifact is included.

Go's standard X.509 library generated the RSA-2048 and P-256 leaves and a P-256
CA with `.invalid` names. OpenSSL 3.2.4 produced the containers independently of
the decoder. The three `.der` files are public certificates used to check the
selected and additional identities.

The private export command was `openssl pkcs12 -export -in LEAF -certfile CA
-inkey ENCRYPTED_KEY -passin file:PASSWORD -passout file:PASSWORD -out OUTPUT`.
The modern profile uses its defaults. The legacy profile adds
`-keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 -nomaciter`.
Password files supply the input/output password on separate lines when the same
file is used twice. Source private keys were encrypted on disk.

Public exports use `-nokeys`, omit `-inkey`/`-passin`, and use an empty password
file. The legacy public profile adds
`-certpbe PBE-SHA1-3DES -macalg sha1 -nomaciter`; the modern public profile adds
`-certpbe NONE -nomac`.

CI reads these fixtures with Go and requires no OpenSSL executable. Synthetic
DER producers in the tests additionally exercise the measured RouterOS layout
with a plain key bag inside an encrypted safe, hostile inner KDF parameters and
explicit identity/key policy failures. The private saved RouterOS containers are
checked separately during development and remain outside Git.
