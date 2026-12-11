# Cold-copy certificate fixture

`rsa-capture.p12.base64` is the disposable RSA key and certificate from
`../../certcontainer/testdata/rsa-modern.p12`, re-encrypted with OpenSSL 3
using the synthetic password
`0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`.
Base64 keeps the fixture reviewable as a text change. It is never a credential
for a real device. The certificate DER remains `rsa.der` in that directory.

The conversion decoded the original fixture to an encrypted temporary PEM,
then used `openssl pkcs12 -export` with the same encrypted key and certificate.
The capture-format password was supplied through a process environment variable;
the temporary files were removed. Tests do not require OpenSSL to be installed.
