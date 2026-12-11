# Recover downloaded archives with Community

Community can recover local archives without a paid executable, activation or
licensing service. Built-in S3 discovery and downloading require Pro. Use an
independent S3 client to retrieve the encrypted object, then use local recovery.
Never use a recovery exercise to overwrite a running installation.

Keep the storage endpoint, region, bucket, read credentials, TLS trust and age
identity outside Gonetik. For whole-service archives, also retain the recovery
kit and trusted signing public key independently. Keep the exact object key,
version and ciphertext SHA-256 when available. An ETag is not a substitute.

## Download the exact version

The command forms below were exercised with AWS CLI 1.46.3 against a disposable
TLS S3 fixture. Set `ENDPOINT`, `REGION`, `BUCKET` and `PREFIX` to the intended
storage values, and supply AWS credentials through a protected profile or
environment, never command arguments. For a private CA, add `--ca-bundle` with
its trusted PEM file. Do not disable TLS verification.

```sh
aws --endpoint-url "$ENDPOINT" --region "$REGION" --output json \
  s3api list-object-versions --bucket "$BUCKET" --prefix "$PREFIX" --page-size 1
```

AWS CLI follows service pagination automatically. The deliberately small page
size exercises that behavior; it can be omitted for routine use. Do not add
`--no-paginate` or treat a truncated result as a complete inventory. Choose an
exact `Key` and a non-null `VersionId` from `Versions`, not a delete marker.
A newer version may be corrupt or unintended. Preserve the key literally.

In a private directory, choose an output filename that does not already exist.
Set `KEY` and `VERSION_ID` to the selected values:

```sh
aws --endpoint-url "$ENDPOINT" --region "$REGION" --output json \
  s3api get-object --bucket "$BUCKET" --key "$KEY" \
  --version-id "$VERSION_ID" downloaded.tar.age
```

Require a successful exit and a returned `VersionId` matching the selection.
Compare the downloaded SHA-256 with an independently retained digest if one is
available. A failed transfer may leave a partial file: do not pass it to import
as though it were complete. The archive validator must still authenticate and
validate all contents. A digest measured only after downloading does not prove
the archive's origin.

## Portable router archive

On a fresh recovery workspace, with the saved age identity in a private file:

```sh
gonetik backup recover --headless --verify-only \
  --archive downloaded.tar.age --identity-file recovery-identity.txt \
  --output-dir verify-workspace
```

After checking the preview, import to a different, new output directory:

```sh
gonetik backup recover --headless --confirm \
  --archive downloaded.tar.age --identity-file recovery-identity.txt \
  --output-dir recovered-router-artifacts
```

These commands authenticate the age ciphertext and check the bounded archive
format, member sizes and hashes. They do not establish a producer signature:
portable archives are unsigned. Recovery retains local artifacts and passwords;
it does not connect to a router or automatically apply configuration.

## Signed whole-service archive

Verify against the independently retained signing public document:

```sh
gonetik instance archive verify --archive downloaded.tar.age \
  --identity-file recovery-identity.txt --signer-file signer.json
```

Whole-service archives carry a producer signature. The verifier checks that
signature and every payload before accepting the archive. Verification does not
start the captured executable or an installation. Use the separately confirmed
stage, prepare, validate and publish steps in the whole-service recovery runbook;
the captured executable and its edition remain part of the restoration.

A newer Community executable can verify and stage an older archive but must
refuse preparation when the recorded database schema differs. Use a Community
release matching the archived schema, or the verified captured producer under
the recovery procedure. Never alter migration records or bypass
`CheckRecoverySchema` to force preparation. A refused preparation may retain a
gated working copy; original authenticated staging remains intact and no final
installation is published.
