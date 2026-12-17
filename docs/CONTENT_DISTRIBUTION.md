# Offline signed content bundles

CaseLantern can verify an offline ZIP bundle before an operator uses its advisory files. Verification uses Go's standard-library Ed25519 implementation and makes no network calls. Public keys, revocation freshness, and per-content downgrade floors come from an operator-controlled trust policy stored outside the bundle.

```sh
caselantern content verify --bundle reviewed-content.zip --trust /etc/caselantern/trust.json
```

The command verifies a detached signature over the exact UTF-8 bytes of `manifest.json`. The ZIP must contain exactly `manifest.json`, `signature.json`, and each manifest-listed regular file. Every file's declared byte length and lowercase SHA-256 are checked. The verifier rejects duplicate JSON keys, duplicate ZIP names, path traversal, absolute paths, backslashes, symbolic links and directories, unlisted files, oversized archives, expired content, future review dates, unknown/revoked signers, stale revocation policy, and versions below the local minimum. It never extracts files.

The manifest includes the content ID and version, owner, upstream source references, review and expiry times, runtime compatibility labels, and a digest and byte count for every file. `signature.json` has a `key_id` and base64 Ed25519 signature. The operator trust policy contains trusted public keys and explicit `minimum_versions`; it is not read from the content bundle. The trust policy's `revocation_valid_until` must be later than the verifier's clock. If revocation status is stale, verification fails closed. This implementation has no remote revocation service; administrators must refresh the policy through their own controlled process.

The verifier treats versions as numeric dot-separated components (one to four components). It does not infer semantic compatibility from the compatibility labels. It does not create trust roots, sign bundles, distribute keys, extract files, or authorize remediation. Use only a locally reviewed signing process and retain the exact verified bundle digest with case records. The command reports separate SHA-256 values for the full ZIP and signed manifest. It also reports the evaluation time and whether it came from the system clock or an explicitly supplied `--now`. A historical check applies the supplied policy at that time. Each trust key must explicitly set `revoked` to true or false, and any supplied version floor must use valid numeric version syntax. Verification applies to the bytes in the ZIP. Local packs outside it have independent identities. Ordinary local packs remain usable for private authoring and explicitly local workflows; a public distribution workflow must gate acceptance on successful verification.

See [manifest schema](content-manifest-v1alpha1.schema.json) and [trust policy schema](content-trust-policy-v1alpha1.schema.json). All examples and key material in tests are synthetic.
