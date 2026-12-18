# Release signing decisions

No production key or signature is created by the candidate workflow. The following options require owner and security review before distribution.

| Purpose | Candidate mechanism | Operational complexity | Prerequisites and offline verification |
| --- | --- | --- | --- |
| Artifact manifest | A detached signature over a canonical manifest of filenames and SHA-256 digests, using a maintained signing tool and offline-protected release key | Medium: format and verifier distribution, rotation and incident drills | Publish a trusted public key through an independent channel; document offline verification and revocation snapshots. A checksum alone does not authenticate origin. |
| Build provenance | Signed in-toto/SLSA provenance with subject digests and a trusted builder identity | Medium to high: identity policy, runner isolation, attestation retention | Decide which builders and identities are trusted. Offline verification requires cached certificates, roots, transparency evidence and policy; unsigned JSON build records are claims only. |
| Windows | Authenticode with an organization-controlled code-signing certificate and timestamp | High: certificate lifecycle, secure signing service and timestamp availability | Select certificate provider, custody and revocation procedures; verify signatures and timestamp chains on supported Windows versions. |
| macOS | Developer ID signing and Apple notarization, including stapling where applicable | High: Apple enrollment, signing and notarization infrastructure | Decide distribution and package format; protect credentials and verify Gatekeeper behavior. Offline checks require stapled tickets and appropriate trust material. |

Release keys should be separate from build workers. Assign owners and backups, define audited authorization, hardware-backed storage where appropriate, rotation with overlap, compromise response, revocation distribution to disconnected users, and tested recovery. No mechanism here is a decision to purchase certificates or publish artifacts.
