# Phase 6 — Private credential claims

Phase 6 adds actual Circom 2 / Circomlib Poseidon circuits, Groth16 proving in a browser Web Worker, off-chain SnarkJS verification, and a live check against the existing Ethereum registry. The Privacy Center supports verified-identity possession, age 18+, and current credential validity. The administrator's Zero-Knowledge Proofs page contains enrollment review, recorded statistics, artifact integrity, verification history, application registration, and an isolated cryptographic demonstration.

This is an academic prototype using fictional identities. It has not received an independent cryptographic audit.

## Windows startup

Keep the Phase 5 local Hardhat node and its existing deployment running; do not reset the chain or redeploy over the existing manifest. Follow [PHASE5.md](PHASE5.md) for its startup and issuer configuration. Existing GraphSAGE and Isolation Forest artifacts are reused; no model training is needed.

From the workspace root:

~~~powershell
cd C:\PROJECTS\VerityID\zk
npm.cmd ci
npm.cmd run verify
# For a fresh installation ONLY, when artifacts/2.0.0/manifest.json does not exist:
# npm.cmd run setup

cd ..\frontend
npm.cmd ci
npm.cmd run build

cd ..\backend
# For an existing Phase 5 database, stop its API first, then back up and migrate:
# .\.venv\Scripts\python -m scripts.migrate_phase6
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# In another terminal:
cd C:\PROJECTS\VerityID\frontend
npm.cmd run dev -- --host 127.0.0.1
~~~

Node 22 and the existing Python virtual environment are required. Circom's WASM compiler is installed by npm; no global Rust compiler is needed. Dependencies are pinned in the ZK package and all npm lockfiles. API startup applies migration 6 and registers verification-key checksums. Back up the SQLite database before upgrading; use SQLite's backup API if it is open. Migration 6 preserves previous records and blockchain commitments, expands credential uniqueness to user/deployment/schema/generation, and adds five tables. An old inline uniqueness constraint is rebuilt transactionally with row/index/foreign-key validation.

If this Windows machine inherits an SSLKEYLOGFILE pointing outside its writable directories, clear that variable in the terminal running the application/tests: `$env:SSLKEYLOGFILE=$null`. This is a local Python/Web3 import issue; do not alter system-wide settings.

Optional `VERITY_ZK_DIR` points to an artifact parent containing `2.0.0`. Artifact checksums pinned in SQLite must still match. No new signing secret belongs in browser configuration. Keep the existing .env private.

## Holder enrollment and backup

1. Approve the user's fictional identity through the existing identity review screen.
2. Enable MFA in Security Center and verify the session within ten minutes of holder enrollment.
3. Open **Privacy Center → Create or reissue a version 2 holder credential**. Set a unique backup passphrase (minimum 12 characters).
4. The issuer supplies the authenticated holder with their already-verified DOB and issuance binding material. The browser generates a nonzero 128-bit holder secret using Web Crypto and computes the Poseidon commitment.
5. A dedicated issuance circuit proves that this commitment contains the same DOB and context as the issuer's expected attribute binding. Only the proof and public signals are submitted.
6. The browser downloads an encrypted holder backup. Keep it securely: the server has no copy of the holder secret or backup passphrase.
7. An administrator with recent MFA reviews the binding request in **Zero-Knowledge Proofs → Holder issuance** and approves a new on-chain reference using the existing durable transaction outbox.
8. Unlock the downloaded backup after a page reload. Choose a claim, review its audience and purpose, and select **Generate Proof**.

Version 1 SHA-256 credentials remain usable for their existing status workflow. Version 2 uses a new reference; existing history and on-chain commitments are never rewritten. Reissuance after secret loss requires revocation of the previous version 2 credential and a new enrollment. A suspended credential must be revoked before replacement. A pending enrollment can be cancelled in Privacy Center. Never approve a binding request unless the holder saved its backup.

Backups use Web Crypto AES-256-GCM, a random 96-bit IV, a random 128-bit salt, and PBKDF2-HMAC-SHA256 with 310,000 iterations. The decrypted witness lives in page/worker memory only; it is not stored in localStorage or IndexedDB. Lock the local credential or leave the page to release those references. JavaScript garbage collection cannot guarantee immediate memory erasure. Backups can be attacked offline if their passphrase is weak. Browser compromise/XSS, malicious extensions, endpoint compromise, and an untrusted artifact-serving origin are outside this prototype's protection.

## Circuit statements and public signals

Canonical dates are decimal YYYYMMDD. The issuer validates a real calendar date using the existing identity schema. The circuit enforces 32-bit dates and the range 19000101–99991231; Gregorian calendar validity is inherited from issuer-bound enrollment, not independently proven by the circuit.

Version 2 commitment:
`Poseidon(dob, holderSecret, 2, credentialContext)`.

Issuer attribute binding:
`Poseidon(dob, issuerSalt, credentialContext)`.

The issuer derives salt/context from domain-separated HMAC values under its existing matching secret and retains only the resulting public attribute binding. It never receives the holder secret. Both issuance and later claim circuits constrain the same commitment opening.

The public output is:
`bindingTag = Poseidon(holderSecret, commitment, nonce, applicationContext, sessionContext)`.

The ordered public-signal arrays are:

| Circuit | Ordered public signals |
|---|---|
| credential_ownership | bindingTag, commitment, nonce, applicationContext, sessionContext, schema |
| age_verification | the ownership sequence, then cutoff |
| credential_binding | the ownership sequence, then attributeBinding |

The extra bindingTag ensures the nonce, application, and session are actually constrained in the proof. Secret/context/nonce/application/session values are 128-bit constrained; holderSecret and nonce must be nonzero. Schema is constrained to 2. Circomlib comparison components operate on explicitly bounded 32-bit values. The age circuit proves DOB <= cutoff. The backend computes the cutoff from its UTC current date, subtracting 18 calendar years (February 29 fallback: February 28). Clients cannot set the cutoff. This is the prototype's age-date convention, not a jurisdiction-specific legal eligibility determination.

Compiled constraints with O2: ownership 1357, age 1421, issuance binding 1746. Tests mutate every ownership public input and exercise age boundaries, out-of-range values, wrong secrets, changed DOB, wrong keys, and mismatched issuer binding.

## Setup and artifact trust

`zk/scripts/setup.mjs` compiles R1CS/WASM/SYM, creates a local BN254/Bn128 Powers of Tau ceremony (power 12), adds fresh random phase-one entropy, prepares phase two, performs a circuit-specific Groth16 setup with a fresh contribution, verifies zkeys, exports verification keys, and writes a SHA-256 manifest. It refuses to overwrite an existing version manifest. `npm.cmd run verify` checks every recorded artifact.

Artifacts are separated by version and circuit under `zk/artifacts/2.0.0`. Each contains circuit.r1cs, circuit.wasm, circuit_final.zkey, and verification_key.json. The database pins the manifest hash, the backend checks the selected key, and the worker checks downloaded proving artifact hashes. Changing files in place fails closed. Pinning is trust-on-first-registration; it cannot protect an installation already compromised before registration. A new ceremony requires a new supported version, explicit registration, and a holder migration plan.

**This is a single-party development ceremony, not a production multi-party setup.** Security depends on the setup randomness remaining unknown and being discarded, plus circuit/toolchain correctness. The local operator controlled the entire ceremony; there is no independent assurance of toxic-waste destruction.

BN254 was selected for compatibility with this Circomlib Poseidon prototype. The current [SnarkJS documentation](https://github.com/iden3/snarkjs) recommends BLS12-381 for new production projects and warns about BN128 security. Do not treat this implementation as production-grade cryptography. A production design needs independent review, an appropriate modern curve/security target, audited circuits and witness handling, and a properly conducted ceremony. Circom references: [compiler installation](https://docs.circom.io/getting-started/installation/), [constraint generation](https://docs.circom.io/circom-language/constraint-generation/), [Circomlib](https://github.com/iden3/circomlib).

## Verification and replay protection

The verifier selects the circuit/key from the server-side challenge, validates strict proof shape and field scalars, and compares all expected public values in their exact order. The Node module only verifies proofs; operational proof generation runs in the browser. An isolated test helper generates fictional witnesses for automated tests and demonstration runs.

Challenges last five minutes, use cryptographic random nonce/session/reference values, and bind the registered application ID and fixed audience. Internal challenges also bind the current authenticated login. The server permits at most 30 challenges per minute per internal holder or external application and five proof attempts per challenge. Enrollment is limited to five offers per ten minutes and five proof attempts.

A SQLite BEGIN IMMEDIATE transaction serializes verification and successful consumption, preventing two simultaneous successes. Invalid, expired, consumed, wrong-session, wrong-application, and changed-signal submissions cannot succeed. The cryptographic subprocess has a 35-second verification timeout. The current implementation serializes writes during verification; it is suitable for a local prototype, not a high-throughput public verifier.

After cryptographic validation, Web3 checks the expected chain, contract code/deployment identity and finalized registry state, matching commitment, authorized issuer, expiration, suspension, and revocation. No blockchain write is needed for claim verification. A node/verifier/artifact failure returns Verification Unavailable. A successful proof is recorded and its challenge consumed atomically.

Database audit records retain challenge context, references, outcomes, version, timestamps, and timings. They do not retain complete proofs or private witnesses. Generation duration is explicitly client-reported, untrusted telemetry; verification duration is measured by the backend. Statistics reflect recorded attempts, so failed count can exceed the number of challenges.

## External application integration

An administrator registers a fixed application name/audience/allowed claims. The API key is shown once and stored as a keyed HMAC. Keep the key on the application server, never in a public frontend. Disabled applications cannot retrieve history or use outstanding challenges.

Send `X-ZK-Application-ID`, `X-ZK-API-Key`, and `X-Verity-Request: 1` on mutations. External API key authentication is independent of a holder's login.

| Endpoint | Purpose |
|---|---|
| POST /api/zk/challenges | Body: credential_reference, requested_claim |
| GET /api/zk/challenges/{reference} | Retrieve the application's request, or its authenticated holder's request |
| POST /api/zk/verify | Verify proof, public_signals, circuit_version, challenge_reference, verification_session_reference; optional generation_duration |
| GET /api/zk/claims | Allowed claim IDs and circuit mapping |
| GET /api/zk/history | Application-scoped history, with page/result/search filters |
| GET /api/zk/circuits/status | Circuit versions and artifact availability |

The application obtains the holder's public credential reference with consent, creates a challenge, and securely binds the returned verification_session_reference to its own intended user/session. The holder can paste the challenge reference into Privacy Center, inspect the audience/claim, and generate the proof. The holder may submit it from their authenticated page; the application can inspect its request's consumed status and its history. Alternatively the application server can relay the proof envelope to /verify using its API key. A challenge's consumed status means it passed this verifier; the external application must still authenticate its own account and enforce its own authorization. No social application is included.

Success returns verification_status=Verified, claim_verified=true, claim, credential_status=Valid, ownership_proven=true, and account_access_granted=false. Failure results include Invalid Proof, Credential Suspended, Credential Revoked, Credential Expired, Challenge Expired, and Verification Unavailable. These routes do not return the holder's name, DOB, address, identity number, or secret.

Application authentication is not a replacement for TLS, edge rate limits, abuse monitoring, key rotation policy, and operational access control before exposing this local prototype publicly.

## Demonstration and checks

The administrator's Demonstration tab starts the actual backend cryptographic test suite in a child process. It creates a separate temporary SQLite database and Ethereum node on port 18545, with fictional holders and a separate issuer. Only scenario outcomes/durations are retained for display; outcomes are derived from test results. Run only one test/demo using that port at a time. Refresh the results after a few minutes. Tests must be installed along with the local blockchain build and ZK artifacts.

~~~powershell
cd C:\PROJECTS\VerityID\zk
npm.cmd test
npm.cmd run verify

cd ..\blockchain
npm.cmd test

cd ..\backend
$env:SSLKEYLOGFILE=$null
.\.venv\Scripts\python -m pytest tests -q

cd ..\frontend
npm.cmd run build
node tests/workflow.mjs
~~~

The browser test requires installed Chrome, the operational local node on port 8545, and free ports 18081/15174. It creates a separate test registry and disposable database, exercises previous phases, and generates real browser proofs. It does not retrain AI models or reset the operational registry.

Focused checks: `node tests/zk-worker.mjs` tests the development worker and authenticated encrypted-backup round trip against fictional local inputs. After a production build, `$env:ZK_PRODUCTION='1'; node tests/zk-worker.mjs; Remove-Item Env:ZK_PRODUCTION` checks the compiled proof worker on an isolated preview server at port 15175.

## Validation recorded on December 18, 2026

- Four direct cryptographic test groups passed; all artifact checksums verified.
- Six smart-contract tests passed.
- Thirty backend tests passed, including the legacy inline-constraint migration and previous AI/MFA/credential functionality. Existing dependencies emit deprecation warnings.
- The complete Chrome workflow passed: issuance-binding proof, encrypted backup recovery, ownership/age/validity proofs, earlier phases, mobile layout, and theme.
- The frontend production build and an actual Chrome proof using its compiled worker passed. The administrator demonstration runner independently passed all eight real cryptographic scenario groups and retained only their outcomes and durations.
- Operational migration 6 preserved every pre-existing row value across 21 tables. SQLite integrity and foreign-key checks passed. Backup: `backend/data/verityid-before-phase6-20261218T121508051069.db`.

The proof worker bundle is approximately 2.2 MB before compression. Proof times depend on the browser and hardware; no throughput or production-readiness guarantee is implied by these local tests.

## Privacy and identity limitations

Possession proves knowledge of the opening of a trusted issued commitment. Age eligibility proves a predicate over its issuer-bound DOB. Blockchain status is a separate live registry check. None of these establishes that fictional source evidence represents a real-world person, prevents voluntary sharing of a holder secret, or replaces account authentication.

Public credential references and commitments are stable and can correlate activity across applications. Challenge/audience/session values and verifier audit metadata also reveal contextual information. This is selective disclosure of private attributes, **not anonymity or unlinkability**. The issuer already knows the identity information it verified during enrollment. Claims do not erase that issuer relationship.

