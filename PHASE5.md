# Phase 5: local blockchain credentials

VerityID now uses a Solidity registry on a real local Hardhat EVM. FastAPI signs and submits transactions with Web3.py. SQLite retains identity details, consent, MFA, investigations and the transaction outbox. GraphSAGE and Isolation Forest are unchanged and are not retrained.

## Windows PowerShell setup

Validated versions: Node.js 22.21.0, Python 3.13.9, Hardhat 3.25.0, Solidity 0.8.28, OpenZeppelin Contracts 5.6.1, Ethers 6.17.0 and Web3.py 8.0.0. Hardhat 3 requires a supported modern Node version; its current getting-started guide specifies 22.13 or later. Web3.py supports Python 3.10+. See [Hardhat setup](https://hardhat.org/docs/getting-started) and [Web3.py package requirements](https://pypi.org/project/web3/).

From the existing workspace:

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m pip install -r requirements.txt
cd ..\blockchain
npm.cmd ci
npm.cmd run init
npm.cmd run compile
npm.cmd test
```

The initializer creates a random development mnemonic in `blockchain/.env` and adds the backend signer and verifier API key to the project-root `.env`. It preserves an existing local configuration. Neither file belongs in source control. The signing key is never returned by an application API or stored in SQLite. These are local test accounts funded with valueless development ETH, not production wallets.

Start the blockchain in terminal 1 and leave it running:

```powershell
cd C:\PROJECTS\VerityID\blockchain
npm.cmd run node
```

Wait for **VerityID registry ready**. Startup checks the existing deployment and deploys the registry only if missing. To retry a failed check without stopping the running node, use terminal 2.

```powershell
cd C:\PROJECTS\VerityID\blockchain
node .\scripts\ensure-deployment.mjs
```

Deployment exports the real address, ABI, runtime bytecode hash, random deployment ID and deployment-block hash to `blockchain/deployments/local.json`. The ABI is also exported separately. Re-running deployment refuses to replace a live deployment; `npm.cmd run deploy -- --new-registry` deliberately creates another registry. The deployment script refuses non-local chain IDs.

Start the backend in terminal 2:

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Start the frontend in terminal 3:

```powershell
cd C:\PROJECTS\VerityID\frontend
npm.cmd ci
npm.cmd run dev
```

Open [VerityID](http://127.0.0.1:5173). Startup applies additive migration 5 and starts a five-second transaction/event reconciler. Existing credentials, users, AI predictions and model artifacts are preserved. Do not run `npm ci` while Vite is holding dependency executables open on Windows.

## Issuance and investigation workflow

1. Register a fictional identity and complete the existing administrator identity review. GraphSAGE alerts continue to require investigation where appropriate.
2. After approval, the identity-review page links to **Blockchain and Credentials**. Approval makes an identity eligible; it does not silently sign a transaction.
3. The administrator enrolls MFA in **Security Center**, saves recovery codes, and uses **Verify this session for sensitive actions** when needed. Issuance and every status change require MFA or verified recovery within the last ten minutes.
4. In **Credential Management**, select an approved active identity, choose a validity period of 1–1,825 days, record the review reason and confirm issuance. The backend creates a random 256-bit reference and commitment, signs a real transaction, and persists it before broadcast.
5. A successful receipt with the configured confirmation depth makes issuance effective. The user can then inspect the credential, check its live blockchain status, copy its reference and view history in **Digital Credentials**. Unconfirmed submissions are not presented as successfully issued.
6. Administrators can suspend an active credential, reactivate a suspended unexpired credential after reviewing the active approved identity, or permanently revoke it. Every request requires a reason and confirmation. Reasons and administrator identities remain off-chain.
7. **Blockchain Explorer** shows actual backend transaction hashes, receipt status, block numbers and confirmed registry events, including direct authorized on-chain changes. **Synchronize blockchain** can request reconciliation manually.

This prototype issues at most one credential per user per registry instance. Retries return the original issuance; revocation is permanent and a new issue request does not replace a revoked credential. Reissuance policy is intentionally not implicit.

AI alerts do not automatically revoke credentials. Isolation Forest continues to restrict the affected login/session only. Administrators must investigate and explicitly authorize credential changes. Application account status and blockchain credential status are separate: suspending an application account does not itself change the on-chain record. Review and suspend/revoke its credential explicitly when appropriate.

## Contract and access rules

`blockchain/contracts/VerityIDCredentialRegistry.sol` uses [OpenZeppelin AccessControl](https://docs.openzeppelin.com/contracts/5.x/access-control). The deployer configures an administrator and authorized issuer. Only an address with `ISSUER_ROLE` can issue. A credential's original issuer, while still authorized, or a contract administrator can change its status. Another issuer cannot modify someone else's credential.

The contract provides `issueCredential`, `getCredential`, `verifyCredential`, `isCredentialValid`, `suspendCredential`, `reactivateCredential` and `revokeCredential`. It rejects zero identifiers/commitments, duplicates, invalid expiration and invalid transitions. Revoked records cannot be reactivated or overwritten. Verification checks Active status, expiration and current issuer authorization. Optional commitment verification compares the supplied commitment exactly.

The application uses backend-only [Web3.py transaction signing and raw transaction submission](https://web3py.readthedocs.io/en/stable/transactions.html). The configured signer must match the deployment issuer. The frontend never connects to a wallet or receives a signing key.

## Configuration

| Variable | Default or purpose |
| --- | --- |
| BLOCKCHAIN_RPC_URL | http://127.0.0.1:8545 |
| BLOCKCHAIN_CHAIN_ID | 31337 |
| BLOCKCHAIN_PRIVATE_KEY | Generated local backend signer; private |
| BLOCKCHAIN_VERIFIER_KEY | Generated random external verification key; private |
| BLOCKCHAIN_DEPLOYMENT | blockchain/deployments/local.json, resolved from the project |
| BLOCKCHAIN_CONFIRMATIONS | 1 for the local automining network; minimum 1 |
| VERITY_BLOCKCHAIN_WORKER | 1 enables background reconciliation; 0 disables it for isolated tests |

Health and verification compare chain ID, deployed runtime code hash, immutable deployment ID and deployment-block hash. An incorrect address, changed deployment or missing node produces **Verification Unavailable**, never Valid. The API does not trust a saved SQLite Active label as proof of validity.

**Hardhat's local node is ephemeral.** Stopping/resetting it removes its history. Restarting with the same mnemonic can recreate account addresses but does not restore issued credentials. Old SQLite records remain as history. Redeploy deliberately and restart/review configuration; old records from another registry instance show Verification Unavailable. A deployment manifest and database backup are not a chain-state backup. Do not pretend that redeployment restores previous issuance.

## Transactions, reconciliation and migrations

The existing `credentials` table is extended with commitment, encrypted random salt, issuer, network, contract, registry-instance ID, issuance hash, expiry, suspension and synchronization fields. New tables are `blockchain_transactions`, `credential_status_history`, `blockchain_events` and `blockchain_cursors`. Migration 5 also adds the MFA verification timestamp to session security. No private key is stored in these tables.

Each transaction follows **Prepared → Pending → Confirmed / Failed**. A signed transaction is encrypted with the existing application encryption key and committed to the outbox before any broadcast. If a response is lost, the same signed bytes and real transaction hash can be resubmitted safely. The request UUID is bound to the administrator and request contents. Reusing it for a different action returns HTTP 409.

Only one outstanding backend transaction is allowed per configured registry, avoiding signer nonce races. Administrators are limited to ten new transaction requests per minute. Confirmed status requires a successful receipt at the configured confirmation depth. A reverted receipt is Failed. Transport errors leave the operation unresolved rather than claiming success or generating a substitute hash.

The reconciler runs at startup and every five seconds, guarded by a file lock. It resumes prepared/pending transactions, reads confirmed event batches, deduplicates by registry/transaction/log index, records status history and notifications, and repairs cached status differences from current on-chain records. A changed synchronization anchor pauses reconciliation. Direct authorized contract changes are recorded with an on-chain observation reason when no local administrator transaction exists.

Backend transaction counts describe the durable application outbox. Confirmed event records also include authorized changes made outside the application. Credential overview counts and search filters use synchronized SQLite values and are labeled as such; per-credential verification performs a fresh chain check.

A transaction already signed and submitted may complete after the originating session expires or an application account changes status. Such administrative actions remain explicitly authorized operations; an investigation may require a subsequent suspension/revocation. An ambiguous/dropped transaction is not replaced with a different transaction automatically. Use the local node/transaction logs to investigate persistent Pending states. General public-network nonce replacement, deep-reorganization rollback and distributed high-throughput workers are outside this local prototype.

## Privacy

On-chain data consists only of the random credential reference, a random-secret commitment, issuer address, timestamps and status. Transaction sender, method, block and event metadata are also public.

The commitment is SHA-256 over a domain separator, the random reference and an independent 256-bit random salt. It is not a simple hash of email, phone, Aadhaar, date of birth or another predictable identity attribute. The salt is encrypted off-chain. SQLite privately associates the random reference with an approved application identity. The commitment does not prove any identity attribute or bind a holder to a device.

No name, identity number, email, phone, password, address, behavioral sample or AI score is submitted to the contract. Sharing a reference allows others with registry access to correlate its history. Issuer addresses, issuance timing and repeated presentations are linkable, and the local operator can join the private database to public references. This is pseudonymous status registration, not anonymous authentication or a Zero-Knowledge Proof.

## Future external verification API

The external application calls this API from its server, using its privately configured verifier key. Do not place the key in browser code. The prototype has one deployment-level key; per-client key rotation and distributed quotas are future hardening work.

```http
POST /api/credentials/verify
Content-Type: application/json
X-Verity-Request: 1
X-Verity-Verifier-Key: <private verifier API key>

{"credential_reference":"0x<64 hexadecimal characters>"}
```

An optional `commitment` field accepts another 32-byte hexadecimal value. The reference must be nonzero. Authenticated VerityID users can call the same endpoint with their session cookie and CSRF token instead of the external API key. Private status/history routes always require normal application authentication and ownership or administrator role.

Example response shape (illustrative fields, not an issued credential):

```json
{
  "result": "Valid",
  "valid": true,
  "ownership_verified": false,
  "checked_at": "2026-12-18T00:00:00",
  "block_number": 12
}
```

Results: **Valid**, **Suspended**, **Revoked**, **Expired**, **Not Found**, **Verification Unavailable**. Missing issuer authorization also fails closed as Verification Unavailable. An unmatched supplied commitment returns Not Found without identity details. A validly formed nonexistent random reference is not an error. Invalid input returns 422, invalid API authentication 401, unauthorized private access 404/403, and excessive verification requests 429. Verification is limited to 60 requests per minute per connection IP within one API process. Outage results are structured with `valid:false`; callers must not interpret a successful HTTP response alone as validity.

A valid status **must never authorize access to someone else's account**. This endpoint does not verify who owns or presented the credential. Holder authentication and privacy-preserving ownership proofs are not implemented. Recheck status for each relevant authorization decision so subsequent suspension/revocation is respected. No separate social media app is included.

Administrative API routes:

- GET /api/blockchain/status, /transactions, /events; POST /api/blockchain/sync.
- GET /api/credentials (administrator search/filter/page), /me, /{id}/status, /{id}/history.
- POST /api/credentials/issue with user_id, valid_days, request_id (UUID), reason and confirmed=true.
- POST /api/credentials/{id}/suspend, /reactivate, /revoke with request_id, reason and confirmed=true.

All application mutations retain the existing request header, cookie/CSRF, account-state and session-restriction checks. Sensitive credential actions additionally require recent MFA. No authentication bypass is provided for demonstrations.

## Verification

```powershell
cd C:\PROJECTS\VerityID\blockchain
npm.cmd run compile
npm.cmd test
cd ..\backend
.\.venv\Scripts\python -m pytest -q -p no:cacheprovider
cd ..\frontend
npm.cmd run build
node tests/workflow.mjs
```

Smart-contract tests use isolated in-process Hardhat EVMs. Backend integration tests create a separate node on port 18545, random funded development signers and separate registry deployments. They test actual transaction signing/mining, pending confirmations, expiration, duplicate requests, MFA, unauthorized access, outages, wrong deployment, direct on-chain reconciliation and real reverted receipts. No operational users or credentials are inserted by these tests.

The Chrome workflow needs the development Hardhat node on port 8545 plus free API/Vite test ports 18081/15174. It deploys a separate test registry and uses a disposable SQLite database. Its fictional chain events remain on the ephemeral development chain but do not enter the operational registry or database. The temporary test signing key is deleted after being loaded into the child backend's environment.

Validation recorded on December 18, 2026:

| Check | Result |
| --- | --- |
| Solidity compilation and real deployment | Passed; operational deployment block 1 |
| Smart-contract suite | 6 tests passed |
| Full backend regression suite | 20 tests passed before adding the confirmation-depth case |
| Expanded blockchain integration suite | All 5 cases passed, including pending confirmations and expiry |
| Chrome workflow | Passed, including credential issuance, suspension, reactivation, revocation and history |
| Frontend production build | Passed |
| Final Python syntax/static checks | Passed |
| Operational migration | Versions 3, 4 and 5 present; all 17 pre-existing table row counts preserved; integrity and foreign-key checks passed |

The operational backup is `backend/data/verityid-before-phase5-20261218T012031.db`. The delivered registry address is `0x8F333A335A6Cc315577F18D5B34Ab281aAEe5Ea0`; its deployment manifest is authoritative for the running local instance. Final optional full-suite and contract-suite reruns after the database-specific lock-path adjustment were not executed because automatic approval review hit a usage limit. The earlier executed results above are retained; the final source passed static checks.

If a Windows environment sets `SSLKEYLOGFILE` to an inaccessible path, importing Web3.py/aiohttp can fail before any network request. Clear that inherited setting only in the test/startup terminal when needed:

```powershell
Remove-Item Env:SSLKEYLOGFILE -ErrorAction SilentlyContinue
```

## Prototype limitations

The contract has not received an independent security audit. The backend signing account is a local operator trust boundary, and Hardhat exposes development RPC methods/unlocked accounts. Bind it to localhost only and never use these accounts or services for real funds.

The blockchain package audit initially reported five high-severity findings. A compatible ws 8.23.0 override fixes the WebSocket finding. Three high-severity reports remain in Hardhat's Zod 3 dependency chain; the current Hardhat release still uses that major version, and forcing Zod 4 would break its supported dependency contract. See the [Zod advisory](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5). Keep this development toolchain local and update when an upstream compatible fix is available. The restored frontend lockfile audited with zero findings.

SQLite and the signing environment remain security-sensitive. Use HTTPS and secure cookies beyond local development. The single-process verification limiter and serialized local transaction worker are intended for demonstration scale. Zero-Knowledge Proofs, holder proofs, external application login and production network deployment are not implemented in Phase 5.

