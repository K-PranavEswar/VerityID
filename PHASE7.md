# Phase 7 — Identity status and account access

Identity Status now controls protected VerityID user access. A successful Phase 6 external claim does not authorize an account. The Phase 7 flow uses its own application/audience, current-login challenge, actual Groth16 ownership verification, and live blockchain status. The existing circuits, issuer binding, encrypted holder backups, GraphSAGE and Isolation Forest models are reused. No AI retraining or external social application is added.

## Startup and migration on Windows

Stop the existing API before upgrading its database. From the workspace:

```powershell
cd C:\PROJECTS\VerityID\backend
$env:SSLKEYLOGFILE=$null
.\.venv\Scripts\python -m scripts.migrate_phase7
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# In another terminal:
cd C:\PROJECTS\VerityID\frontend
npm.cmd run dev -- --host 127.0.0.1
```

The migration helper uses SQLite's backup API, applies migration 7, compares every existing column value against the backup, and checks database integrity and foreign keys. The dedicated account-verification application is the only additional row inserted into an existing application table. API startup also applies missing migrations for fresh installations. Existing passwords, identity approvals, administrative suspensions, login history, credentials, proof history, and model artifacts are preserved.

Migration 7 adds `identity_status_checks`, dedicated user access/review fields, and session proof-grant fields. Existing user accounts start with identity access `PENDING`, and existing sessions receive no inherited proof grant. Administrative account suspension is unchanged. Administrators continue to use their existing role, authentication, and sensitive-action MFA controls; they do not require fictional holder credentials to operate the recovery console.

The expected Phase 5 blockchain deployment must be available. Follow [PHASE5.md](PHASE5.md) and [PHASE6.md](PHASE6.md) for the registry and proof artifacts. Hardhat's development chain is ephemeral: starting an empty node does not restore an old registry. Keep the original deployment metadata and history. If the chain was lost, the issuer must deliberately establish a new registry and reissue credentials; silently substituting a new deployment is not allowed. Until the expected registry is available, identity-protected access fails closed as pending.

## User workflow

1. Sign in and complete any required behavioral or MFA challenge. The dashboard opens even if you have no credential or local backup. Each new session starts without a proof grant.
2. Check **Identity Status** for pending identity approval or administrator review. Once approved, choose **Set up credential** on the dashboard if you need a credential. Complete the required MFA and save your recovery codes and encrypted backup.
3. For an existing credential, choose **Re-verify identity** from the dashboard, **Digital Credential** or **Identity Status**. Restore your encrypted backup on a new device and enter its original passphrase. You can return to the dashboard while verification is unavailable.
4. The browser generates the possession proof. It submits the proof envelope and public signals. The holder secret and date of birth stay in the browser during this check.
5. The backend verifies the exact current request, credential ownership, issuer binding, identity approval, login authentication, and live registry status. It commits the decision, proof metadata, challenge consumption and session grant atomically.

An `ALLOWED` result unlocks identity-protected features for that login. The grant expires after at most 15 minutes, or earlier at the session or credential expiry. Every subsequent protected API request also checks the live registry. Connected applications require a separate successful proof for the specific application and session.

The dashboard distinguishes the latest recorded proof from the current session's identity check. A prior proof may have succeeded while the new session is still pending. The server enforces current-session access.

## Decisions and recovery

| Verification outcome | Decision | Enforcement |
|---|---|---|
| Valid request-bound proof, approved active identity, completed authentication, active unexpired credential | ALLOWED | Grant only the current authenticated login |
| Invalid proof or replay, lost ownership eligibility, suspended/revoked/expired/missing credential | NOT ALLOWED / BLOCKED | Clear identity grants, restrict protected APIs, revoke other affected login sessions, record a reason, notify the user and create an identity-access alert |
| Blockchain/verifier outage, unexpected verification failure or expired challenge | VERIFICATION UNAVAILABLE / PENDING | Restrict identity-protected access and permit retry; do not label the user fraudulent |
| Successful proof while an administrator investigation hold is active | PENDING | Retain short-lived proof evidence for administrator review; protected access stays restricted |

**Request Re-verification** creates a fresh challenge. Creating a challenge alone does not clear a block or investigation hold. A successful fresh check can automatically recover from a failed proof or temporary infrastructure restriction when no administrator hold exists. Suspended credentials need authorized reactivation; permanently revoked or lost-secret credentials need the existing reissuance process. Failed proofs never revoke a blockchain credential.

An unavailable or failed recovery request also preserves a prior block and its reason. Its technical result is recorded in history without hiding the outstanding restriction from administrators.

An identity block still permits authenticated holders to read their own dashboard and credential status through `GET /api/activity/summary` and `GET /api/credentials/me`. Only a verified administrator can select a holder by ID. Identity Status, notifications, Security Center, authentication recovery, logout and holder recovery remain available. Detailed identity, device management, generic claims and connected application access stay protected. A behavioral session restriction requires additional authentication in Security Center. Suspended accounts, rejected identities and expired or revoked sessions cannot access the dashboard.

The failing request's authenticated session remains available for recovery. Other affected sessions are revoked on a blocking decision, and their old tokens remain invalid even after later restoration. Pending infrastructure failures clear identity grants without asserting fraud or permanently revoking authentication/credentials.

## Administrator investigation

Open **Identity Status Management** for recorded statistics, blocked/pending/allowed accounts, reasons, search/filtering and complete paginated status history. Statistics distinguish account identity state from administrative suspension and consider unexpired session grants. Credential counts use the registry's last synchronized records; each protected request and restoration performs a live check.

Review actions require administrator MFA verified within ten minutes:

- **Request additional verification and review** clears existing identity grants and creates an investigation hold.
- **Restrict access for investigation** blocks identity access, revokes affected sessions and creates the hold.
- **Restore after successful verification** requires an approved administratively active account, a fresh successful proof from an active authenticated session, and a live active unexpired credential. It removes only the identity investigation hold. Other revoked sessions remain revoked.

Every completed administrative action is recorded in the existing audit log and identity status history. The user receives a notification. Identity-access alerts explicitly describe an access decision, not an AI fraud classification.

## APIs and enforcement

All routes use existing cookie authentication and CSRF controls. Do not send caller-supplied access status or verification results.

| Endpoint | Usage |
|---|---|
| GET /api/identity/status | Effective status for the current login; refresh live validity for an existing grant |
| POST /api/identity/status/check | `{}` creates a challenge for the latest issuer-bound credential in the configured deployment; a Phase 6-shaped proof envelope verifies that challenge |
| POST /api/identity/reverify | `{}` creates a new recovery challenge without clearing restrictions |
| GET /api/identity/status/history?page=1 | Own paginated decision history |
| GET /api/admin/identity/status | Statistics, filters `search`, `state`, `page`; `user_id` adds that user's paginated history |
| GET /api/admin/identity/blocked | Filtered blocked accounts |
| POST /api/admin/identity/review | `user_id`, `action` (`request_verification`, `restrict`, `restore`) and a review `reason` |

Proof submission fields are `proof`, `public_signals`, `circuit_version`, `challenge_reference`, `verification_session_reference`, and optional client-reported `generation_duration`. Unknown fields are rejected. The access application is `verityid-account-access`, with fixed audience `verityid:account-access`. Its challenges cannot be consumed by the generic Phase 6 verifier. Another holder's or login's challenge cannot be used or altered through these routes.

The shared `current` authentication dependency applies the centralized access guard to user routes unless they are explicitly scoped to recovery. An `X-Identity-Access` response header on an access denial refreshes the frontend session state. Direct URLs and manually altered frontend state cannot bypass backend checks. Login tokens, administrative suspension, identity approval, MFA requirements and behavioral risk checks remain independent prerequisites.

Challenges last five minutes, allow five proof attempts, and are limited to ten new identity challenges per holder per minute. A new request cancels outstanding requests for that same login. SQLite write transactions serialize challenge consumption, access decisions and protected mutations. No complete private witness or proof is retained in the identity history table.

## Validation

Validation on December 19, 2026: **39 backend tests passed**, including the Phase 7 integration and migration tests. The complete Chrome workflow passed with real browser proofs, direct protected URL/API denial, a new proof after login, administrator investigation/restoration, live holder-credential suspension/reactivation, and earlier identity/AI/MFA/credential features. Mobile layout and theme checks passed. The production frontend build and focused static checks passed. Existing FastAPI/PyTorch dependencies emit deprecation warnings.

A focused follow-up test also passed for the final outage handling: an unconfirmed registry snapshot remains `VERIFICATION UNAVAILABLE` / `PENDING` and produces no fraud alert. The additive migration was separately rechecked with an explicit SQLite write transaction around all schema changes.

```powershell
cd C:\PROJECTS\VerityID\backend
$env:SSLKEYLOGFILE=$null
.\.venv\Scripts\python -m pytest tests -q

cd ..\frontend
npm.cmd run build
node tests/workflow.mjs
```

Phase 7 integration tests use actual Groth16 proofs, disposable SQLite data and an isolated Hardhat node on port 18545. They exercise valid/invalid/replayed proofs, live suspension/revocation/expiry, outages, expired challenges/grants, session revocation, re-verification, administrator restoration and preservation of administrative suspension. The migration test starts with the prior schema and checks that old account/session values survive.

Earlier backend module suites isolate the new access guard so they continue testing their own established behavior; the Phase 7 integration suite does not mock the guard or cryptographic verification. The browser workflow uses actual access checks before protected features and again after login, and retains the previous AI/MFA/credential workflows. It creates its own disposable registry on port 18546, API on 18081 and frontend on 15174. It does not require or reset the operational Ethereum node. Chrome and the existing compiled blockchain/ZK artifacts are prerequisites.

## Limits

The operational upgrade backup is `backend/data/verityid-before-phase7-20261219T035238428411.db`. All existing values across 26 tables were preserved; SQLite integrity and foreign-key checks passed. The original Ethereum node was not running during this upgrade. Its deployment metadata remains available, and live account access stays pending until the expected registry is reachable. Browser and integration validation use separate disposable registries.

This remains a local academic prototype. The development trusted setup, BN254 security caveat, linkable commitments, endpoint trust and encrypted-backup assumptions from Phase 6 still apply. A valid fictional credential does not establish a real person's identity.

Revocation is observed at verification or the next protected request; the application does not continuously control an already rendered page or recover previously disclosed data. Live RPC checks and SQLite serialization favor correctness over throughput. Infrastructure failures intentionally interrupt protected access. Production deployment would need independent security review, operational availability planning and appropriate distributed authorization/storage controls.
