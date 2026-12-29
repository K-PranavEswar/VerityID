# VerityID

## Run the integrated demonstration

Run the single command in [RUN_COMMANDS.txt](RUN_COMMANDS.txt). It opens four PowerShell windows. Keep Hardhat running to retain this local chain. The backend calls the Node verifier on demand. NexusSocial serves its own frontend and API together. Startup backs up both databases. It does not create administrators or train models.

1. Register a fictional identity at [VerityID](http://127.0.0.1:5173/register). After screening, enroll an authenticator and save your recovery codes. Your browser creates a holder commitment, encrypts your backup using your VerityID password and verifies the registered credential. Keep the downloaded file private.
2. Sign in at VerityID and complete any required MFA or behavioral challenge to open your dashboard. **Digital Credential** shows your credential status, transactions and last recorded proof. Use **Set up credential** or **Re-verify identity** for protected features. To use an existing credential on a new browser, restore the encrypted backup with its original password or passphrase.
3. At [NexusSocial](http://127.0.0.1:8080/), choose **Create an account**, use the same email and choose a separate Nexus password. Confirm profile sharing in VerityID. After signup, sign in with your Nexus password. A holder who already has a VerityID session unlocks their local credential in the browser. Other holders authenticate with VerityID first.
4. Optional timing samples require consent. Isolation Forest scores samples after the profile has enough verified activity. A warning can be answered inside NexusSocial. Restricted sessions need fresh verification.
5. In a separate browser profile, use the MFA-protected admin portal. **Users** gives access to individual records and **Settings** links to review and audit history. The optional developer tools require the server environment variable `VERITY_DEVELOPER_TOOLS=1`.

Hardhat starts empty after a restart. Historical transaction records are preserved. An active eligible holder on an earlier deployment needs fresh authentication for replacement on the current chain. The badge confirms the demonstration credential and its proof. This local demonstration does not authenticate a physical identity document.

## Recover a lost administrator authenticator

For this single-administrator Windows installation, the recovery authority is the local Windows administrator who owns both the existing SQLite database and the project configuration. Windows Hello verifies that operator. The VerityID username, registered email and current password must also match the active, verified administrator. The username and email identify the account. There is no email challenge or public reset route.

1. At the physical PC, open PowerShell in the project folder and run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Recover-AdminMFA.ps1`. Approve elevation for the project's virtual-environment Python executable.
2. Enter the administrator account details in the local recovery window. Complete the separate Windows Hello prompt. Never send the password, setup key, codes or screenshots to anyone.
3. In an authenticator app, add a new account by **setup key** and choose **time-based (TOTP)**. Type the private key shown locally. Enter the six digits from that new entry within ten minutes. Closing before confirmation leaves the old factors in place. Failed attempts count toward the existing lockouts.
4. After confirmation, store all eight new single-use recovery codes in a private password manager. The window displays them once and closes after five minutes. The transaction replaces the authenticator and recovery codes, revokes the administrator's sessions, cancels pending challenges and records a security notice and audit entry.
5. Wait for a fresh code and sign in at the [administrator portal](http://127.0.0.1:5173/admin-login) with the original password. Recovery grants no sign-in session.

This procedure stops if the Windows ownership check, local console check or Windows Hello fails, or if there are multiple administrators. The holder credential backup is unrelated to administrator MFA.

## Connect another application

From **Connected Applications**, register an origin with a recently authenticated administrator session. Store the returned application ID and one-time secret on that application's server. Use [the Python client](shared/verity_sdk.py) for signed requests. [NexusSocial](NexusSocial/integration.py) uses this same client.

- Call `/api/integration/flows` with an opaque local `subject_id`, fresh random `external_session` and `event`. For `register`, supply `identity_email`. For `login`, authenticate the local account first. Never forward a password or its hash.
- Send the holder to the VerityID frontend's `/connect#<holder_token>` page. On return, redeem the server-side flow using `/api/integration/status`. Registration returns to `/#verity-complete`, login to `/#verity-legacy`. Neither fragment is an authorization.
- Match the signed flow, subject, external session and linked identity. Require a current `ALLOW` decision with `VALID` verification. Consume pending requests once. Recheck protected activity, including after webhook notifications.
- Verify signatures, timestamps and unique nonces on `/api/verity/webhook` and deduplicate event IDs. See the [reference handler](NexusSocial/server.py). The activity and feedback routes accept only signed application requests.

## Earlier implementation notes

Phase 7 adds **Identity Status** and **Identity Status Management**. Active, authenticated users can view their own dashboard, credential status and recovery options while verification is pending or blocked. Identity-protected features require a fresh possession proof and a live valid blockchain credential. Connected applications also require their own proof and authorization. See [Phase 7 setup, access rules and recovery](PHASE7.md).

Phase 6 adds **Privacy Center** and **Zero-Knowledge Proofs**: real browser Groth16 proofs, issuer-bound Poseidon credentials, encrypted holder backups, age/possession claims, live blockchain checks, one-time challenges, and authenticated external verifiers. See [Phase 6 Windows setup, workflow, tests and security limitations](PHASE6.md). The local trusted setup is development-only.

Phase 5 adds **Blockchain and Credentials**: a deployed local Ethereum credential registry, signed issuance, live verification, suspension/reactivation, permanent revocation, transaction reconciliation and user credential cards. See [Phase 5 startup, API integration and limitations](PHASE5.md). Run the local Hardhat node before credential operations; existing AI and identity workflows remain available independently.

Phase 4 adds **Account-Takeover Detection** with a trained Isolation Forest, personal behavioral enrollment, adaptive login challenges, authenticator MFA and recovery codes, session monitoring and revocation, and a user **Security Center**. See [Phase 4 setup, measured results and limitations](PHASE4.md). Install the updated backend dependencies and restart the API to apply the additive migration. Review and activate the delivered behavioral model from its Model Management screen.

Phase 3 adds **AI Fraud Detection** with heterogeneous GraphSAGE training, a Logistic Regression comparison, saved model activation, registration-time predictions and administrator investigation. See [Phase 3 setup, methodology and limitations](PHASE3.md).

Phase 2 adds the administrator **AI Data Lab**, an isolated synthetic-data pipeline for future identity graph and behavioral analysis. The Phase 1 workspace and consent-based samples continue to use the operational SQLite database.

## Phase 2 setup and use

Run the existing environment setup below for a new checkout. To update a Phase 1 installation, install the expanded dependencies, then restart the API and Vite processes using the startup commands below.

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m pip install -r requirements.txt
cd ..\frontend
npm.cmd ci
```

Sign in through the Admin portal and open **AI Data Lab**. Dataset Overview shows the published counts. Dataset Generator runs jobs with progress, creates downloads and requests confirmation before replacing the current data. Dataset Explorer filters and pages through synthetic accounts or sessions. Identity Graph Explorer starts with one account and its neighbors. Select a neighbor to inspect or expand its edges. Behavioral Data Explorer accepts an exact user ID or a blank query for all sessions. Dataset Quality Report displays class balance, graph connectivity, split sizes and leakage checks.

The delivered default version uses seed 42 with 10,000 accounts, 10% simulated fraud and 20,000 sessions, 10% simulated unauthorized. To generate from PowerShell in a fresh dataset directory:

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m scripts.generate_datasets --accounts 10000 --fraud-percent 10 --sessions 20000 --suspicious-percent 10 --seed 42
```

Add `--replace` to confirm a new active version when one already exists. Supported bounds are 100–50,000 accounts, 100–100,000 sessions, up to 50% identity fraud and up to 25% suspicious sessions. At least three fraudulent accounts and two suspicious sessions are required. The behavioral ceiling preserves both classes in the later evaluation partitions. Reproducibility requires the same seed, dependency versions and HMAC secret.

### Artifact locations

The pipeline writes to `backend/datasets/versions/<version>/`. Each version has `raw`, `processed`, `graphs`, `splits` and `reports` directories. A process-level file lock serializes writers. Generation, graph rebuild and feature preparation publish a complete version by replacing `current.json` after validation. A failed or interrupted job leaves the previously published version available. Older version directories remain on disk. Validation refreshes the active quality report. `VERITY_DATASET_DIR` selects an alternative root for an isolated experiment.

```powershell
cd C:\PROJECTS\VerityID\backend
$version = (Get-Content datasets\current.json -Raw | ConvertFrom-Json).version
$dataset = Join-Path "datasets\versions" $version
Get-ChildItem $dataset -Recurse -File
Get-Content (Join-Path $dataset "reports\quality_report.json")
```

The raw and feature CSVs join to separate label files using unique record IDs. Administrator CSV downloads use the same role checks as the explorer. See the field types, units, training roles and report definitions in the [data dictionary](DATA_DICTIONARY.md).

### Preparation and future model inputs

The six CSVs named `identity_{train,validation,test}.csv` and `behavioral_{train,validation,test}.csv` in the splits directory are ready-to-use feature partitions. Each retains its join key. The quality report compares their keys and numerical contents with the published matrices and split manifest. They are also available through **Export CSV**.

- Identity generation places injected rings inside chronological 70/15/15 partitions. Ordinary device sharing, reused phone identifiers, network sharing and benign transcription collisions give the simulated classes overlapping characteristics. Point-in-time identity counts include only attributes reported by the current event and earlier registrations.
- Earlier normal logins form the behavioral training split. Later validation and test windows each contain both classes. Training-only median imputation, standardization and categorical encoding produce the exported matrices. Subsequent personal baselines may use earlier observed evaluation sessions, as they would during sequential use. For future Isolation Forest development, select behavioral feature rows with the training assignment and discard the join key before fitting.
- For a future GraphSAGE experiment, choose an observation cutoff first. Filter edges by `observed_at` and permitted users before constructing neighborhoods or computing node degrees. Restrict training to the training cohort and exclude future edges during evaluation of an individual registration. Full-snapshot graph exploration is for retrospective inspection. Build per-type index maps over the retained nodes. Join the user matrix by user ID. Give other types a constant feature or a structure-derived feature computed using that same cutoff.
- In PyTorch Geometric, construct a `HeteroData` store per node type. Put numerical feature matrices in each store’s `x`. Group retained edges by source type, relation and target type, map both endpoints to type-local indices and build a two-row integer `edge_index` for each relation. Add reverse relations for attribute-to-user message passing. Attach user labels and split masks separately from `x`. The version’s stored indices can be reused directly when retaining its entire node set. [PyG heterogeneous graph guide](https://pytorch-geometric.readthedocs.io/en/latest/notes/heterogeneous.html)

### Evaluation limits

The data describes one simulator with designed class prevalence, synthetic personal baselines and a limited set of sharing patterns. Its labels describe injected scenarios. It supports pipeline and prototype testing. Real-world performance requires independently labeled, authorized and representative observations, time-separated evaluation, review of false alerts on legitimate sharing, and measurements across devices, accessibility needs and user populations. Consent, retention and access controls for any real evaluation must cover that use. Phase 1 behavioral records stay in their original database.

### Phase 2 verification

Run the backend suite and frontend build using the verification commands at the end of this document. The dataset tests exercise file exports, authorization, replacement confirmation, background jobs, point-in-time features, corrupted records, shared-group isolation and train-only transforms. The Chrome workflow uses a disposable dataset directory as well as a temporary operational database.

## Phase 1 application

Users submit fictional identities, administrators review them, and verified users can inspect account activity, manage device trust and contribute consented interaction samples. The application runs locally with a React frontend, a FastAPI backend and a persistent SQLite database.

## Windows PowerShell setup

Use the integrated startup command above for normal operation. The individual commands below document the original components.

Install Python 3.13 and Node.js 22. Run these commands from the project root. The Python commands use the virtual environment executable directly, so PowerShell script activation is optional.

```powershell
cd C:\PROJECTS\VerityID\backend
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m scripts.init_env
```

The initializer creates the project-root `.env` with three independent random keys and preserves an existing file. The tracked `.env.example` lists supported settings. Keep the generated file private. Back up the database and keys together. Changing the identity encryption key without migrating the data makes saved identity details unreadable. Changing the HMAC key changes how future submissions match existing records.

### Create the first administrator

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m scripts.create_admin
```

Enter a unique username, email address and a password of 12?128 characters including uppercase, lowercase and a digit. Both password prompts hide the input; a terminal without hidden input is rejected. Usernames are case insensitive and accept letters, digits, dots, underscores and hyphens. The CLI hashes passwords with Argon2id, rejects duplicate usernames or email addresses, and preserves existing accounts. Administrator sign-in accepts username or email; existing accounts without usernames continue using email. Public registration only creates regular users. Backend startup never creates administrators.

### Start the API

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The API creates `backend/data/verityid.db` and missing tables on startup. SQLite foreign key enforcement is enabled on each connection. Swagger documentation is available at [API docs](http://127.0.0.1:8000/docs).

### Start the frontend

In a second PowerShell terminal run the following commands.

```powershell
cd C:\PROJECTS\VerityID\frontend
npm.cmd ci
npm.cmd run dev
```

Open [VerityID](http://127.0.0.1:5173). Vite proxies `/api` to port 8000 so cookies and API requests use the frontend origin. Use the same hostname throughout a session. The admin portal is linked from the landing page.

### Optional fictional account

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m scripts.demo_data
```

The script registers a pending fictional user and prints the generated password once. An existing account is preserved. For manual registration use invented personal details, a fictional 10-digit phone number beginning with 6–9, and a demo number such as `DEMO-ABC123`. The demo number suffix must contain 6–16 uppercase letters or digits.

## Walk through Phase 1

1. Choose **Create account**. Submit a registration, then sign in to see the pending verification status.
2. Open the **Admin portal** in a separate browser profile or private window. Sessions are shared between tabs in the same browser profile.
3. For a pending registration, open the administrator's **Settings** and choose **Identity reviews**. Review the submitted details and approve or reject. Rejection requires a reason. Opening identity details and changing their status create audit entries.
4. Refresh the user dashboard. After approval, complete credential setup or re-verification to open **My identity**, **Login history** and **Devices** from **Settings**. Removing trust preserves the sign-in history.
5. In **Settings**, read the behavioral collection disclosure, give consent, then open the interaction test. Start a sample, type the practice phrase, move the pointer, click the pad, and finish to save.
6. In the admin workspace, open **Behavioral Data** to inspect the sample and its sign-in context. **Fraud Alerts** supports manually created alerts with a user, description and risk level.
7. Suspend the account in **User Management**. Protected requests from its existing sessions are denied. Reactivation permits a fresh sign-in. Rejection and logout also invalidate sessions.

## Data and access

| Area | Implementation |
| --- | --- |
| Authentication | Argon2id password hashing, signed expiring JWT in an HttpOnly cookie, server-side session revocation, strict SameSite cookies |
| Request protection | Every API mutation requires the custom header `X-Verity-Request: 1`. Authenticated mutations additionally require the signed session's CSRF value in `X-CSRF-Token`. Axios reads it from the separate CSRF cookie. The API grants no cross-origin browser access. |
| Login throttling | Five failed attempts per normalized email or 40 per client IP within 15 minutes blocks further attempts during the window. Failed and throttled attempts are retained. The IP comes from the request connection. |
| Identity review | Date of birth, address and demo identity number use Fernet encryption. A keyed SHA-256 HMAC supports equality matching of demo numbers. Duplicate email addresses are blocked. Shared phones, devices, IP addresses and identity tokens can link different users. |
| Access boundaries | Pending users can read their profile and status. Verified users access personal records. Administrators inspect cross-account records. Every protected request checks current account state. |
| Device tracking | The browser generates a random UUID and stores it locally. Requests send it in `X-Device-ID`. Each attempt records a browser and operating system label, IP, timestamp, device identifier and a distinct session ID. Device trust is a user preference. |
| Local configuration | `SESSION_MINUTES` defaults to 60. `COOKIE_SECURE=false` supports local HTTP. For HTTPS deployments set `COOKIE_SECURE=true` and serve the UI and API under one origin. Restrict access to both the database and environment file. |

Email, phone, account identifiers, connection metadata and aggregate samples are stored in SQLite for the requested administration and relationship queries. Identity numbers and their matching tokens are excluded from general user lists. The detail endpoint decrypts identity fields for an authorized review or the verified owner. The system accepts fictional submissions only and has no government identity service integration.

### Behavioral records

Phase 1 collection runs during an explicitly started interaction test. Phase 4 adds enrollment and restricted-login practice exercises plus optional 90-second active-session assessment windows. Keyboard handlers use event times only in designated practice areas; password, authenticator and identity fields are excluded. Pointer summaries do not retain movement paths. The sample APIs accept eight numeric fields and reject extra properties. They derive the user and session from verified authentication or the temporary login challenge. Security Center supports consent withdrawal and profile/sample deletion.

| Metric | Unit |
| --- | --- |
| Typing speed | Key presses per minute of sample duration |
| Average key press duration and interval | Milliseconds |
| Typing rhythm variation | Population standard deviation of inter-press intervals in milliseconds |
| Mouse speed and distance | CSS pixels per second of observed movement and total CSS pixels |
| Click frequency | Clicks per second of sample duration |
| Session duration | Seconds from starting to finishing the interaction test |

The sample links to the login record for browser, OS, device identifier and login timestamp. Discarding a sample, leaving the page or switching away from the window discards unsaved observations. Withdrawing consent disables new submissions. Existing saved samples remain available to administrators.

## Project layout

- `frontend/src/pages` contains public, personal and administrative screens.
- `frontend/src/components`, `layouts`, `context`, `hooks`, `utils` and `services` contain shared UI, routing layouts, session state, data loading, formatting and Axios communication.
- `backend/app/models`, `schemas`, `routers`, `security`, `config` and `services` contain the database models, input contracts, endpoints and access controls.
- `backend/app/services/future` contains independent Python protocols for the GNN detector, Isolation Forest analyzer, adaptive authentication, zero-knowledge proof verifier and blockchain registry. No runtime endpoint invokes them.
- `backend/tests` contains API integration tests. `frontend/tests` contains the browser workflow test.

The API includes authentication, users, identity, administration, devices, login history, behavior, model training, blockchain, alerts, notifications, credentials, audit logs and connected applications. The Nexus Social sign-in flow coordinates GraphSAGE, Isolation Forest, browser-generated holder proofs and live credential checks.

## Build and verification

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m pytest -q -p no:cacheprovider
cd ..\frontend
npm.cmd run build
node tests/workflow.mjs
```

The API tests use isolated SQLite files and ephemeral keys. They exercise registration, encrypted identity storage, repeated attributes, duplicate emails, invalid inputs, role checks, CSRF, consent, throttling, session expiry, logout, rejection, suspension and reactivation.

The browser workflow requires installed Google Chrome, the backend virtual environment and free ports 15174 and 18081. It starts its own Vite and API servers, creates temporary administrator credentials, uses separate browser contexts and removes its database after completion. It exercises registration through suspension, including actual keyboard and mouse interaction, and checks mobile overflow and theme switching.

For a local preview of the compiled frontend, leave the API running and use `npm.cmd run preview` from `frontend`. The production assets are in `frontend/dist`.

"# VerityID" 
