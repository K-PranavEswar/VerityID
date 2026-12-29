# Phase 4: behavioral security

Phase 4 adds a shared Isolation Forest, personal enrollment baselines, restricted login challenges, TOTP and recovery codes, session restrictions, and Account-Takeover Detection. GraphSAGE remains responsible for identity relationships; the two scores are displayed separately.

## Windows PowerShell setup

Use the existing environment, database and encryption keys. Install the added PyOTP dependency and restart the API:

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In another terminal:

```powershell
cd C:\PROJECTS\VerityID\frontend
npm.cmd ci
npm.cmd run dev
```

Startup applies additive migration 4 inside a SQLite write transaction. It creates `behavioral_profiles`, `behavioral_predictions`, `authentication_challenges`, `mfa_settings`, `session_security` and a singleton `behavioral_policy` without replacing existing tables or GraphSAGE artifacts. Sign out and back in after upgrading so older sessions receive the new session-security record. Back up the SQLite database and its environment keys together.

## Use the application

1. In **Security Center**, set up an authenticator with your current password. Enter the displayed setup key in a TOTP app, submit its six-digit code, and save the eight recovery codes privately. Secrets are displayed only during setup; recovery codes are returned once. Administrators have their own Security Center too.
2. A verified user can consent to collection and complete the predefined typing and three-target pointer exercise. Three accepted samples are required initially; the administrator can change the requirement to 3–20. Enrollment requires a recent password sign-in or an MFA/recovery-authenticated session. Subsequent samples for a ready profile must score Low before changing its baseline.
3. In **Account-Takeover Detection → Model Management**, inspect the delivered model's evaluation and choose **Activate** to use it for authentication. Activation is separate from GraphSAGE. The delivered model is ready for review, with activation controlled through the application.
4. Subsequent password verification creates a five-minute restricted challenge. With an enrolled, consented profile and an active model, the user can complete the exercise. Low risk completes conventional authentication, including MFA whenever enabled. Medium risk requires MFA. High risk denies that attempt, records an alert and notification, and offers recovery-code verification through a new challenge and session.
5. The optional session-assessment checkbox enables a 90-second collection window while the workspace is visible. A sample is submitted only when practice-area typing and sufficient pointer activity exist. Medium risk restricts the session until MFA succeeds; High risk revokes it. Security Center lists active sessions and allows revocation. Every protected request rechecks server-side status.
6. Administrators can inspect baselines, current measurements, deviations and decisions in **Behavioral Analysis**, record false-positive or suspicious-activity findings and notes, and revoke a session. These changes are audited. **Simulation** runs seven fictional scenarios through the actual selected model, without creating operational accounts, predictions or authentication sessions.

Enroll MFA and save recovery codes before relying on behavioral authentication. If a ready profile needs additional verification but MFA was never enrolled, an existing active authenticated session is needed to enroll it. There is no password-only override for a denied behavioral attempt. MFA reset requires the current password and an unused recovery code, or a session already authenticated through recovery. A reset revokes other sessions. Notifications are stored in the application's Security Center; no external messaging provider is configured.

## Train and reload

The delivered successful version is `20261217T162003-03333a5f`, trained against the preserved Phase 2 version `4fb4674563b84b54b7a35b7beeca7204`.

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m ml.behavioral.train
```

The default configuration is 200 trees, `max_samples="auto"`, `contamination="auto"`, seed 42 and `n_jobs=-1`. The admin training form also accepts baseline minimum and validation false-positive budgets. For a CLI override:

```powershell
@{ n_estimators=200; max_samples='auto'; contamination='auto'; random_state=42; n_jobs=1; min_samples=3; high_fpr=0.02; medium_fpr=0.10 } | ConvertTo-Json | Set-Content -Encoding ascii behavior-config.json
.\.venv\Scripts\python -m ml.behavioral.train --config behavior-config.json
```

Training is CPU-based. API requests launch a separate hidden worker process; a filesystem lock prevents concurrent fits. Status reports validation, fitting, evaluation and completion stages. `backend/ml/behavioral_artifacts/training.log` captures API-launched worker errors. `VERITY_BEHAVIOR_ML_DIR` selects a separate artifact root. Failed versions remain unactivated. The completed model, preprocessor, configuration, feature schema, thresholds, metadata, evaluation, four figures and fictional demonstration samples live under the version directory. A backend restart reloads persisted artifacts through Joblib; it does not retrain. Only trusted, locally generated Joblib artifacts should be loaded.

The pipeline revalidates the Phase 2 raw files and split manifest. It builds personal baselines sequentially from earlier training sessions, checks that all training labels are normal, and freezes profiles for validation/test. The first three samples per person contribute to the baseline but cannot themselves become deviations. Training-only median imputation and robust scaling precede the forest. IDs and labels never enter the feature matrix; labels select validation thresholds and calculate evaluation metrics.

The 12 inputs are eight normalized metric deviations, device change, circular login-hour deviation, approximate network-location change and recent failed attempts. Deviation scales use the larger of personal standard deviation, 15% of the personal mean, and a small numerical floor. Time is UTC. The anomaly score is negative `score_samples`; its monotonic 0–100 transformation is a ranking score, **not a probability of takeover**. See [scikit-learn's IsolationForest reference](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html).

## Actual synthetic evaluation

The high-risk threshold maximizes validation recall within a 2% normal-session false-positive budget. The Medium threshold uses a 10% budget. Delivered thresholds are Medium **57.5712** and High **80.3935**, rather than the illustrative 30/70 cutoffs.

| Held-out metric at High threshold | Isolation Forest | Rule baseline |
| --- | ---: | ---: |
| Accuracy | 0.7507 | 0.6988 |
| Precision | 0.8774 | 0.5427 |
| Recall | 0.2937 | 0.6177 |
| F1 | 0.4401 | 0.5778 |
| ROC-AUC | 0.7886 | 0.7327 |
| PR-AUC | 0.7142 | 0.5545 |
| False-positive rate | 0.0205 | 0.2605 |
| False-negative rate | 0.7063 | 0.3823 |

The model's confusion matrix is `[[906, 19], [327, 136]]` (rows actual normal/unauthorized, columns predicted normal/high-risk). The rule flags any behavioral deviation exceeding three baseline scales or at least two contextual changes. Its confusion matrix is `[[684, 241], [177, 286]]`. Isolation Forest has better ranking, precision and false-positive rate here, but lower recall and F1. These metrics classify High risk; Medium cases receive additional authentication and are not counted as High detections.

| Split | Usable deviations | Excluded: insufficient baseline |
| --- | ---: | ---: |
| Training | 3,236 | 10,764 |
| Validation | 1,435 | 1,565 |
| Test | 1,388 | 1,612 |

Only 46.3% of the 3,000 test sessions had sufficient earlier samples. Reported test performance applies to these 1,388 sessions, including 463 simulated unauthorized sessions. The shared metrics helper's JSON field `accounts` denotes the number of evaluated sessions in this report. The excluded population uses conventional authentication; it is not assigned fraud labels. The score-distribution plot compares actual genuine and simulated unauthorized held-out sessions.

**Synthetic performance does not establish real-world account-takeover accuracy.** Browser automation, timing resolution, accessibility, changed devices and differences between short exercises and whole-session aggregates can change scores. The model misses many unauthorized samples at the selected High threshold. Independent representative data, calibration and verification are necessary before production decisions. Password verification and configured MFA remain required independently of a low behavioral score.

## Privacy and authentication boundaries

Only numeric timing/movement summaries are submitted. Keyboard listeners in the new modules read timing and repeat state in marked practice fields, never event keys, field values or passwords. Key-down times are paired to releases in order; simultaneous keys can make hold-time estimates approximate. Registration, identity forms and password/code fields are excluded. Monitoring discards insufficient windows and stops on unmount; hidden-page observations are discarded. Enrollment samples and login samples do not silently update a ready profile.

Consent is checked again on the server. Withdrawal stops acceptance of new samples; **Delete profile** also removes saved samples and stored measurement details from predictions. Minimal authentication decisions and administrative audit records remain. Restricted sessions must complete verification before deleting a baseline. Existing Phase 1 samples remain separate from Phase 4 enrollment until explicitly deleted.

The connection IP supplies an approximate /24 IPv4 or /48 IPv6 network-change indicator, not geographic location. Browser/device UUIDs and client measurements are spoofable contextual signals. A change alone is not a deterministic fraud decision. Missing profiles use ordinary password authentication plus configured MFA. If an active model cannot score a ready profile, login requires MFA; it never fabricates a Low result. Monitoring failure leaves the existing verified session under its current restrictions, with no baseline update.

TOTP secrets use the existing Fernet encryption key. Recovery codes and opaque challenge references use keyed SHA-256 hashes. TOTP verification accepts a one-step clock window and rejects counters already accepted for that user. Five attempts exhaust a challenge; repeated incorrect MFA codes also cause a user-level 15-minute lock. SQLite write transactions serialize code use and revocation. MFA setup expires after ten minutes. These application controls implement replay and throttling guidance from [PyOTP's documentation](https://pyauth.github.io/pyotp/).

Full session JWTs are issued only after the challenge completes, in HttpOnly SameSite cookies with signed CSRF values. Production HTTPS requires `COOKIE_SECURE=true`; keep UI/API on one origin. Local HTTP defaults are for development. No anomaly automatically suspends the entire account, and recovery never changes the original blocked login into a successful one.

## Verification commands

```powershell
cd C:\PROJECTS\VerityID\backend
.\.venv\Scripts\python -m pytest -q -p no:cacheprovider
cd ..\frontend
npm.cmd run build
node tests/workflow.mjs
```

The artifact integration test expects a trained behavioral model and the preserved Phase 2 dataset. It verifies reload-equivalent predictions, seven actual-model scenarios and causal feature prefixes. Policy tests substitute explicit risk classes only to exercise deterministic Low/Medium/High authentication branches; operational routes always invoke real inference. Other tests cover consent, enrollment, malformed inputs, missing-model fallback, MFA replay/expiry/recovery, revocation, role checks and phases 1–3. Chrome tests use disposable local servers and a separate SQLite database, with actual keyboard/pointer enrollment and MFA recovery login.

The sandbox initially blocked Windows multiprocessing pipes during the default parallel fit. Training completed with the same configuration when run with local process permissions. The `n_jobs=1` configuration above is available for constrained environments. Existing FastAPI/Starlette and PyTorch/PyG deprecation warnings do not prevent the tested workflows; they should be addressed before a future Python/dependency upgrade.

Final verification on December 18, 2026: **16 backend tests passed**, the **Vite production build passed**, and the **Chrome workflow passed**, including registration/identity review, GraphSAGE, dataset generation, behavioral enrollment, authenticator setup, recovery-code login, Isolation Forest evaluation/activation and simulation, suspension, mobile layout and theme. Migration 4 was applied to the operational database; all 11 pre-existing table row counts were preserved, and SQLite integrity and foreign-key checks passed. The pre-migration backup is `backend/data/verityid-before-phase4-20261218T005159.db`.
