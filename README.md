# 🔐 VerityID

### AI-Powered Identity Verification, Fraud Detection & Privacy-Preserving Digital Identity Platform

\<p align="center">
&#x20; \*\*Trust. Verify. Protect.\*\*
\</p>

VerityID is an AI-powered digital identity verification and fraud prevention platform that combines machine learning, behavioral biometrics, blockchain-based credentials, and Zero-Knowledge Proofs to provide secure and privacy-conscious identity management.

It enables users to register fictional identities, undergo verification, manage digital credentials, and securely connect with external applications through authenticated identity proofs.

---

## ✨ Key Features

| Feature                     | Description                                                        |
| --------------------------- | ------------------------------------------------------------------ |
| Identity Verification       | Secure registration and administrator-assisted identity review     |
| AI Fraud Detection          | Graph-based machine learning for suspicious identity relationships |
| Behavioral Biometrics       | Detects unusual login behavior using interaction patterns          |
| Adaptive Authentication     | Risk-based challenges and additional verification                  |
| Multi-Factor Authentication | TOTP authenticator and recovery codes                              |
| Blockchain Credentials      | Issue, verify, suspend and revoke digital credentials              |
| Zero-Knowledge Proofs       | Privacy-preserving identity and possession verification            |
| Privacy Center              | Manage consent, behavioral samples and personal data               |
| Connected Applications      | Secure identity verification for external applications             |
| Admin Dashboard             | Centralized user management, monitoring and audit history          |

## 🧠 AI & Machine Learning

VerityID integrates multiple machine learning approaches for identity fraud detection and account security.

### 1. Graph-Based Fraud Detection

- Heterogeneous GraphSAGE model.
- Logistic Regression comparison.
- Identity relationship analysis.
- Suspicious account connection detection.
- Administrator investigation of potential fraud.

### 2. Behavioral Biometrics

- Isolation Forest anomaly detection.
- Personal behavioral enrollment.
- Typing rhythm analysis.
- Mouse movement and interaction statistics.
- Adaptive login challenges.
- Session monitoring and revocation.

### 3. AI Data Lab

- Synthetic identity dataset generation.
- Behavioral dataset generation.
- Identity graph exploration.
- Dataset quality reports.
- Training, validation and testing partitions.
- Data export and inspection.

**Note:** Synthetic datasets support development and prototype evaluation. They do not establish real-world fraud detection accuracy.

## 🔗 Blockchain & Digital Credentials

VerityID uses a local Ethereum development blockchain through Hardhat.

Key capabilities:

- Digital credential issuance.
- Signed credential transactions.
- Live blockchain verification.
- Credential suspension and reactivation.
- Permanent revocation.
- Transaction reconciliation.
- User credential dashboard.

The demonstration badge represents a locally verified credential and its proof. It does not authenticate a physical identity document.

## 🔒 Zero-Knowledge Proofs

VerityID integrates privacy-preserving verification using:

- Groth16 proof generation in the browser.
- Poseidon-based credentials.
- Issuer-bound identity commitments.
- Encrypted holder backups.
- Age and possession claims.
- One-time verification challenges.
- Authenticated external verifiers.

The holder's credential backup is encrypted locally using the VerityID password.

## 🏗️ System Architecture

```mermaid
flowchart TB
    U[User / Identity Holder]
    A[Administrator]
    F[React Frontend]
    B[FastAPI Backend]
    DB[(SQLite Database)]
    AI[AI / ML Services]
    Z[Zero-Knowledge Proofs]
    BC[Hardhat Blockchain]
    N[NexusSocial]
    U --> F
    A --> F
    F --> B
    B --> DB
    B --> AI
    F --> Z
    B --> BC
    N --> B
```

### Technology Stack

| Layer            | Technologies                                     |
| ---------------- | ------------------------------------------------ |
| Frontend         | React.js, JavaScript, Vite                       |
| Backend          | Python, FastAPI                                  |
| Database         | SQLite                                           |
| Authentication   | JWT, Argon2id, TOTP                              |
| Machine Learning | PyTorch, PyTorch Geometric, Scikit-learn         |
| AI Models        | GraphSAGE, Logistic Regression, Isolation Forest |
| Blockchain       | Ethereum, Hardhat                                |
| Privacy          | Groth16, Poseidon                                |
| Integration      | Python SDK, Signed API Requests                  |
| Testing          | Pytest, Google Chrome                            |

## 📂 Project Structure

```text
VerityID/
│
├── backend/
│   ├── app/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── routers/
│   │   ├── security/
│   │   ├── config/
│   │   └── services/
│   ├── scripts/
│   ├── tests/
│   ├── datasets/
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── pages/
│   │   ├── components/
│   │   ├── layouts/
│   │   ├── context/
│   │   ├── hooks/
│   │   ├── utils/
│   │   └── services/
│   ├── tests/
│   └── package.json
│
├── NexusSocial/
│   ├── server.py
│   └── integration.py
│
├── shared/
│   └── verity_sdk.py
├── RUN_COMMANDS.txt
└── README.md
```

## ⚙️ Installation & Setup

### Prerequisites

- Windows 10/11
- Python 3.13
- Node.js 22
- npm
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/K-PranavEswar/VerityID.git
cd VerityID
```

### 2. Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m scripts.init_env
```

The environment initializer generates the required project configuration and independent security keys. Keep the generated `.env` file private.

### 3. Frontend Setup

```powershell
cd frontend
npm.cmd ci
```

### 4. Create Administrator

```powershell
cd ..\backend
.\.venv\Scripts\python -m scripts.create_admin
```

Follow the prompts to configure the administrator account.

### 5. Start the Application

For the integrated demonstration, execute the commands in:

```text
RUN_COMMANDS.txt
```

This starts the required local services in separate PowerShell windows.

Keep the Hardhat node running while performing blockchain credential operations.

## 🚀 Application Access

| Component            | Local URL                                                              |
| -------------------- | ---------------------------------------------------------------------- |
| VerityID             | [http://127.0.0.1:5173](http://127.0.0.1:5173)                         |
| Administrator Portal | [http://127.0.0.1:5173/admin-login](http://127.0.0.1:5173/admin-login) |
| Backend API          | [http://127.0.0.1:8000](http://127.0.0.1:8000)                         |
| API Documentation    | [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)               |
| NexusSocial          | [http://127.0.0.1:8080](http://127.0.0.1:8080)                         |

## 🔄 Application Workflow

1. Register a fictional identity.
2. Complete identity screening.
3. Enroll an authenticator and save recovery codes.
4. Sign in and complete the required authentication challenges.
5. Set up or verify the digital credential.
6. Connect an external application through VerityID.
7. Approve profile-sharing requests.
8. Complete privacy-preserving credential verification.
9. Monitor account activity and security events.
10. Administrators investigate identity records, fraud alerts and audit history.

## 🔌 External Application Integration

VerityID provides a Python SDK for integrating external applications.

Integration capabilities:

- Application registration.
- Signed authentication requests.
- Identity verification workflows.
- External session linking.
- Webhook signature verification.
- Timestamp and nonce validation.
- Duplicate event prevention.

NexusSocial demonstrates the integration workflow using the shared Python SDK.

Refer to:

- `shared/verity_sdk.py`
- `NexusSocial/integration.py`
- `PHASE7.md`

## 🛡️ Security Implementation

| Security Area        | Implementation                       |
| -------------------- | ------------------------------------ |
| Password Storage     | Argon2id hashing                     |
| Session Security     | Signed JWT in HttpOnly cookies       |
| CSRF Protection      | Custom request header and CSRF token |
| Identity Data        | Fernet encryption                    |
| Identity Matching    | Keyed SHA-256 HMAC                   |
| Login Protection     | Rate limiting and throttling         |
| MFA                  | TOTP authenticator                   |
| Recovery             | Single-use recovery codes            |
| Session Management   | Server-side revocation               |
| External Integration | Signed requests and webhooks         |
| Privacy              | Encrypted holder credential backups  |

## 🧪 Testing & Verification

### Backend Tests

```powershell
cd backend
.\.venv\Scripts\python -m pytest -q -p no:cacheprovider
```

### Frontend Build

```powershell
cd frontend
npm.cmd run build
```

### Browser Workflow Test

```powershell
node tests/workflow.mjs
```

The test suite covers registration, authentication, identity storage, role restrictions, CSRF protection, consent, throttling, session management and account suspension.

## 📚 Development Phases

| Phase   | Major Implementation                                 |
| ------- | ---------------------------------------------------- |
| Phase 1 | Identity Management and Verification                 |
| Phase 2 | AI Data Lab and Synthetic Dataset Generation         |
| Phase 3 | AI Fraud Detection using GraphSAGE                   |
| Phase 4 | Behavioral Biometrics and Account-Takeover Detection |
| Phase 5 | Blockchain and Digital Credentials                   |
| Phase 6 | Privacy Center and Zero-Knowledge Proofs             |
| Phase 7 | Identity Status Management and Recovery              |

Detailed documentation is available in the corresponding `PHASE*.md` files.

## ⚠️ Important Security & Demo Limitations

- This project currently supports fictional identity submissions only.
- It has no government identity service integration.
- The blockchain demonstration uses a local Hardhat network.
- Local blockchain state starts empty after a restart.
- Synthetic AI datasets are intended for development and evaluation.
- Real-world fraud detection requires independently labelled and representative data.
- Local trusted setup for Zero-Knowledge Proofs is development-only.
- Keep `.env`, encryption keys, database files and credential backups private.
- Do not use actual personal identity information in the demonstration.

## 🔮 Future Scope

- Integration with trusted external identity providers.
- Evaluation using independently labelled real-world datasets.
- Improved fraud detection and graph analysis.
- Production blockchain deployment.
- Scalable credential verification services.
- Enhanced privacy-preserving identity interoperability.

## 👨‍💻 Project

**VerityID — AI-Powered Digital Identity Verification & Fraud Prevention**

Developed as a secure identity management and verification platform combining Artificial Intelligence, Machine Learning, Blockchain and Privacy-Preserving Cryptography.

---

\<p align="center">

**VerityID**

*Building a more secure and privacy-conscious digital identity ecosystem.*

\</p>
