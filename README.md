<div align="center">

# 🔐 VerityID

### AI-Powered Identity Verification, Fraud Detection & Privacy-Preserving Digital Identity Platform

**Trust. Verify. Protect.**

[![Python](https://img.shields.io/badge/Python-3.13-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-Vite-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![PyTorch](https://img.shields.io/badge/PyTorch-Geometric-EE4C2C?style=for-the-badge&logo=pytorch&logoColor=white)](https://pytorch.org/)
[![Ethereum](https://img.shields.io/badge/Hardhat-Ethereum-3C3C3D?style=for-the-badge&logo=ethereum&logoColor=white)](https://hardhat.org/)
[![ZK-Proofs](https://img.shields.io/badge/ZK--Proofs-Groth16%20%7C%20Poseidon-6E40C9?style=for-the-badge)](#zero-knowledge-proofs)

[Key Features](#-key-features) •
[AI & ML](#-ai--machine-learning) •
[Architecture](#%EF%B8%8F-system-architecture) •
[Quick Start](#%EF%B8%8F-installation--setup) •
[Security](#%EF%B8%8F-security-implementation) •
[Testing](#-testing--verification)

</div>

---

**VerityID** is an AI-powered digital identity verification and fraud prevention platform that combines **graph machine learning**, **behavioral biometrics**, **blockchain-based credentials**, and **Zero-Knowledge Proofs (ZKPs)** to deliver secure, privacy-conscious identity management.

Users can register fictional identities, complete identity verification, manage cryptographic credentials, and authenticate seamlessly with external applications using verifiable identity proofs.

---

## ✨ Key Features

| Feature | Capabilities |
| :--- | :--- |
| **Identity Verification** | Secure registration workflow with administrator-assisted identity review |
| **AI Fraud Detection** | Graph-based ML analyzing suspicious identity rings and account relationships |
| **Behavioral Biometrics** | Anomaly detection for unusual login behavior based on interaction patterns |
| **Adaptive Authentication** | Dynamic, risk-based challenges and step-up verification |
| **Multi-Factor Auth (MFA)** | TOTP authenticator app support paired with single-use recovery codes |
| **Blockchain Credentials** | End-to-end issuance, live verification, suspension, reactivation, and revocation |
| **Zero-Knowledge Proofs** | Client-side privacy-preserving identity, age, and possession verification |
| **Privacy Center** | Granular management of user consent, behavioral samples, and personal data |
| **Connected Applications** | Signed external app integration demonstrated via **NexusSocial** |
| **Admin Dashboard** | Centralized user management, fraud alert investigation, and audit logs |

---

## 🧠 AI & Machine Learning

VerityID integrates multiple machine learning pipelines for proactive fraud detection and account-takeover defense.

<table>
<tr>
<td valign="top" width="33%">

### 🕸️ Graph Fraud Detection
- **Heterogeneous GraphSAGE** model
- **Logistic Regression** baseline comparison
- Identity relationship graph analysis
- Suspicious account cluster detection
- Admin investigation tools for fraud rings

</td>
<td valign="top" width="33%">

### ⌨️ Behavioral Biometrics
- **Isolation Forest** anomaly detection
- Personal behavioral profile enrollment
- Keystroke & typing rhythm analysis
- Mouse movement & interaction telemetry
- Adaptive login challenges & session revocation

</td>
<td valign="top" width="33%">

### 🧪 AI Data Lab
- Synthetic identity dataset generation
- Synthetic behavioral dataset generation
- Interactive identity graph exploration
- Automated dataset quality reports
- Train / validation / test splits & exports

</td>
</tr>
</table>

> [!NOTE]
> Synthetic datasets are designed for development and prototype evaluation only. They do not establish real-world fraud detection accuracy.

---

## 🔗 Blockchain & Digital Credentials

Powered by a local Ethereum development network via **Hardhat**, VerityID manages the full lifecycle of verifiable digital credentials:

- **Issuance & Signing:** Issue cryptographically signed digital credentials on-chain.
- **Live Verification:** Verify credential authenticity directly against the local blockchain.
- **Lifecycle Controls:** Suspend, reactivate, or permanently revoke credentials with transaction reconciliation.
- **Holder Dashboard:** View active credentials, verification badges, and on-chain status.

> [!IMPORTANT]
> The demonstration badge represents a locally verified digital credential and its cryptographic proof. It does not authenticate a government-issued physical identity document.

---

## 🔒 Zero-Knowledge Proofs

VerityID enables users to prove claims without exposing underlying personal data:

- **Browser-Side Proving:** Client-side **Groth16** proof generation.
- **Cryptographic Commitments:** **Poseidon**-based credentials with issuer-bound identity commitments.
- **Selective Claims:** Prove age and credential possession without revealing raw attributes.
- **Replay Protection:** One-time verification challenges with authenticated external verifiers.
- **Encrypted Backups:** Holder credential backups are encrypted locally using the user's VerityID password.

---

## 🏗️ System Architecture

```mermaid
flowchart TB
    subgraph Clients["Client Layer"]
        U[👤 User / Identity Holder]
        A[🛡️ Administrator]
        N[🌐 NexusSocial External App]
    end

    subgraph Frontend["Frontend & Client Crypto"]
        F[⚛️ React + Vite Frontend]
        Z[🔒 Zero-Knowledge Proofs\nGroth16 / Poseidon]
    end

    subgraph Core["Backend & Trust Layer"]
        B[⚡ FastAPI Backend]
        DB[(🗄️ SQLite Database)]
        AI[🧠 AI / ML Services\nGraphSAGE & Isolation Forest]
        BC[⛓️ Hardhat Blockchain]
    end

    U --> F
    A --> F
    F <--> Z
    F <--> B
    N <-->|Signed SDK Requests| B
    B <--> DB
    B <--> AI
    B <--> BC
```

### 🛠️ Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React.js, JavaScript, Vite |
| **Backend** | Python 3.13, FastAPI |
| **Database** | SQLite |
| **Authentication** | JWT (HttpOnly Cookies), Argon2id, TOTP |
| **Machine Learning** | PyTorch, PyTorch Geometric, Scikit-learn |
| **AI Models** | Heterogeneous GraphSAGE, Logistic Regression, Isolation Forest |
| **Blockchain** | Ethereum, Hardhat |
| **Privacy / ZKP** | Groth16, Poseidon |
| **Integration** | Python SDK (`verity_sdk.py`), Signed API Requests & Webhooks |
| **Testing** | Pytest, Node.js, Google Chrome |

---

## 📂 Project Structure

<details>
<summary><b>Click to expand directory tree</b></summary>

```text
VerityID/
├── backend/
│   ├── app/
│   │   ├── models/          # SQLite ORM models
│   │   ├── schemas/         # Pydantic request/response schemas
│   │   ├── routers/         # FastAPI route handlers
│   │   ├── security/        # Auth, Argon2id, Fernet, HMAC, CSRF
│   │   ├── config/          # Environment & app configuration
│   │   └── services/        # AI/ML, Blockchain, and Identity logic
│   ├── scripts/             # Environment init & admin creation scripts
│   ├── tests/               # Pytest backend test suite
│   ├── datasets/            # Synthetic datasets
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── pages/           # Application views & dashboards
│   │   ├── components/      # Reusable UI components
│   │   ├── layouts/         # Page layouts
│   │   ├── context/         # React state & auth context
│   │   ├── hooks/           # Custom React hooks
│   │   ├── utils/           # ZKP & client helpers
│   │   └── services/        # API clients
│   ├── tests/               # End-to-end browser workflow tests
│   └── package.json
├── NexusSocial/
│   ├── server.py            # Demo external application server
│   └── integration.py       # VerityID SDK integration example
├── shared/
│   └── verity_sdk.py        # Shared Python SDK for external apps
├── RUN_COMMANDS.txt         # Local multi-service startup commands
└── README.md
```

</details>

---

## ⚙️ Installation & Setup

### Prerequisites

- **OS:** Windows 10 / 11
- **Python:** 3.13
- **Node.js:** 22 & npm
- **Git**

### 1. Clone the Repository

```bash
git clone [https://github.com/K-PranavEswar/VerityID.git](https://github.com/K-PranavEswar/VerityID.git)
cd VerityID
```

### 2. Backend Setup

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m scripts.init_env
```

> [!TIP]
> `scripts.init_env` automatically generates the project configuration and independent cryptographic keys. Keep the generated `.env` file private.

### 3. Frontend Setup

```powershell
cd ..\frontend
npm.cmd ci
```

### 4. Create an Administrator Account

```powershell
cd ..\backend
.\.venv\Scripts\python -m scripts.create_admin
```

Follow the interactive terminal prompts to configure your admin credentials.

### 5. Launch the Platform

Run the startup commands listed in `RUN_COMMANDS.txt` across separate PowerShell windows to boot the local Hardhat node, FastAPI backend, React frontend, and NexusSocial demo app.

> [!NOTE]
> Keep the **Hardhat node** running continuously while performing blockchain credential issuance, verification, or revocation.

---

## 🚀 Local Access URLs

| Component | Local URL |
| :--- | :--- |
| **VerityID Web App** | [`http://127.0.0.1:5173`](http://127.0.0.1:5173) |
| **Administrator Portal** | [`http://127.0.0.1:5173/admin-login`](http://127.0.0.1:5173/admin-login) |
| **Backend API** | [`http://127.0.0.1:8000`](http://127.0.0.1:8000) |
| **Interactive API Docs (Swagger)** | [`http://127.0.0.1:8000/docs`](http://127.0.0.1:8000/docs) |
| **NexusSocial Demo App** | [`http://127.0.0.1:8080`](http://127.0.0.1:8080) |

---

## 🔄 End-to-End Workflow

1. **Register** a fictional identity on VerityID.
2. **Screen** and submit the identity for verification.
3. **Enroll MFA** using a TOTP authenticator and securely save recovery codes.
4. **Authenticate** and complete adaptive behavioral/security challenges.
5. **Provision** and verify your blockchain-backed digital credential.
6. **Connect** an external application (e.g., NexusSocial) via VerityID.
7. **Approve** granular profile-sharing consent requests.
8. **Prove** identity attributes privately using Zero-Knowledge Proofs.
9. **Monitor** active sessions, privacy settings, and security events.
10. **Audit** identity records, AI fraud alerts, and system history from the Admin Portal.

---

## 🔌 External Application Integration

VerityID includes a dedicated **Python SDK** allowing third-party apps to delegate identity verification securely:

- External application registration & external session linking
- Cryptographically signed authentication requests & webhook signature verification
- Timestamp and nonce validation for replay & duplicate event prevention

**Reference Implementation:** Explore **NexusSocial** via `shared/verity_sdk.py`, `NexusSocial/integration.py`, and `PHASE7.md`.

---

## 🛡️ Security Implementation

| Security Domain | Mechanism |
| :--- | :--- |
| **Password Hashing** | Argon2id |
| **Session Tokens** | Signed JWT stored in `HttpOnly` cookies |
| **CSRF Defense** | Custom request headers + CSRF token validation |
| **Identity Data at Rest** | Fernet symmetric encryption |
| **Identity Matching** | Keyed SHA-256 HMAC |
| **Brute-Force Defense** | Login rate limiting & request throttling |
| **MFA & Recovery** | TOTP authenticator + single-use recovery codes |
| **Session Control** | Server-side session tracking & instant revocation |
| **External Webhooks** | Signed requests, HMAC webhooks, nonce & timestamp checks |
| **Credential Privacy** | Password-encrypted local holder backups |

---

## 🧪 Testing & Verification

Run the automated test suites to verify authentication, role restrictions, CSRF defense, consent flows, throttling, session management, and account suspension:

```powershell
# 1. Backend Unit & Integration Tests
cd backend
.\.venv\Scripts\python -m pytest -q -p no:cacheprovider

# 2. Frontend Production Build Check
cd ..\frontend
npm.cmd run build

# 3. End-to-End Browser Workflow Test
node tests/workflow.mjs
```

---

## 📚 Development Roadmap & Phases

Detailed technical documentation for each milestone is available in the corresponding `PHASE*.md` files.

| Phase | Milestone |
| :---: | :--- |
| **Phase 1** | Identity Management & Verification Core |
| **Phase 2** | AI Data Lab & Synthetic Dataset Generation |
| **Phase 3** | AI Fraud Detection using Heterogeneous GraphSAGE |
| **Phase 4** | Behavioral Biometrics & Account-Takeover Detection |
| **Phase 5** | Blockchain Integration & Digital Credentials |
| **Phase 6** | Privacy Center & Zero-Knowledge Proofs |
| **Phase 7** | Identity Status Management, Recovery & External SDK |

---

## ⚠️ Security & Demo Limitations

> [!WARNING]
> **Do not enter real personal identity information (PII) in this demonstration.**

- Supports **fictional identity submissions only**; no government ID service integration exists.
- Uses a **local Hardhat blockchain** whose state resets to empty upon restart.
- Relies on **synthetic AI datasets** for prototyping; real-world fraud detection requires independently labeled, representative datasets.
- Uses a **development-only local trusted setup** for Zero-Knowledge Proofs.
- Always keep `.env`, encryption keys, SQLite databases, and credential backups strictly private.

---

## 🔮 Future Scope

- Integration with trusted external identity providers (IdPs)
- Model benchmarking and evaluation on independently labeled real-world fraud datasets
- Enhanced graph analytics and multi-hop fraud ring detection
- Migration from local Hardhat to production/testnet blockchain deployments
- Scalable, high-throughput credential verification services
- Standards-compliant cross-platform ZKP interoperability

---

<div align="center">

**VerityID**  
*Building a more secure and privacy-conscious digital identity ecosystem.*

</div>
