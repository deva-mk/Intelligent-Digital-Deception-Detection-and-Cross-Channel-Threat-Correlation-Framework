# SCAMNEX

**Intelligent Digital Deception Detection and Cross-Channel Threat Correlation Framework**

SCAMNEX is a cybersecurity prototype that analyses suspicious URLs and messages, identifies potential brand impersonation, and connects related threat indicators across communication channels. It presents risk assessments, supporting evidence, and threat relationships in a centralized dashboard.

## Live Links

| Resource | Link |
|---|---|
| Live Website — Vercel | [Open SCAMNEX](https://frontend-pi-tan-47.vercel.app) |
| Backend API — Render | [Check API status](https://scamnex-api.onrender.com) |
| Swagger API Documentation | [Explore API endpoints](https://scamnex-api.onrender.com/docs) |
| GitHub Repository | [View source code](https://github.com/deva-mk/Intelligent-Digital-Deception-Detection-and-Cross-Channel-Threat-Correlation-Framework) |

## Problem Statement

Phishing campaigns often spread across SMS, email, websites, and social platforms. A suspicious message and a fake website may belong to the same campaign, but analysing them separately can hide that connection.

SCAMNEX brings URL analysis, message analysis, threat intelligence, and correlation into one workflow. It helps users see both the risk indicators in an individual submission and possible links to previously analysed threats.

## Key Features

| Module | Purpose |
|---|---|
| URL Intelligence | Examines URL structure and suspicious patterns. |
| Phishing Message Detection | Analyses message text for phishing indicators. |
| Brand Impersonation Detection | Checks for names and domains that resemble trusted brands. |
| Tamil-English Code-Mixed Detection | Looks for scam indicators in messages mixing Tamil and English. |
| Cross-Channel Threat Correlation | Compares shared indicators across URLs and messages. |
| Explainable Risk Scoring | Shows the indicators behind a risk assessment. |
| Threat Relationship Graph | Visualizes connections between threat entities. |
| Threat Intelligence Integration | Checks available external threat intelligence for reported URLs. |
| PDF Evidence Reports | Exports analysis findings for review and sharing. |
| Dashboard and Monitoring | Displays analysis activity, risk distribution, and recent incidents. |

## Technology Stack

| Layer | Technology |
|---|---|
| Frontend | React, Vite, CSS |
| Backend | Python, FastAPI |
| Database | SQLite |
| Machine Learning & NLP | scikit-learn, TF-IDF |
| Graph Visualization | Cytoscape.js |
| Charts | Recharts |
| Threat Intelligence | URLhaus, PhishTank |
| API Documentation | Swagger UI / OpenAPI |
| Deployment | Vercel (frontend), Render (backend) |

## System Architecture

```text
User
  |
  v
React Frontend
  |
  v
FastAPI Backend
  |
  +--> URL and Message Analysis
  +--> Brand and Code-Mixed Text Detection
  +--> Threat Intelligence Checks
  +--> Cross-Channel Correlation
  |
  v
Risk Assessment and Analysis Records
  |
  v
Dashboard, Threat Graph and PDF Report
```

## How It Works

1. The user submits a URL or suspicious message.
2. The frontend sends the input to the FastAPI backend.
3. The backend extracts relevant indicators and runs the applicable detection modules.
4. Where available, threat intelligence and previously recorded indicators provide additional evidence.
5. The backend returns the assessment and supporting reasons.
6. The frontend displays the result for review.

## Understanding Results

- **Known malicious:** Available threat intelligence identifies the URL as malicious.
- **Suspicious:** The analysis finds indicators that warrant further review.
- **Likely legitimate:** The available indicators suggest lower risk; this is not a guarantee of safety.
- **Insufficient evidence:** The system does not have enough evidence to make a confident assessment.

A URL missing from a threat feed is not necessarily safe. New threats may not have been reported yet.

## Run Locally

### Prerequisites

- Git
- Node.js and npm
- Python 3.11
- PowerShell or another terminal

### 1. Clone the repository

```powershell
git clone https://github.com/deva-mk/Intelligent-Digital-Deception-Detection-and-Cross-Channel-Threat-Correlation-Framework.git
cd Intelligent-Digital-Deception-Detection-and-Cross-Channel-Threat-Correlation-Framework
```

### 2. Start the backend

```powershell
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```

Open [http://localhost:8000/docs](http://localhost:8000/docs) to explore the local API.

### 3. Start the frontend

Open a second terminal from the repository root:

```powershell
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite. If the frontend needs a backend URL, configure it to point to `http://localhost:8000` using the project's environment settings.

## Safe Demo Inputs

| Input | Example |
|---|---|
| Public website | `https://www.wikipedia.org` |
| Synthetic suspicious URL | `https://account-verify.example/login` |
| Suspicious message | Your account will be blocked. Verify your details immediately. |
| Tamil-English message | Ungal account block aagum. Ippo verify pannunga. |
| Neutral message | The meeting is scheduled for tomorrow. |

These examples are for testing the analysis interface. The exact result depends on the model, rules, and available evidence. To test **Known malicious** reliably, use a controlled test fixture or a mocked threat-feed response rather than opening a live malicious URL.

## Future Scope

- Browser extension for in-browser URL checks
- Opt-in integrations for additional communication channels
- Improved multilingual detection
- Organization-level incident monitoring
- Feedback-based model evaluation and improvement

## Security and Privacy

SCAMNEX supports security review; it does not guarantee that a URL or message is safe. Avoid submitting passwords, OTPs, or private personal information during demonstrations.

## Project Status

SCAMNEX is a prototype. Detection quality depends on the training data, configured integrations, and available threat intelligence. Validate individual modules before using the system for production security decisions.
