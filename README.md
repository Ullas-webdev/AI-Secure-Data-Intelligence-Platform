# AI Secure Data Intelligence Platform
> AI Gateway + Data Scanner + Log Analyzer + Risk Engine

Built for SISA Hackathon Selection Process — **v2.0: Immersive Security Update**

---

## 🏗️ Architecture

```
sisa-platform/
├── backend/
│   ├── server.js              ← Express API server (with rate limiting)
│   ├── modules/
│   │   ├── logAnalyzer.js     ← 100MB Streaming Log Engine (Regex + Patterns)
│   │   ├── riskEngine.js      ← Risk scoring + policy decisions
│   │   ├── aiInsights.js      ← Anthropic Claude AI integration
│   │   └── inputParser.js     ← Stream-aware multi-format file extraction
│   ├── uploads/               ← Temp file storage (auto-cleaned)
│   ├── package.json
│   └── .env.example
└── frontend/
    └── assets/                ← 3D UI Visual Assets
    └── index.html             ← 3D Matrix UI + Glassmorphism (served by Express)
```

---

## 🚀 Setup & Run

### 1. Install dependencies

```bash
cd backend
npm install
```

### 2. Configure environment

```bash
cp .env.example .env
```

Edit `.env` and add your Anthropic API key:
```
ANTHROPIC_API_KEY=your_key_here
PORT=3000
```

### 3. Start the server

```bash
npm start
# or for development with auto-reload:
npm run dev
```

### 4. Authorize Access

Use the new **SISA Admin** credentials to access the platform:
- **Username**: `SISA`
- **Password**: `sisa123`

---

## ✨ Features (v2.0)

- **3D Matrix UI**: Immersive, high-performance binary rain background with interactive 3D parallax.
- **Efficient Log Streaming**: New `analyzeLogStream` engine supports log files up to **100MB** with minimal memory footprint (line-by-line processing).
- **API Rate Limiting**: Tiered protection (Global, Auth, and Invite limits) via `express-rate-limit`.
- **Glassmorphism Design**: High-end, premium dashboard UI with backdrop-blur and responsive panels.
- **Secure Invitations**: Admin-only invitation system with time-limited tokens and role assignment.

---

## 📡 API Reference

### `POST /analyze` (Protected: ADMIN Only)

Analyze any input for security risks. Supports both raw JSON and Multipart/Form-data.

**New Streaming Mode**: Automatically handles large log/text files up to 100MB.

**Response:**

```json
{
  "requestId": "uuid",
  "contentType": "log",
  "summary": "Log contains sensitive credentials and system errors",
  "findings": [
    {
      "type": "api_key",
      "risk": "high",
      "score": 8,
      "line": 12,
      "value": "sk-***456",
      "description": "API key or access token exposed in logs"
    }
  ],
  "riskScore": 12,
  "riskLevel": "high",
  "action": "masked",
  "meta": {
    "processingTimeMs": 340,
    "aiEnabled": true
  }
}
```

---

## 🛡️ Security & Performance

- **Rate Limiting**: 
  - Login: 5 attempts per 15 min.
  - Invites: 10 per 15 min.
  - Global: 100 requests per 15 min.
- **Data Privacy**: Sensitive values are masked (e.g., `sk-***`) before being returned to the UI or stored.
- **Performance**: Large logs (up to 100MB) are processed using Node.js Streams, ensuring zero memory overload.
- **AI Efficiency**: Large file analyses send only a relevant context "preview" to the AI to minimize latency and token costs.

---

## 🔒 Access Control

- **ADMIN**: Full access to Scanner, Dashboard, Analytics, and Invitations.
- **AUDITOR**: Read-only access to Analytics and Audit Trail. Cannot run new scans.
- **Unauthorized**: No access to dashboard or analytics; strictly isolated logic on the login screen.
