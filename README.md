# Argus - Web Application Security Scanner

> Modern full-stack automated vulnerability scanner for detecting OWASP Top 10 security issues with real-time monitoring.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Next.js](https://img.shields.io/badge/Next.js-14-black)
![FastAPI](https://img.shields.io/badge/FastAPI-Latest-green)
![TypeScript](https://img.shields.io/badge/TypeScript-5.3-blue)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Features

- SQL Injection, XSS, Security Headers, SSL/TLS Analysis
- Authentication Testing, Information Disclosure, Port Scanning
- Real-time monitoring with live progress tracking
- Export reports (PDF, JSON, CSV)
- Risk scoring with CVSS and CWE mapping

## Architecture

```
┌─────────────────────────┐
│  Next.js Frontend       │  Port 3000
│  • Dashboard            │
│  • Real-time updates    │
│  • Toast notifications  │
└───────────┬─────────────┘
            │ REST API
            ▼
┌─────────────────────────┐    ┌──────────────────┐
│  FastAPI Backend        │◄──►│  PostgreSQL      │
│  • Scan orchestration   │    │  • Scan history  │
│  • 8 scanner modules    │    │  • Vulnerabilities│
│  • Background tasks     │    │  • User data     │
└───────────┬─────────────┘    └──────────────────┘
            │
            ▼
┌─────────────────────────┐
│  Scanner Engines        │
│  • Async execution      │
│  • Parallel scanning    │
│  • Progress tracking    │
└─────────────────────────┘
```

## Project Structure

```
Argus/
├── backend/                 # Python FastAPI backend
│   ├── app/
│   │   ├── api/            # REST API endpoints
│   │   ├── core/           # Configuration & database
│   │   ├── models/         # SQLAlchemy models
│   │   ├── scanners/       # Vulnerability scanners
│   │   │   ├── sql_injection.py
│   │   │   ├── xss.py
│   │   │   ├── security_headers.py
│   │   │   ├── ssl_tls.py
│   │   │   ├── authentication.py
│   │   │   ├── information_disclosure.py
│   │   │   ├── port_scanner.py
│   │   │   └── subdomain_enum.py
│   │   └── services/       # Business logic & orchestration
│   ├── alembic/            # Database migrations
│   └── requirements.txt
│
├── frontend/               # Next.js React frontend
│   ├── app/
│   │   ├── page.tsx       # Dashboard
│   │   ├── scans/
│   │   │   ├── page.tsx   # Scans list
│   │   │   ├── new/       # New scan form
│   │   │   └── [id]/      # Scan details
│   │   └── globals.css
│   ├── components/        # React components
│   │   ├── Navigation.tsx
│   │   ├── Toast.tsx
│   │   └── ToastProvider.tsx
│   ├── lib/              # Utilities & API client
│   └── package.json
│
└── README.md
```

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Frontend** | Next.js 14, React 18, TypeScript, Tailwind CSS |
| **State** | Zustand (toast management) |
| **Backend** | FastAPI, Python 3.10+, Pydantic |
| **Database** | PostgreSQL, SQLAlchemy, Alembic |
| **HTTP Client** | aiohttp (async requests) |
| **Parsing** | BeautifulSoup4 |
| **Security** | cryptography, ssl, socket |
| **DNS** | dnspython |
| **Reports** | ReportLab (PDF generation) |

## Quick Start

### Backend
```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
alembic upgrade head
uvicorn app.main:app --reload
```

### Frontend
```bash
cd frontend
npm install
cp .env.local.example .env.local
npm run dev
```

**Backend**: http://localhost:8000
**Frontend**: http://localhost:3000
**API Docs**: http://localhost:8000/api/docs

## Security & Ethics

⚠️ **Only scan websites you own or have explicit permission to test**

**Built-in Protections:**
- Request timeouts and rate limiting
- URL validation and sanitization
- CORS configuration
- Input validation with Pydantic
- SQL injection prevention (parameterized queries)
- XSS prevention (React auto-escaping)

**Legal Compliance:**
- Prominent legal disclaimers in UI
- All scan targets are logged
- Users must accept terms of service

Unauthorized access to computer systems is illegal under laws such as the Computer Fraud and Abuse Act (CFAA) and similar legislation worldwide. Use this tool responsibly and ethically.

---

**Built for security professionals and developers**
