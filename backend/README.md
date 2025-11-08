# Argus Vulnerability Scanner - Backend

Python FastAPI backend for the Argus web application security scanner.

## Features

- Automated OWASP Top 10 vulnerability detection
- SQL Injection, XSS, Security Headers, SSL/TLS analysis
- Real-time scan progress updates via Firebase
- PostgreSQL database for scan history and findings
- RESTful API with OpenAPI documentation

## Tech Stack

- **Framework**: FastAPI (Python 3.10+)
- **Database**: PostgreSQL with SQLAlchemy ORM
- **Async**: aiohttp for concurrent scanning
- **Scanning**: requests, beautifulsoup4, python-nmap
- **Real-time**: Firebase Firestore

## Setup

### Prerequisites

- Python 3.10 or higher
- PostgreSQL 14+
- nmap (for port scanning)

### Installation

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Set up environment variables
cp .env.example .env
# Edit .env with your configuration

# Run database migrations
alembic upgrade head

# Start development server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

## API Documentation

Once running, visit:
- Swagger UI: http://localhost:8000/api/docs
- ReDoc: http://localhost:8000/api/redoc

## Project Structure

```
backend/
├── app/
│   ├── api/           # API route handlers
│   ├── core/          # Configuration and core utilities
│   ├── models/        # SQLAlchemy database models
│   ├── scanners/      # Vulnerability scanner modules
│   ├── services/      # Business logic and orchestration
│   └── main.py        # FastAPI application entry point
├── tests/             # Unit and integration tests
├── alembic/           # Database migrations
└── requirements.txt   # Python dependencies
```

## Development

```bash
# Run tests
pytest

# Format code
black app/

# Type checking
mypy app/

# Run linter
flake8 app/
```

## License

MIT
