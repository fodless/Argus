#!/bin/bash
# Development startup script for Argus backend

echo "Starting Argus Vulnerability Scanner Backend..."

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt

# Check if .env exists
if [ ! -f ".env" ]; then
    echo "Creating .env file from example..."
    cp .env.example .env
    echo "Please configure .env with your settings!"
fi

# Start development server
echo "Starting development server on http://localhost:8000"
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
