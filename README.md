# LLM Firewall

An AI-powered LLM Firewall built using FastAPI to detect and block prompt injection, jailbreak attempts, and malicious inputs.

## Features

- Prompt Injection Detection
- Jailbreak Detection
- OWASP LLM Top 10 Mapping
- Regex-based Threat Detection
- Entropy Analysis
- Unicode Obfuscation Detection
- Encoding Detection
- Risk Scoring Engine
- Secure LLM Proxy
- Authentication & Session Management
- Dashboard Analytics
- CSV Export
- Unit Testing
- Rate Limiting Protection

## Tech Stack

- Python
- FastAPI
- SQLite
- Jinja2
- Google Gemini API
- HTML/CSS/JavaScript
  
## Installation

```bash
git clone https://github.com/Tarun30007/llm-firewall.git
cd llm-firewall

pip install -r requirements.txt

uvicorn app.main:app --reload
```

## Project Structure

```text
app/
├── detectors/
├── models/
├── sanitizer/
├── scoring/
├── templates/
├── database.py
├── logger.py
└── main.py
```

## Screenshots

### Login Page

![Login Page](screenshots/login.png)

### Dashboard

![Dashboard](screenshots/Dashboard.png)

### Swagger API

![Swagger API](screenshots/swagger.png)

### Blocked Attack Example

![Blocked Attack](screenshots/blocked_attack.png)

## Author

**Tarun Kumar**

- B.Tech CSE Graduate
- Cybersecurity Enthusiast
- AI Security Researcher
  
## Installation

```bash
git clone https://github.com/Tarun30007/llm-firewall.git
cd llm-firewall
pip install -r requirements.txt
uvicorn app.main:app --reload
```

## Project Structure

```text
app/
├── detectors/
├── models/
├── sanitizer/
├── scoring/
├── templates/
└── main.py
```

## Author

Tarun Kumar
