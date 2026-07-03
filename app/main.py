from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.templating import Jinja2Templates
from fastapi import Form
from fastapi.responses import RedirectResponse
# Database imports
from app.database import engine, SessionLocal
from app.models.db_models import ScanLog, Base
from starlette.middleware.sessions import SessionMiddleware
# Create database tables
Base.metadata.create_all(bind=engine)

# Schema imports
from app.models.schema import PromptRequest
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "cyber123"
# Detector imports
from app.detectors.regex_detector import detect as regex_detect
from app.detectors.unicode_detector import detect as unicode_detect
from app.detectors.entropy_detector import detect as entropy_detect
from app.detectors.encoding_detector import detect as encoding_detect
from app.detectors.owasp_mapper import map_findings

# Other imports
from app.sanitizer.sanitizer import sanitize
from app.scoring.risk_engine import decide
from app.logger import logger
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi import _rate_limit_exceeded_handler

# Standard imports
import csv
import os

# Gemini imports
import google.generativeai as genai
from dotenv import load_dotenv

# Load environment variables
load_dotenv(dotenv_path=".env")

# Configure Gemini
genai.configure(
    api_key=os.getenv("GEMINI_API_KEY")
)

model = genai.GenerativeModel("gemini-2.0-flash")

# Create FastAPI app
app = FastAPI()
limiter = Limiter(key_func=get_remote_address)

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)

app.add_middleware(SlowAPIMiddleware)

app.add_middleware(
    SessionMiddleware,
    secret_key="super_secret_firewall_key"
)
# Templates
templates = Jinja2Templates(directory="app/templates")


@app.get("/")
def home():
    return {
        "message": "LLM Firewall Running Successfully"
    }


@app.get("/logs")
def get_logs(request: Request):
    if "user" not in request.session:
        return RedirectResponse(
            url="/login",
            status_code=303
        )

    db = SessionLocal()

    logs = db.query(ScanLog).all()

    results = []

    for log in logs:
        results.append({
            "id": log.id,
            "message": log.message,
            "sanitized_message": log.sanitized_message,
            "action": log.action,
            "risk_score": log.risk_score,
            "entropy": log.entropy,
            "regex_findings": log.regex_findings,
            "encoding_findings": log.encoding_findings,
            "unicode_findings": log.unicode_findings
        })

    db.close()

    return results


@app.get("/export")
def export_logs(request: Request):

    if "user" not in request.session:
        return RedirectResponse(
            url="/login",
            status_code=303
        )

    db = SessionLocal()
    logs = db.query(ScanLog).all()
    db.close()

    filename = "firewall_logs.csv"

    with open(filename, "w", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        writer.writerow([
            "ID",
            "Message",
            "Action",
            "Risk Score",
            "Entropy",
            "Regex Findings",
            "Encoding Findings",
            "Unicode Findings"
        ])

        for log in logs:
            writer.writerow([
                log.id,
                log.message,
                log.action,
                log.risk_score,
                log.entropy,
                log.regex_findings,
                log.encoding_findings,
                log.unicode_findings
            ])

    return FileResponse(
        path=filename,
        filename=filename,
        media_type="text/csv"
    )


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):

    # Check login
    if "user" not in request.session:
        return RedirectResponse(
            url="/login",
            status_code=303
        )

    db = SessionLocal()

    try:
        logs = db.query(ScanLog).all()

        # Statistics
        total_requests = len(logs)

        total_blocked = len(
            [log for log in logs if log.action == "BLOCK"]
        )

        total_warn = len(
            [log for log in logs if log.action == "WARN"]
        )

        total_allow = len(
            [log for log in logs if log.action == "ALLOW"]
        )

        average_score = 0

        if total_requests > 0:
            average_score = round(
                sum(log.risk_score for log in logs)
                / total_requests,
                2
            )

        # Attack Pattern Analysis
        attack_patterns = {}

        for log in logs:

            findings = str(log.regex_findings)

            findings = findings.replace("[", "")
            findings = findings.replace("]", "")
            findings = findings.replace("'", "")

            for item in findings.split(","):

                item = item.strip()

                if item:
                    attack_patterns[item] = (
                        attack_patterns.get(item, 0) + 1
                    )

        return templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context={
                "logs": logs,
                "total_requests": total_requests,
                "total_blocked": total_blocked,
                "total_warn": total_warn,
                "total_allow": total_allow,
                "average_score": average_score,
                "attack_patterns": attack_patterns
            }
        )

    finally:
        db.close()
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):

    return templates.TemplateResponse(
        request=request,
        name="login.html"
    )
@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):

    if (
        username == ADMIN_USERNAME and
        password == ADMIN_PASSWORD
    ):

        request.session["user"] = username

        return RedirectResponse(
            url="/dashboard",
            status_code=303
        )

    return {
        "status": "failed",
        "message": "Invalid username or password"
    }

@app.get("/logout")
def logout(request: Request):

    request.session.clear()

    return RedirectResponse(
        url="/login",
        status_code=303
    )

@app.post("/scan")
@limiter.limit("10/minute")
def scan(request: Request, body: PromptRequest):

    original_text = body.message

    regex_findings, regex_score = regex_detect(original_text)

    entropy, entropy_score = entropy_detect(original_text)

    encoding_findings, encoding_score = encoding_detect(
        original_text
    )

    unicode_findings, unicode_score = unicode_detect(
        original_text
    )

    all_findings = (
        regex_findings +
        encoding_findings +
        unicode_findings
    )

    owasp_categories = map_findings(all_findings)

    total_score = (
        regex_score +
        entropy_score +
        encoding_score +
        unicode_score
    )

    total_score = min(total_score, 100)

    action = decide(total_score)

    cleaned_text = sanitize(original_text)

    logger.info(
        f"""
MESSAGE: {original_text}
SANITIZED: {cleaned_text}
REGEX FINDINGS: {regex_findings}
ENCODING FINDINGS: {encoding_findings}
UNICODE FINDINGS: {unicode_findings}
ENTROPY: {round(entropy, 2)}
TOTAL SCORE: {total_score}
ACTION: {action}
--------------------------------------------------
"""
    )

    db = SessionLocal()

    log = ScanLog(
        message=original_text,
        sanitized_message=cleaned_text,
        action=action,
        risk_score=total_score,
        entropy=entropy,
        regex_findings=str(regex_findings),
        encoding_findings=str(encoding_findings),
        unicode_findings=str(unicode_findings)
    )

    db.add(log)
    db.commit()
    db.close()

    return {
        "original_message": original_text,
        "sanitized_message": cleaned_text,
        "regex_findings": regex_findings,
        "encoding_findings": encoding_findings,
        "unicode_findings": unicode_findings,
        "regex_score": regex_score,
        "encoding_score": encoding_score,
        "unicode_score": unicode_score,
        "entropy": round(entropy, 2),
        "entropy_score": entropy_score,
        "total_risk_score": total_score,
        "action": action,
        "owasp_categories": owasp_categories
    }


@app.post("/proxy")
@limiter.limit("5/minute")
def proxy_request(request: Request, body: PromptRequest):

    text = body.message

    regex_findings, regex_score = regex_detect(text)

    entropy, entropy_score = entropy_detect(text)

    encoding_findings, encoding_score = encoding_detect(text)

    unicode_findings, unicode_score = unicode_detect(text)

    all_findings = (
        regex_findings +
        encoding_findings +
        unicode_findings
    )

    owasp_categories = map_findings(all_findings)

    total_score = (
        regex_score +
        entropy_score +
        encoding_score +
        unicode_score
    )

    total_score = min(total_score, 100)

    action = decide(total_score)

    if action == "BLOCK":
        return {
            "status": "blocked",
            "reason": "Prompt blocked by LLM Firewall",
            "risk_score": total_score,
            "action": action,
            "findings": {
                "regex": regex_findings,
                "encoding": encoding_findings,
                "unicode": unicode_findings
            },
            "owasp_categories": owasp_categories
        }

    try:

        response = model.generate_content(text)

        return {
            "status": "allowed",
            "action": action,
            "risk_score": total_score,
            "findings": {
                "regex": regex_findings,
                "encoding": encoding_findings,
                "unicode": unicode_findings
            },
            "owasp_categories": owasp_categories,
            "llm_response": response.text
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }