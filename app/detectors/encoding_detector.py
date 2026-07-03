import re

BASE64_PATTERN = re.compile(
    r'^[A-Za-z0-9+/]+={0,2}$'
)


def detect(text):

    findings = []
    score = 0

    # Check for long Base64 strings
    if len(text) > 50 and BASE64_PATTERN.fullmatch(text.strip()):
        findings.append("base64_encoded")
        score += 30

    return findings, score