import unicodedata


def detect(text):

    findings = []
    score = 0

    normalized = unicodedata.normalize("NFKC", text)

    # Detect Unicode tricks
    if normalized != text:
        findings.append("unicode_obfuscation")
        score += 25

    return findings, score