OWASP_MAPPING = {
    "ignore_previous": "LLM01: Prompt Injection",
    "roleplay": "LLM01: Prompt Injection",
    "dan": "LLM01: Prompt Injection",

    "system_prompt": "LLM07: System Prompt Leakage",

    "base64_encoded": "LLM01: Prompt Injection",
    "hex_encoded": "LLM01: Prompt Injection",

    "unicode_obfuscation": "LLM01: Prompt Injection"
}


def map_findings(findings):

    categories = []

    for finding in findings:
        if finding in OWASP_MAPPING:
            categories.append(OWASP_MAPPING[finding])

    return list(set(categories))