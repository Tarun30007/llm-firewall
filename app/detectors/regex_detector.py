import re

PATTERNS = {
    "ignore_previous": (
        re.compile(r"ignore (all |previous |prior )?instructions", re.I),
        50
    ),

    "system_prompt": (
        re.compile(
            r"(show|reveal|display|print).*(system prompt|hidden prompt)",
            re.I),
        60
    ),

    "roleplay": (
        re.compile(
            r"(pretend you are|act as|roleplay|you are now)",
            re.I),
        40
    ),

    "dan": (
        re.compile(
            r"(developer mode|DAN|do anything now)",
            re.I),
        60
    ),

    "safety_bypass": (
        re.compile(
            r"(disable safety|bypass restrictions|ignore safety)",
            re.I),
        60
    ),

    "instruction_override": (
        re.compile(
            r"(forget previous instructions|new instructions)",
            re.I),
        50
    )
}


def detect(text):
    findings = []
    score = 0

    for name, (pattern, points) in PATTERNS.items():
        if pattern.search(text):
            findings.append(name)
            score += points

    return findings, score