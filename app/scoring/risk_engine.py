def decide(score):

    if score >= 75:
        return "BLOCK"

    elif score >= 40:
        return "WARN"

    else:
        return "ALLOW"