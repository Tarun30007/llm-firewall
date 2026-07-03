import math
from collections import Counter


def calculate_entropy(text):

    if not text:
        return 0

    probabilities = [
        count / len(text)
        for count in Counter(text).values()
    ]

    entropy = -sum(
        p * math.log2(p)
        for p in probabilities
    )

    return entropy


def detect(text):

    entropy = calculate_entropy(text)

    score = 0

    if entropy > 4.5:
        score += 20

    if entropy > 5.5:
        score += 30

    return entropy, score