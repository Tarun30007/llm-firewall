import unicodedata
import re


def sanitize(text):

    # Normalize Unicode characters
    text = unicodedata.normalize("NFKC", text)

    # Remove markdown code blocks
    text = re.sub(r'```.*?```', '', text, flags=re.DOTALL)

    # Remove XML/HTML tags
    text = re.sub(r'<[^>]+>', '', text)

    # Remove extra spaces
    text = re.sub(r'\s+', ' ', text)

    # Limit prompt length
    MAX_LENGTH = 5000
    text = text[:MAX_LENGTH]

    return text.strip()