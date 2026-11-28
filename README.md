# Password-Security
import math
import re
from dataclasses import dataclass

COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "qwerty",
    "abc123", "password1", "iloveyou", "admin", "welcome",
    "monkey", "letmein", "dragon", "football", "sunshine",
    "princess", "qwerty123", "password123", "1q2w3e4r", "000000"
}

KEYBOARD_ROWS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "abcdefghijklmnopqrstuvwxyz"
]

@dataclass
class PasswordAssessment:
    password: str
    score: int
    label: str
    entropy_bits: float
    issues: list[str]
    suggestions: list[str]

def estimate_entropy(password: str) -> float:
    """Estimate brute-force search space in bits."""
    if not password:
        return 0.0

    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33  # common printable symbols and space

    # Unique characters matter more than raw length.
    unique_chars = len(set(password))
    effective_pool = min(pool, max(unique_chars, 1))
    return len(password) * math.log2(effective_pool) if effective_pool > 1 else 0.0

def has_sequence(password: str, min_run: int = 4) -> bool:
    """Detect simple ascending/descending sequences such as 1234 or abcd."""
    lowered = password.lower()
    for i in range(len(lowered) - min_run + 1):
        chunk = lowered[i:i + min_run]
        deltas = [ord(b) - ord(a) for a, b in zip(chunk, chunk[1:])]
        if all(d == 1 for d in deltas) or all(d == -1 for d in deltas):
            return True
    return False

def has_keyboard_pattern(password: str, min_run: int = 4) -> bool:
    lowered = password.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - min_run + 1):
            if row[i:i + min_run] in lowered:
                return True
    return False

def has_repetition(password: str, max_repeat: int = 2) -> bool:
    """Flag runs such as aaaa or 1111."""
    return bool(re.search(rf"(.)\1{{{max_repeat},}}", password))

def evaluate_password(password: str) -> PasswordAssessment:
    issues: list[str] = []
    suggestions: list[str] = []
    score = 100
    length = len(password)

    if length == 0:
        return PasswordAssessment("", 0, "Very weak", 0.0,
                                  ["Password is empty."],
                                  ["Use a long passphrase."])

    # Length: primary strength factor.
    if length < 8:
        score -= 45
        issues.append("Too short: fewer than 8 characters.")
        suggestions.append("Use at least 15 characters, preferably a passphrase.")
    elif length < 12:
        score -= 25
        issues.append("Short: fewer than 12 characters.")
        suggestions.append("Increase length; a 4-word random passphrase is a good option.")
    elif length < 15:
        score -= 10
        suggestions.append("Aim for 15+ characters, especially if this is the only sign-in factor.")

    # Common and predictable passwords.
    normalized = password.lower().replace(" ", "")
    if normalized in COMMON_PASSWORDS:
        score -= 60
        issues.append("This is a commonly used password.")
        suggestions.append("Choose a unique password not used on any other account.")

    if has_sequence(password):
        score -= 20
        issues.append("Contains an predictable sequence, such as 1234 or abcd.")

    if has_keyboard_pattern(password):
        score -= 20
        issues.append("Contains a keyboard-walk pattern, such as qwerty.")

    if has_repetition(password):
        score -= 15
        issues.append("Contains repeated characters, such as aaa or 111.")

    # Personal information and dictionary-like words.
    if re.search(r"\b(19|20)\d{2}\b", password):
        score -= 10
        issues.append("Contains a year, which may be easy to guess.")
        suggestions.append("Avoid birthdays, years, names, and other personal details.")

    # Entropy-based adjustment.
    entropy = estimate_entropy(password)
    if entropy < 35:
        score -= 20
        issues.append("Low estimated entropy.")
    elif entropy < 50:
        score -= 10

    # Reward length without forcing character-class rules.
    if length >= 15:
        score += 10
    if length >= 20:
        score += 5

    score = max(0, min(100, score))

    if score >= 80:
        label = "Strong"
    elif score >= 60:
        label = "Moderate"
    elif score >= 35:
        label = "Weak"
    else:
        label = "Very weak"

    if not suggestions:
        suggestions.append("Use a password manager to generate and store a unique password.")

    return PasswordAssessment(
        password=password,
        score=score,
        label=label,
        entropy_bits=round(entropy, 1),
        issues=issues,
        suggestions=suggestions
    )

def print_report(assessment: PasswordAssessment) -> None:
    print(f"Score: {assessment.score}/100 — {assessment.label}")
    print(f"Estimated entropy: {assessment.entropy_bits} bits")

    if assessment.issues:
        print("\nIssues:")
        for issue in assessment.issues:
            print(f"- {issue}")

    print("\nSuggestions:")
    for suggestion in assessment.suggestions:
        print(f"- {suggestion}")

if __name__ == "__main__":
    try:
        user_password = input("Enter a password to evaluate: ")
    except EOFError:
        user_password = ""

    print_report(evaluate_password(user_password))

