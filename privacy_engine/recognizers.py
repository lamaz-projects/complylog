"""Day 3 - Saudi-specific Presidio recognizers (custom regex)."""
from presidio_analyzer import Pattern, PatternRecognizer

# Saudi National ID / Iqama: 10 digits, first digit 1 (citizen) or 2 (resident)
SA_NATIONAL_ID = PatternRecognizer(
    supported_entity="SA_NATIONAL_ID",
    name="SaudiNationalIdRecognizer",
    patterns=[Pattern("sa_national_id", r"(?<!\d)(?<!bytes_out=)(?<!bytes_in=)(?<!bytes=)[12]\d{9}(?!\d)", 0.6)],
    context=["national_id", "iqama", "هوية"],
)

# Saudi mobile: +9665XXXXXXXX, 009665XXXXXXXX, 05XXXXXXXX (spaces allowed)
SA_PHONE = PatternRecognizer(
    supported_entity="SA_PHONE",
    name="SaudiPhoneRecognizer",
    patterns=[Pattern("sa_mobile", r"(?<![\d+])(?:\+966|00966|0)\s?5\d(?:\s?\d){7}(?!\d)", 0.7)],
    context=["phone", "mobile", "tel", "جوال"],
)

# Usernames inside common log formats: user=ahmed.alharbi
USERNAME = PatternRecognizer(
    supported_entity="USERNAME",
    name="LogUsernameRecognizer",
    patterns=[Pattern("user_kv", r"(?<=user=)[A-Za-z0-9._\-]+", 0.8)],
)

CUSTOM_RECOGNIZERS = [SA_NATIONAL_ID, SA_PHONE, USERNAME]
