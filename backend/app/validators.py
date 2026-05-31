import re


PATTERNS = {
    "iban": re.compile(r"^TR\d{24}$"),
    "credit_card": re.compile(r"^(?:\d[ -]*?){13,19}$"),
    "email": re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"),
    "tc_kimlik_no": re.compile(r"^[1-9]\d{10}$"),
    "phone": re.compile(r"^(?:\+90|0)?5\d{9}$"),
}


def _only_digits(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


def _luhn_valid(card_number: str) -> bool:
    digits = _only_digits(card_number)
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, digit in enumerate(reverse_digits):
        n = int(digit)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _tc_kimlik_checksum_valid(tc_value: str) -> bool:
    if not PATTERNS["tc_kimlik_no"].match(tc_value):
        return False
    digits = [int(ch) for ch in tc_value]
    tenth = ((sum(digits[0:9:2]) * 7) - sum(digits[1:8:2])) % 10
    eleventh = (sum(digits[:10])) % 10
    return digits[9] == tenth and digits[10] == eleventh


def validate_sensitive_fields(data: dict[str, str]) -> dict[str, bool]:
    base = {key: bool(PATTERNS[key].match(data[key])) for key in PATTERNS}
    base["credit_card"] = base["credit_card"] and _luhn_valid(data["credit_card"])
    base["tc_kimlik_no"] = base["tc_kimlik_no"] and _tc_kimlik_checksum_valid(data["tc_kimlik_no"])
    return base
