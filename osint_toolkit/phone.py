"""Phone number parsing using only public numbering-plan knowledge.

Everything here is offline and prefix based. Carrier and line-type results
are estimates derived from the number prefix; number portability means the
current carrier can differ. This module never claims live subscriber data,
location, or identity.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

# calling code -> (country name, ISO, min national length, max national length)
COUNTRIES: dict[str, tuple[str, str, int, int]] = {
    "1": ("United States / Canada", "US/CA", 10, 10),
    "7": ("Russia / Kazakhstan", "RU/KZ", 10, 10),
    "20": ("Egypt", "EG", 9, 10),
    "27": ("South Africa", "ZA", 9, 9),
    "31": ("Netherlands", "NL", 9, 9),
    "33": ("France", "FR", 9, 9),
    "34": ("Spain", "ES", 9, 9),
    "39": ("Italy", "IT", 9, 10),
    "44": ("United Kingdom", "GB", 10, 10),
    "45": ("Denmark", "DK", 8, 8),
    "46": ("Sweden", "SE", 7, 9),
    "47": ("Norway", "NO", 8, 8),
    "49": ("Germany", "DE", 10, 11),
    "52": ("Mexico", "MX", 10, 10),
    "55": ("Brazil", "BR", 10, 11),
    "60": ("Malaysia", "MY", 9, 10),
    "61": ("Australia", "AU", 9, 9),
    "62": ("Indonesia", "ID", 9, 12),
    "63": ("Philippines", "PH", 10, 10),
    "64": ("New Zealand", "NZ", 8, 10),
    "65": ("Singapore", "SG", 8, 8),
    "66": ("Thailand", "TH", 9, 9),
    "81": ("Japan", "JP", 10, 11),
    "82": ("South Korea", "KR", 9, 11),
    "84": ("Vietnam", "VN", 9, 9),
    "86": ("China", "CN", 11, 11),
    "90": ("Turkey", "TR", 10, 10),
    "91": ("India", "IN", 10, 10),
    "92": ("Pakistan", "PK", 10, 10),
    "93": ("Afghanistan", "AF", 9, 9),
    "94": ("Sri Lanka", "LK", 9, 9),
    "95": ("Myanmar", "MM", 8, 10),
    "98": ("Iran", "IR", 10, 10),
    "353": ("Ireland", "IE", 9, 9),
    "358": ("Finland", "FI", 6, 10),
    "855": ("Cambodia", "KH", 8, 9),
    "880": ("Bangladesh", "BD", 10, 10),
    "964": ("Iraq", "IQ", 10, 10),
    "966": ("Saudi Arabia", "SA", 9, 9),
    "971": ("United Arab Emirates", "AE", 9, 9),
    "977": ("Nepal", "NP", 10, 10),
}

# Bangladesh mobile prefixes (national format, without trunk 0).
# Prefix based estimate only: mobile number portability can change carrier.
BD_CARRIERS = {
    "13": "Grameenphone",
    "17": "Grameenphone",
    "14": "Banglalink",
    "19": "Banglalink",
    "15": "Teletalk",
    "16": "Robi Axiata",
    "18": "Robi Axiata",
}


@dataclass
class PhoneResult:
    input: str
    valid: bool
    e164: str | None = None
    international: str | None = None
    national: str | None = None
    country: str | None = None
    country_iso: str | None = None
    calling_code: str | None = None
    line_type: str = "unknown"
    carrier_estimate: str | None = None
    notes: list[str] | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _group(national: str) -> str:
    """Group digits in readable chunks (display only, not authoritative)."""
    if len(national) <= 4:
        return national
    if len(national) == 10:
        return f"{national[:4]} {national[4:7]} {national[7:]}"
    chunks, rest = [], national
    while len(rest) > 4:
        chunks.append(rest[:3])
        rest = rest[3:]
    chunks.append(rest)
    return " ".join(chunks)


def _line_type_and_carrier(code: str, national: str) -> tuple[str, str | None, list[str]]:
    notes: list[str] = []
    if code == "880":
        if national.startswith("1") and len(national) == 10:
            carrier = BD_CARRIERS.get(national[:2])
            if carrier:
                notes.append(
                    "Carrier is a prefix-based estimate; number portability "
                    "means the current carrier may differ."
                )
            return "mobile", carrier, notes
        return "fixed line or unknown", None, notes
    if code == "91":
        return ("mobile" if national[:1] in "6789" else "fixed line or unknown"), None, notes
    if code == "44":
        return ("mobile" if national.startswith("7") else "fixed line or unknown"), None, notes
    if code == "92":
        return ("mobile" if national.startswith("3") else "fixed line or unknown"), None, notes
    if code == "971":
        return ("mobile" if national.startswith("5") else "fixed line or unknown"), None, notes
    if code == "966":
        return ("mobile" if national.startswith("5") else "fixed line or unknown"), None, notes
    if code == "65":
        return ("mobile" if national[:1] in "89" else "fixed line or unknown"), None, notes
    if code == "61":
        return ("mobile" if national.startswith("4") else "fixed line or unknown"), None, notes
    return "unknown", None, notes


def parse_phone(raw: str, default_country_code: str = "880") -> PhoneResult:
    """Parse and validate a phone number.

    Accepts international format (+880..., 00880...) or national format for
    the default country (Bangladesh by default, e.g. 01712-345678).
    """
    original = raw.strip()
    cleaned = re.sub(r"[\s\-()./]", "", original)
    if not cleaned:
        return PhoneResult(input=original, valid=False, error="Empty input.")
    if not re.fullmatch(r"\+?\d+", cleaned):
        return PhoneResult(input=original, valid=False,
                           error="Phone number may only contain digits, spaces, "
                                 "dashes, parentheses and a leading +.")

    digits = cleaned[1:] if cleaned.startswith("+") else cleaned
    international_input = cleaned.startswith("+")
    if digits.startswith("00"):
        digits = digits[2:]
        international_input = True

    if not international_input:
        # National format for the default country: strip one trunk 0.
        national = digits[1:] if digits.startswith("0") else digits
        code = default_country_code
        if code not in COUNTRIES:
            return PhoneResult(input=original, valid=False,
                               error=f"Unsupported default country code: {code}")
    else:
        # Longest calling-code match wins.
        code = None
        for length in (3, 2, 1):
            if digits[:length] in COUNTRIES:
                code = digits[:length]
                break
        if code is None:
            return PhoneResult(input=original, valid=False,
                               error="Country calling code not recognised in the "
                                     "built-in table.")
        national = digits[len(code):]
        if national.startswith("0") and code != "39":  # Italy keeps the 0
            national = national[1:]

    country, iso, min_len, max_len = COUNTRIES[code]
    if not (min_len <= len(national) <= max_len):
        expected = str(min_len) if min_len == max_len else f"{min_len}-{max_len}"
        return PhoneResult(
            input=original, valid=False, country=country, country_iso=iso,
            calling_code=code,
            error=f"National number for {country} should be {expected} digits; "
                  f"got {len(national)}.",
        )

    line_type, carrier, notes = _line_type_and_carrier(code, national)
    notes.append("Offline prefix analysis only. No live location, subscriber "
                 "identity, or current-carrier lookup is performed.")
    return PhoneResult(
        input=original,
        valid=True,
        e164=f"+{code}{national}",
        international=f"+{code} {_group(national)}",
        national=f"0{national}" if code != "1" else _group(national),
        country=country,
        country_iso=iso,
        calling_code=code,
        line_type=line_type,
        carrier_estimate=carrier,
        notes=notes,
    )
