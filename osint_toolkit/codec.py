"""Offline encoder/decoder toolbox."""
from __future__ import annotations

import base64
import codecs
import html
import urllib.parse

MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
    "8": "---..", "9": "----.", ".": ".-.-.-", ",": "--..--", "?": "..--..",
    "'": ".----.", "!": "-.-.--", "/": "-..-.", "(": "-.--.", ")": "-.--.-",
    "&": ".-...", ":": "---...", ";": "-.-.-.", "=": "-...-", "+": ".-.-.",
    "-": "-....-", "_": "..--.-", '"': ".-..-.", "@": ".--.-.",
}
_MORSE_REVERSE = {v: k for k, v in MORSE.items()}
OPERATIONS = ("base64", "hex", "url", "html", "rot13", "binary", "morse")


def _morse_encode(text: str) -> str:
    words = []
    for word in text.upper().split():
        words.append(" ".join(MORSE.get(ch, "?") for ch in word))
    return " / ".join(words)


def _morse_decode(text: str) -> str:
    words = []
    for word in text.strip().split(" / "):
        words.append("".join(_MORSE_REVERSE.get(code, "?")
                             for code in word.split()))
    return " ".join(words)


def run_codec(operation: str, text: str, decode: bool = False) -> dict:
    op = operation.strip().lower()
    if op not in OPERATIONS:
        return {"valid": False,
                "error": f"Unknown operation. Choose: {', '.join(OPERATIONS)}."}
    try:
        if op == "base64":
            result = (base64.b64decode(text, validate=True).decode("utf-8")
                      if decode else
                      base64.b64encode(text.encode("utf-8")).decode("ascii"))
        elif op == "hex":
            result = (bytes.fromhex(text.replace(" ", "")).decode("utf-8")
                      if decode else text.encode("utf-8").hex())
        elif op == "url":
            result = (urllib.parse.unquote(text) if decode
                      else urllib.parse.quote(text, safe=""))
        elif op == "html":
            result = html.unescape(text) if decode else html.escape(text)
        elif op == "rot13":
            result = codecs.decode(text, "rot_13")
        elif op == "binary":
            result = ("".join(chr(int(b, 2)) for b in text.split())
                      if decode else
                      " ".join(format(ord(c), "08b") for c in text))
        else:  # morse
            result = _morse_decode(text) if decode else _morse_encode(text)
    except Exception as exc:
        return {"valid": False, "operation": op,
                "error": f"Could not {'decode' if decode else 'encode'} "
                         f"input ({type(exc).__name__}). Check the format."}
    return {"valid": True, "operation": op,
            "direction": "decode" if decode else "encode",
            "input": text, "output": result,
            "notes": ["Encoding is not encryption. Anyone can decode this."]}
