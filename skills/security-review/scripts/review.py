"""Bookkeeping for a source security review: measure, blind, check, report.

Reviewers judge code and write small JSON records. This tool measures the target,
builds the blinded question for the challenger, derives every status from the
records, and renders Markdown, JSON and SARIF. It runs offline and never executes
project code. It prints source text, masked, only in cite, show and diff. There
every character that a screen could hide or misplace is written out as <U+202E>.
measure and start count files and lines and search for nothing; leads does the
pattern search. The only program it starts is git, and git never reads the
settings of the repository under review.
"""
import argparse
import atexit
import bisect
import hashlib
import html
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse  # takes addresses apart, opens no connection
from decimal import ROUND_CEILING, ROUND_HALF_UP, Decimal, getcontext
from pathlib import Path

SCHEMA = "agenttask-security-review/1"
INCOMPLETE_RULE = "REVIEW-INCOMPLETE"
WITHHELD_RULE = "REVIEW-WITHHELD"
LEVELS = ("none", "low", "medium", "high", "critical")
EXIT_CODES = {"pass": 0, "nothing_in_scope": 0, "block": 1, "incomplete": 2, "nothing_readable": 2}
UNFINISHED = ("incomplete", "nothing_readable")  # never green, and without a completion marker
FAMILIES = ("injection", "authentication", "access_control", "ssrf", "file_handling",
            "deserialization", "crypto", "secrets", "input_validation", "browser",
            "concurrency", "dependencies", "logging", "configuration")
# What each effort level makes mandatory. Effort buys more passes, never less care per pass.
EFFORT = {"quick": {"passes": 1, "votes": 1, "surface": False, "hardening": False, "slice": 8000},
          "standard": {"passes": 1, "votes": 1, "surface": True, "hardening": False, "slice": 4000},
          "deep": {"passes": 2, "votes": 2, "surface": True, "hardening": True, "slice": 2500}}
METHODS = {"separate_reviewer": "separate reviewer", "person": "person",
           "second_pass": "second pass by the same assistant"}
ATTACKERS = {"anonymous": "N", "user": "L", "privileged": "H", "local": None, "supply_chain": None}
SURFACE_KINDS = ("entry_point", "trust_boundary", "data_store", "authentication", "secret_handling",
                 "dependency", "configuration")
EXPOSURES = ("anonymous", "authenticated", "privileged", "internal", "local", "unknown")
PRIVATE_CWES = {"CWE-256", "CWE-259", "CWE-260", "CWE-321", "CWE-798"}
CWE_NAMES = {
    20: "Improper input validation", 22: "Path traversal", 59: "Link following",
    78: "OS command injection", 79: "Cross-site scripting", 88: "Argument injection",
    89: "SQL injection", 90: "LDAP injection", 94: "Code injection", 113: "HTTP header injection",
    116: "Improper output encoding", 117: "Log injection", 125: "Out-of-bounds read",
    190: "Integer overflow", 200: "Exposure of sensitive information",
    209: "Sensitive information in error message", 250: "Unnecessary privileges",
    256: "Plaintext storage of a password", 259: "Hard-coded password", 260: "Password in configuration file",
    269: "Improper privilege management", 276: "Incorrect default permissions", 284: "Improper access control",
    285: "Improper authorization", 287: "Improper authentication", 294: "Authentication bypass by replay",
    295: "Improper certificate validation", 306: "Missing authentication for critical function",
    307: "Unrestricted authentication attempts", 312: "Cleartext storage of sensitive information",
    319: "Cleartext transmission", 321: "Hard-coded cryptographic key", 326: "Inadequate encryption strength",
    327: "Broken or risky algorithm", 328: "Weak hash", 329: "Predictable initialization vector",
    330: "Insufficiently random values", 338: "Weak pseudo-random generator",
    345: "Insufficient verification of data authenticity", 347: "Improper signature verification",
    352: "Cross-site request forgery", 353: "Missing integrity check", 362: "Race condition",
    367: "Time-of-check time-of-use race", 377: "Insecure temporary file", 384: "Session fixation",
    400: "Uncontrolled resource consumption", 409: "Decompression bomb", 416: "Use after free",
    434: "Unrestricted file upload", 444: "HTTP request smuggling", 489: "Active debug code",
    494: "Download without integrity check", 502: "Deserialization of untrusted data",
    522: "Insufficiently protected credentials", 532: "Sensitive information in log",
    601: "Open redirect", 611: "XML external entity", 613: "Insufficient session expiration",
    614: "Cookie without Secure", 620: "Unverified password change", 639: "Authorization bypass by user-controlled key",
    640: "Weak password recovery", 668: "Exposure of resource to wrong sphere", 693: "Protection mechanism failure",
    732: "Incorrect permission assignment", 755: "Improper handling of exceptional conditions",
    770: "Allocation without limits", 778: "Insufficient logging", 787: "Out-of-bounds write",
    798: "Hard-coded credentials", 829: "Inclusion from untrusted sphere", 840: "Business logic error",
    841: "Improper workflow enforcement", 862: "Missing authorization", 863: "Incorrect authorization",
    915: "Mass assignment", 916: "Weak password hash", 918: "Server-side request forgery",
    942: "Permissive cross-domain policy", 943: "Query logic injection",
    1004: "Cookie without HttpOnly", 1021: "Clickjacking", 1104: "Unmaintained component",
    1188: "Insecure default", 1236: "Formula injection in a spreadsheet file", 1321: "Prototype pollution", 1333: "Inefficient regular expression",
    1336: "Template injection", 1357: "Insufficiently trustworthy component", 1395: "Vulnerable dependency",
}


class Invalid(ValueError):
    """An expected failure with a message that is safe to show."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


# --------------------------------------------------------------------------- masking

SHAPES = [re.compile(p) for p in (
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", r"\bgh[pousr]_[A-Za-z0-9]{20,}", r"\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"\bsk[-_](?:live|test|ant|proj)?[-_]?[A-Za-z0-9_-]{20,}", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}",
    r"\bAIza[0-9A-Za-z_-]{35}", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[^`]*")]
URL_LOGIN = re.compile(r"(://[^\s/:@'\"]*:)([^\s/@'\"]{3,})(@)")
ASSIGNED = re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api_?key|private_?key|access_?key)\w*[\"']?"
                      r"\s*(?::|=>?)\s*[\"'])([^\"'\s]{6,})([\"'])")
# Only for the script's own messages and the records, never for reviewed source. The user name must be plain text, and
# the folder must start the path: app/home/views/a.js is a name inside a repository.
HOME = re.compile(r"(?:(?<![\w.\-)\]}])/(?:Users|home)/[\w.\-]+|\b[A-Za-z]:\\Users\\[\w.\-]+)(?=[/\\])")
# Without quotes, the value of a setting. Only outside program files, where an unquoted right side is an expression.
SETTING = r"(?<![\w.\-])[\w.\-]*(?:password|passwd|passphrase|pwd|secret|token|(?:api|private|access|secret)[_\-]?key)"
PLAIN_VALUE = r"([^\s\"'`$<{(\[&*|>!%,;][^\s\"'`]{5,})"
UNQUOTED = re.compile(r"(?i)" + SETTING + r"\s*(?:[:?+]?=(?![=>~])|:(?![=:/]))\s*" + PLAIN_VALUE)
UNQUOTED_ENV = re.compile(r"(?i)\b(?:ENV|ARG)\s+" + SETTING + r"\s+" + PLAIN_VALUE)
NOT_A_VALUE = re.compile(r"(?i)(?:string|boolean|integer|number|object|required|optional|disabled|enabled)[,;]?|~?\.{0,2}(?:/[\w.\-]+){2,}/?")
PROGRAM = re.compile(r"(?i)\.(?:pyi?|[cm]?[jt]sx?|vue|svelte|java|kts?|scala|groovy|go|rb|erb|rake|php|cs|fs|vb|[ch]|cc|cpp|hpp|mm?|swift|rs|dart|lua|p[lm]|r|jl"
                     r"|exs?|erl|hs|clj|sol|sql|tf|hcl|nix|gradle|graphql|proto|prisma|s?css|less|html?|svg|mdx?|rst|adoc)$")
# Names of algorithms, encodings and methods. They are never the secret on a credential line.
PUBLIC_WORD = re.compile(r"(?i)md[245]|sha-?(?:1|2|3|224|256|384|512)(?:[-_/](?:224|256|384|512))?|hmac(?:[-_]?sha-?\d{1,3})?|[hrep]s(?:256|384|512)|eddsa|ed25519"
                         r"|(?:aes|des|3des|rsa|rc4)(?:-?\d{3,4})?(?:[-/](?:ecb|cbc|gcm|ctr|oaep))?|pbkdf2(?:_hmac)?|bcrypt|scrypt|argon2(?:id?|d)?|blake2[bs]"
                         r"|utf-?8|ascii|latin-?1|base64|post|patch|delete|options")
PLACEHOLDER = re.compile(r"(?i)^(?:<.*>|\$\{?.*|\{\{.*|%\(.*|x{3,}|\*{3,}|\.{3}|change-?me.*|your[-_].*|example.*|\[masked\])$")


def line_secrets(text):
    """Values on a cited credential line, so they can be removed from everything rendered."""
    values = set()
    for match in re.finditer(r"([\"'`])([^\"'`]{4,}?)\1", text):
        if not re.match(r"\s*(?::|=>|\])", text[match.end():]):
            if not re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", match[2]):  # an environment variable name
                values.add(match[2])
    bare = re.search(r"[:=]\s*([^\s\"'`,;(){}\[\]]{6,})\s*$", text)
    if bare:
        values.add(bare[1])
    values |= {m[2] for m in URL_LOGIN.finditer(text)}
    return {v for v in values if not PLACEHOLDER.match(v) and not PUBLIC_WORD.fullmatch(v)}


SHELL = re.compile(r"(?i)\.(?:sh|bash|zsh|ksh|dash)$")
RULE_NAME = re.compile(r"(?:Re|(?i:_re|reg_?exp?|pattern|rule|policy))[\"']?\s*[:=]")  # PASSWORD_RE holds a rule, not a password
RULE = re.compile(r"\(\?|\[[^\]]+\]|\\[dwsDWS]|\{\d+,?\d*\}")


def is_shell(name, rows):
    return bool(SHELL.search(name) or rows and re.match(r"#!.*\b(?:ba|z|k|da)?sh\b", rows[0]))


def unquoted(name, row, shell=False):
    """Where a settings file gives a credential name a value without quotes, as (from, to). In a shell file the value ends
    where the shell ends the command, so that what follows stays readable."""
    if PROGRAM.search(name):
        return []
    spans = []
    for m in (m for p in (UNQUOTED, UNQUOTED_ENV) for m in p.finditer(row)):
        value = m[1]
        if shell and row[:m.start(1)].count('"') % 2 == row[:m.start(1)].count("'") % 2 == 0:
            value = re.match(r"(?:\\.|[^\\;|&])*", value)[0]
        if len(value) > 5 and not PLACEHOLDER.match(value) and not NOT_A_VALUE.fullmatch(value) and not (RULE_NAME.search(m[0]) and RULE.search(value)):
            spans.append((m.start(1), m.start(1) + len(value.rstrip(";,)]}|&\\"))))
    return spans


# --------------------------------------------------------------------------- faithful printing

# What may be printed as it is, is decided by what is allowed. In a word with a plain Latin letter only these stay: ASCII,
# and a Latin letter with its accent in one character. All else there is written out: letters and digits of another
# script, combining marks, and every character that NFKC changes. Anywhere, what Python calls unprintable is written out
# (controls, format and direction characters, odd blanks, separators, unassigned characters, bytes that are not UTF-8),
# and so is what NFKC turns into a plain letter. The two lists below only add to that. A word wholly in another script
# is written out when each of its letters looks like a Latin one, see LOOKS. Chinese, Japanese and Korean signs cannot
# be taken for Latin letters, so they stay beside Latin words, apart from the strokes in STROKES.
LATIN = set("\u00c6\u00d0\u00d8\u00de\u00df\u00e6\u00f0\u00f8\u00fe\u0110\u0111\u0126\u0127\u0131\u0141\u0142\u014a\u014b\u0152\u0153\u0166\u0167\u1e9e")  # letters of European alphabets that have no accent to split off
HIDES = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U00016fe4\U000e0100-\U000e01ef"  # drawn as nothing
                   "\u0334-\u0338\u0488\u0489\u20d0-\u20f0]")  # drawn over other characters
SIGNS = re.compile("[\u01c3\u05c3\u2044\u2215\u2236\ua789\u2160-\u2188\U0001d400-\U0001d7ff]")  # drawn like ! : / or like plain letters
CONTROL = re.compile("[\x00-\x08\x0a-\x1f\x7f]")
UNUSUAL = re.compile(r"[^ -~\t]|<(?:U\+[0-9A-F]{4,6}|0x[0-9A-F]{2})>|\[masked\]")
LOOKALIKE = re.compile(r"<(?=(?:U\+[0-9A-F]{4,6}|0x[0-9A-F]{2})>)|\[(?=masked\])")
WRITTEN = re.compile(r"<(?:U\+([0-9A-F]{4,6})|0x([0-9A-F]{2}))>")
# Letters of other scripts by the ASCII letter or digit that they look like, as code points: Cyrillic, Greek, Armenian,
# Coptic, Cherokee, Lisu, Canadian syllabics, runes and single round letters. Unusual Latin letters need no entry.
LOOKS = {chr(int(point, 16)): plain for plain, points in {
    "a": "430 3B1", "b": "1472", "c": "441 3F2 2CA5", "d": "501 146F 13E7", "e": "435 4BD", "g": "581", "h": "4BB 570 13C2", "i": "456 3B9 13A5",
    "j": "458 3F3 575", "k": "43A 3BA", "l": "4CF", "n": "578 57C", "o": "43E 3BF 585 2C9F 101D D20 B20 10FF", "p": "440 3C1 2CA3", "q": "51B 566",
    "r": "433", "s": "455", "u": "3C5 57D", "v": "475 3BD", "w": "51D 561", "x": "445 3C7 2CAD 1541", "y": "443 3B3 4AF 4B1 13A9",
    "A": "410 391 13AA A4EE 15C5", "B": "412 392 13F4 A4D0 15F7 2C82", "C": "421 3F9 13DF A4DA 2CA4", "D": "500 13A0 A4D3 15DE 15EA", "E": "415 395 13AC A4F0",
    "F": "A4DD 15B4", "G": "50C 13C0 13F3 A4D6", "H": "41D 397 13BB A4E7 157C 2C8E", "I": "406 4C0 399 A4F2 2C92", "J": "408 37F 13AB A4D9 148D",
    "K": "41A 39A 13E6 A4D7 16D5 2C94", "L": "13DE A4E1 14AA 53C", "M": "41C 39C 13B7 A4DF 15F0 16D6 2C98", "N": "39D A4E0 2C9A", "O": "41E 39F 555 A4F3 12D0 2C9E",
    "P": "420 3A1 13E2 A4D1 146D 2CA2", "Q": "51A", "R": "13A1 13D2 A4E3 1587", "S": "405 54F 13D5 13DA A4E2", "T": "422 3A4 13A2 A4D4 2CA6", "U": "54D A4F4 144C",
    "V": "474 13D9 A4E6 142F", "W": "51C 13B3 13D4 A4EA", "X": "425 3A7 A4EB 16B7 2CAC", "Y": "423 4AE 3A5 13BD A4EC 2CA8", "Z": "396 13C3 A4DC 2C8C",
    "h ": "4BA", "b ": "42C 13CF", "3": "417 4E0", "4": "13CE", "6": "13EE"}.items() for point in points.split()}
EAST = "\u3005\u3041-\u3096\u30a1-\u30fa\u30fc\u3105-\u312f\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7a3\U00020000-\U000323af"  # Chinese, Japanese and Korean
STROKES = re.compile("[\u4e00\u4e28\u4e3f\u4e36\u4e85\u4e40\u4e41\u3007\u53e3\u56d7\u5de5\u4e8c\u4e09\u5341\u4e04\u4e05\u4e2b\u4e42\u51f5\u531a\u535c"
                     "\u30a8\u30ed\u30cb\u30ce\u30c8\u30fc\u30e1\u30bd\u30f3]+")  # drawn like a dash, a bar, I, O, T and so on
EASTERN, BESIDE = re.compile("[%s]+" % EAST), re.compile("[A-Za-z_][%s]|[%s][A-Za-z_]" % (EAST, EAST))
MARKS = set("\u00b2\u00b3\u00b9\u2116\u2122\u2103\u2109\u2120")  # raised digits, number, trade mark, degree and service signs: no part of a name in any language
UNIT = re.compile("[\u00b5\u03bc](?:[smgAVlLFWHNMTJ]|sec|mol)?")


def written(char):
    number = ord(char)
    return "<0x%02X>" % (number - 0xDC00) if 0xDC80 <= number <= 0xDCFF else "<U+%04X>" % number


TRAITS = {}


def traits(char):
    if char not in TRAITS:
        TRAITS[char] = _traits(char)
    return TRAITS[char]


def _traits(char):
    """Of a character beyond ASCII: whether it can be part of a word, whether it is an ordinary Latin letter, and why it
    is written out wherever it stands: "control", "mixed" or None."""
    if char in MARKS:
        return False, False, None
    folded, split = unicodedata.normalize("NFKC", char), unicodedata.normalize("NFD", char)
    word = char not in "\u200c\u200d" and (char.isalnum() or ("a" + char).isidentifier() or unicodedata.category(char)[0] == "M")  # newer versions of Python take joiners for part of a name
    latin = folded == char and (char in LATIN or len(split) > 1 and split[0].isascii() and split[0].isalpha())
    taken = folded != char and (re.search("[A-Za-z]", folded) or len(folded) == 1 and folded.isascii() and not "\uff01" <= char <= "\uff5e")
    return word, latin, "control" if not char.isprintable() or HIDES.match(char) else "mixed" if SIGNS.match(char) or taken else None


def is_joiner(text, n):
    """A joiner between letters of another script, or a sign that belongs to an emoji. Persian and emoji need them."""
    def letter(i):
        return 0 <= i < len(text) and unicodedata.category(text[i])[0] in "LM" and not HIDES.match(text[i])

    def foreign(i):
        return letter(i) and not text[i].isascii() and not traits(text[i])[1]

    def symbol(i):
        return 0 <= i < len(text) and not text[i].isascii() and text[i].isprintable() and not HIDES.match(text[i]) and unicodedata.category(text[i])[0] in "SP"

    char = text[n]
    if char in "\u200c\u200d":
        after_symbol = symbol(n - 1) or n > 1 and text[n - 1] == "\ufe0f" and symbol(n - 2)
        return letter(n - 1) and letter(n + 1) and (foreign(n - 1) or foreign(n + 1)) or char == "\u200d" and after_symbol and symbol(n + 1)
    if char in "\ufe0e\ufe0f":
        return symbol(n - 1) or n > 0 and text[n - 1] in "0123456789#*" and text[n + 1:n + 2] == "\u20e3"
    return char == "\u20e3" and text[:n].rstrip("\ufe0f")[-1:] in tuple("0123456789#*") and n - len(text[:n].rstrip("\ufe0f")) < 2


def looks_latin(char):
    """Whether a letter beyond ASCII looks like a Latin letter or a digit, with or without an accent."""
    return unicodedata.normalize("NFD", char)[0] in LOOKS or unicodedata.name(char, "").startswith("LATIN ")


DIRECTIVE = re.compile(r"\s*#\s*(?:define|undef|if|ifdef|ifndef|elif|else|endif|include|import|pragma|error|warning|line|using|region)\b")
COMMENT = re.compile(r"#+(?=[\s!]|[^\x00-\x7f])|//+|/\*+|<!--|\*(?=\s)")  # not "-- ": SQL starts a comment with it, but in a shell command arguments follow
QUOTED = {q: re.compile(r"(?:\\.|[^\\%s])*%s" % (q, q)) for q in "\"'`"}
CLOSERS = {"/*": "*/", "<!--": "-->"}
CODE_SIGN = re.compile(r"[=;{}]|\w\(")
PATTERN = re.compile(r"/(?![*/])(?:\\.|\[(?:\\.|[^\]\\]){0,200}\]|[^/\\\[]){1,200}/")
ESCAPED = re.compile(r"\\(?:(u[0-9A-Fa-f]{4}|u\{[0-9A-Fa-f]{1,6}\}|U[0-9A-Fa-f]{8}|x[0-9A-Fa-f]{2}|[nrt])|.)", re.S)


OPENS = re.compile(r"\\\(|\\.|[$#]\{|\$\(", re.S)  # code in a quoted text: ${ }, #{ }, $( ) and \( )


def quoted_parts(text, a, b):
    """A quoted text without the code that stands in it, see OPENS. Quoted texts inside that code are parts of their own."""
    parts, at, open_ended = [], a, set()
    while at <= b:
        start = next((m for m in OPENS.finditer(text, at, b) if m[0][-1] in "{(" and m[0] != "\\{"), None)
        parts.append((at, start.start() if start else b, "quote", (a, b)))
        if not start:
            break
        n, depth, up, down = start.end(), 1, start[0][-1], ")" if start[0][-1] == "(" else "}"
        while n < b and depth:
            inner = QUOTED[text[n]].match(text, n + 1, b) if text[n] in QUOTED and text[n] not in open_ended else None
            if text[n] in QUOTED and not inner:
                open_ended.add(text[n])
            depth += (text[n] == up) - (text[n] == down)
            n = inner.end() if inner else n + 1
        x = start.end()
        parts += [(c + x, d + x, kind, (p + x, q + x)) for c, d, kind, (p, q) in prose_parts(text[x:n if depth else n - 1])]
        at = n
        if depth:
            break
    return parts


def prose_parts(text):
    """The comments and quoted texts of one line, as (from, to, kind, the whole text it belongs to). It is a guess,
    because the language is not known."""
    parts, n, open_ended, first = [], 0, set(), len(text) - len(text.lstrip())
    last_sign = max((m.start() for m in CODE_SIGN.finditer(text)), default=-1) if "#" in text else -1
    while n < len(text):
        if text[n] == "/" and (text[n + 1:n + 2] in tuple(QUOTED) and text[n + 2:n + 3] == "/" or text[max(0, n - 20):n].rstrip()[-1:] in tuple("(,=:[!&|?{};~+")):
            pattern = PATTERN.match(text, n)
            if pattern and re.search("[\"'`]", pattern[0]):
                n = pattern.end()  # a quote in a pattern such as /"/ opens no text
                continue
        quoted = QUOTED[text[n]].match(text, n + 1) if text[n] in QUOTED and text[n] not in open_ended else None
        if text[n] in QUOTED and not quoted:
            open_ended.add(text[n])  # it has no partner in this line, so no later one is looked for either
        mark = COMMENT.match(text, n) if n <= first or text[n - 1] in " \t;{})" else None
        if mark and (mark[0][0] == "#" and DIRECTIVE.match(text) or mark[0] == "*" and n > first or
                     mark[0] == "#" and text[n + 1:n + 2].isalpha() and last_sign > n):  # a private name in JavaScript
            mark = None
        if quoted:
            parts += quoted_parts(text, n + 1, quoted.end() - 1) if text[n] != "'" and OPENS.search(quoted[0]) else [(n + 1, quoted.end() - 1, "quote", (n + 1, quoted.end() - 1))]
            n = quoted.end()
        elif mark:
            closer = CLOSERS.get(mark[0][:2] if mark[0][0] == "/" else mark[0])
            end = text.find(closer, mark.end()) if closer else -1
            end = len(text) if end < 0 else end
            parts.append((mark.end(), end, mark[0][0], (mark.end(), end)))
            n = max(end, mark.end())
        else:
            n += 2 if text[n] == "\\" else 1
    return parts


def part_of(parts, start, end):
    """The comment or quoted text that holds this place, or None."""
    at = bisect.bisect_right(parts, (start, float("inf"))) - 1
    return parts[at] if at >= 0 and end <= parts[at][1] else None


def after_escapes(text, parts):
    """Where a letter follows an escape such as \\n or \\u200c in a quoted text. The n is not part of that word."""
    return {m.end() for a, b, kind, _ in parts if kind == "quote" and "\\" in text[a:b] for m in ESCAPED.finditer(text, a, b) if m[1]}


def script(word):
    return unicodedata.name(word[0], "").split(" ")[0]


NEAR = 300  # how many characters on each side count as the same sentence


def in_prose(text, start, end, parts, escapes=()):
    """Whether a word that could pass for a Latin one is an ordinary word of a sentence in its own script, such as the
    Russian for "and". It has to stand free, in a comment, a quoted text or a line without any code, and beside a word
    that cannot be taken for a Latin one."""
    before, after = text[max(0, start - 4):start], text[end:end + 9]
    part = part_of(parts, start, end)
    if part and part[2] == "quote" and re.match(r"\\[nrt]", after):
        after = ""
    if start not in escapes and not re.search(r"(?:^|[\s\"'`\u00ab(]|(?<![\w.])\w\.|[^\W\da-zA-Z_]-)$", before) or not re.match(r"$|[\s,;!?\"'`\u00bb)]|[.:\u2026]+(?:$|[\s\"'`\u00bb)])|-[^\W\da-zA-Z_]", after):
        return False
    own = script(text[start:end])

    def plainly_foreign(word):
        return len(word) > 1 and script(word) == own and not re.search("[A-Za-z]", word) and not all(looks_latin(c) for c in word if c.isalpha())

    left, right = max(part[3][0] if part else 0, start - NEAR), min(part[3][1] if part else len(text), end + NEAR)
    if part and part[2] in ("#", "quote"):
        return any(plainly_foreign(w) for w in re.findall(r"[^\W\d_]+", text[left:right]))
    if not part and (DIRECTIVE.match(text) or end - start > 2 and re.search(r"[!-/:-@\[-`{-~]", re.sub(r"[,.!?-]", "", text[left:right]))):
        return False
    # Behind // or * the text could be an expression, so only words with nothing but blanks between them count.
    earlier = re.split(r"[^\w\s]|\d|_", text[left:start])[-1].split()
    near, at = earlier + [text[start:end]] + re.split(r"[^\w\s]|\d|_", text[end:right])[0].split(), len(earlier)
    first, last = at, at
    while first and script(near[first - 1]) == own:
        first -= 1
    while last + 1 < len(near) and script(near[last + 1]) == own:
        last += 1
    return sum(plainly_foreign(w) for w in near[first:last + 1]) >= (1 if part or end - start < 3 else 2)


def odd_characters(text, literal=True):
    """What has to be written out, as {position: kind}. control: something a screen does not show, or shows elsewhere.
    mixed: something that can be taken for another letter or sign, or for a mark of this script. joiner: harmless, but
    a screen does not show it."""
    if not UNUSUAL.search(text):
        return {}
    found, parts = {m.start(): "mixed" for m in LOOKALIKE.finditer(text)} if literal else {}, prose_parts(text)
    found.update((m.start(), "control") for m in CONTROL.finditer(text))
    if text.isascii():
        return found
    facts, start, escapes = [None if c.isascii() else traits(c) for c in text], 0, after_escapes(text, parts)
    for n in range(len(text) + 1):
        inside = n < len(text) and (facts[n][0] if facts[n] else text[n].isalnum() or text[n] == "_")
        if inside and n not in escapes:
            continue
        word = text[start:n]
        if any(facts[i][1] if facts[i] else text[i].isalpha() for i in range(start, n)) or any(c == "_" or c.isascii() for c in word) and unicodedata.normalize("NFKC", word).isascii():
            fine = {i for m in EASTERN.finditer(word) if not STROKES.fullmatch(m[0]) for i in range(start + m.start(), start + m.end())}
            if not (UNIT.fullmatch(word.lstrip("0123456789")) and any(a <= start and n <= b for a, b, *_ in parts)):
                found.update((i, "mixed") for i in range(start, n) if facts[i] and not facts[i][1] and i not in fine)
        elif word and not word.isascii() and all(looks_latin(c) for c in word if not c.isascii() and c.isalpha()) and any(not c.isascii() and c.isalpha() for c in word) and not in_prose(text, start, n, parts, escapes):
            found.update((i, "mixed") for i in range(start, n) if facts[i])
        start = n if inside else n + 1
    for n, fact in enumerate(facts):
        if fact and fact[2]:
            found[n] = "joiner" if is_joiner(text, n) or text[n:n + 3] == "\u0600-\u06ff" and re.search(r"\[[^\]]*$", text[max(0, n - 100):n]) else fact[2]  # or the usual range of Arabic letters in a pattern
        elif fact and 0 < n < len(text) - 1 and re.match(r"[\w$]", text[n - 1], re.A) and re.match(r"[\w$]", text[n + 1], re.A) and unicodedata.normalize("NFKC", text[n]) != text[n]:
            found[n] = "mixed"  # a wide sign inside a Latin word, also in a comment: the language is not known, so neither is where one starts
        elif fact and n not in found and unicodedata.category(text[n])[0] == "M" and not (n and unicodedata.category(text[n - 1])[0] in "LM"):
            found[n] = "mixed"  # an accent without its letter
    return found


def visible(text, literal=True):
    """Text as it may be printed. What odd_characters names is written as <U+202E>, or as <0xE9> for a byte that is not
    UTF-8. Text that already reads like such a mark, or like [masked], has its first character written out, so original()
    always gives the text back. literal=False leaves that step out, for text that went through here before."""
    odd = odd_characters(text, literal)
    return "".join(written(char) if n in odd else char for n, char in enumerate(text)) if odd else text


def original(text):
    """The inverse of visible."""
    return WRITTEN.sub(lambda m: chr(int(m[1], 16)) if m[1] and int(m[1], 16) < 0x110000 else chr(0xDC00 + int(m[2], 16)) if m[2] else m[0], text)


# Ways to make a program read other text than the one that is shown.
# Python, Ruby and editors. Programs disagree about which one counts, so all of them do. The names stand in a look-ahead,
# here and below, so that a declaration inside the name of an earlier one is found as well: "coding : utf-8-coding:utf-7".
DECLARED = re.compile(r"(?i)coding(\W+)(?=(\w[\w.\-]{0,80}))")
RUBY_OPTION = re.compile(r"(?<=\s)-(?!-)\S+")
RUBY_LONG = re.compile(r"(?<=\s)--[\w\-]*encoding(?:=|\s+)(\S+)")
RUBY_NAME = re.compile(r"(?i)\.(?:rb|erb|rake|ru|gemspec|podspec|haml|slim|jbuilder|builder|rabl|rbw|thor)$|(?:^|/)(?:Rake|Gem|Vagrant|Pod|Fast|Guard|Cap|Brew|Berks|Danger)file$")
MARKUP = re.compile(r"(?i)\.(?:x?html?|xml|svg|xslt?|jspx?|css|php\d?|phtml|vue|p[lm])$")
IN_MARKUP = re.compile(r"(?i)(?:encoding|charset)\s*(?:=|&#0*61;|&#x0*3d;|&equals;)\s*[\"']?\s*(?=([\w.:\-]{1,80}))|(?:@charset|(?:^|(?<=\n))\s*use\s+encoding)\s+[\"']([^\"']+)")
IN_SETTINGS = re.compile(r"(?i)(?:sourceEncoding>|<encoding>|<codepage>|\bAddDefaultCharset\s|\bAddCharset\s|[\w+]{1,30}/[\w.+\-]{1,80}\s{0,9};\s{0,9}charset=|script_encoding\s*=|working-tree-encoding=|finput-charset=|(?<![\w\-])-encoding[\"',\s=]+)\s*[\"']?(?=([\w.\-]{1,80}))")
IN_GRADLE = re.compile(r"(?i)encoding[\"']?\s{0,9}(?:[=:,(]|\.set\s{0,9}\()?\s{0,9}[\"'](?=([\w.\-]{1,80}))")
CODE_PAGES = {"65001", "28591", "20127", "on", "off"}  # numbers that .NET gives to UTF-8, Latin-1 and ASCII, and the words of a web server
SAME_TEXT = re.compile(r"(?i)utf[-_]8(?:[-_].*)?|utf8(?:[-_](?:sig|unix|dos|mac)|mb4)?|u8|(?:us[-_]?)?ascii|(?:latin[-_]?1|iso[-_]8859[-_]1|iso[-_]latin[-_]1)(?:[-_].*)?|iso8859[-_]1|l1")
EARLY_ESCAPE = re.compile(r"(?<!\\)(?:\\\\)*\\u+00(?:0[ad]|[2-7][0-9a-f])", re.I)  # Java replaces these before it looks for comments and quotes
EARLY_NAME = re.compile(r"(?i)\.(?:java|jsp|scala|sc|groovy|gradle)$")
GRADLE_NAME = re.compile(r"(?i)\.gradle(?:\.kts)?$")
BLANKS = re.compile(r"[ \t]{2,}(?=[^ \t\r])")


def is_encoding(name):
    """Whether this is the name of a known encoding."""
    try:
        "a".encode(re.sub(r"(?i)-(?:unix|dos|mac)$", "", name))
    except LookupError as error:
        return "not a text encoding" in str(error)
    except (UnicodeError, ValueError):
        pass
    return True


def ruby_options(row):
    """Encodings that the options of a first line such as #!/usr/bin/ruby -Ks choose. Ruby reads these options itself,
    whatever starts the file. Several can stand in one word, and each K and E counts."""
    tail = row.partition("ruby")[2]
    values = [m[1] for m in RUBY_LONG.finditer(tail)]
    for word in RUBY_OPTION.finditer(tail):
        letters = iter(word[0][1:])
        for letter in letters:
            if letter == "K":
                kind = next(letters, "")
                values += ["-K" + kind] if kind not in "uUnNaA" else []  # these are UTF-8 and plain bytes
            elif letter == "E":
                values.append("".join(letters) or (tail[word.end():].split() or [""])[0])
            elif letter == "-":  # a long option can stand behind short ones: -w-encoding
                long = re.fullmatch(r"[\w\-]*encoding(?:=(.*))?", "".join(letters))
                values += [long[1] or (tail[word.end():].split() or [""])[0]] if long else []
            elif letter in "rICXFixe":
                break  # the rest of the word belongs to this option
    return [v for value in values for v in value.split(":") if v and not SAME_TEXT.fullmatch(v)]


def read_otherwise(name, rows):
    """Lines that make a program read the file in another way than it is printed, as {line: what does it}."""
    found = {}
    top = [(min(n, len(rows)), part) for n, part in enumerate([part for row in rows[:2] for part in row.split("\r")][:2], 1)]
    if RUBY_NAME.search(name) or rows and re.match(r"#!.*ruby", rows[0]):  # Ruby looks at the whole first block of comments
        inside = False
        for n, row in enumerate(rows, 1):
            inside = inside or row.startswith("=begin")
            if row.strip("\ufeff \t\r\f\v") and not inside and not row.lstrip("\ufeff \t\f\v").startswith("#"):
                break
            inside = inside and not row.startswith("=end")
            top += [(n, row)] if n > 2 else []
    if RUBY_NAME.search(name) or rows and rows[0].lstrip("\ufeff").startswith("#!"):  # Ruby also looks for a later line of this kind
        for n, row in enumerate(rows, 1):
            if row.lstrip("\ufeff").startswith("#!") and ruby_options(row):
                found[n] = "encoding " + ruby_options(row)[0]
    named = [(n, m[2]) for n, row in top for m in DECLARED.finditer(row) if re.search("[:=]", m[1])]
    obeyed = re.search(r"(?i)\.py[iw]?$|(?:^|/)[^./]+$", name) or RUBY_NAME.search(name) or rows and rows[0].startswith("#!")
    for n, value in sorted(named, key=lambda pair: bool(SAME_TEXT.fullmatch(pair[1]))):
        if not SAME_TEXT.fullmatch(value):
            if obeyed or is_encoding(value):  # elsewhere "coding: best practice" is a plain sentence
                found.setdefault(n, "encoding " + value)
        elif len(named) > 1 and obeyed:
            found.setdefault(n, "more than one encoding")
    markup, early, c = MARKUP.search(name), EARLY_NAME.search(name), re.search(r"(?i)\.(?:[ch]|cc|cpp|cxx|hpp|mm?)$", name)
    text = "\n".join(rows)
    if re.search("(?i)ncoding|harset|codepage", text):
        starts = [0] + [m.end() for m in re.finditer("\n", text)]
        for m in [*(IN_MARKUP.finditer(text) if markup else ()), *IN_SETTINGS.finditer(text), *(IN_GRADLE.finditer(text) if GRADLE_NAME.search(name) else ())]:
            value = next(g for g in m.groups() if g)
            if not SAME_TEXT.fullmatch(value) and value.lower() not in CODE_PAGES:
                found.setdefault(bisect.bisect_right(starts, m.start(1 if m[1] else 2)), "encoding " + value)
    for n, row in enumerate(rows, 1):
        if early and "\\u" in row and EARLY_ESCAPE.search(row):
            found.setdefault(n, "an escape that becomes text before comments are recognised")
        if c and row.rstrip().endswith("??/"):
            found.setdefault(n, "a trigraph that joins the next line to this one")
    return found


def far_right(row):
    """Whether text stands so far to the right that a reader misses it. A tab counts as eight blanks."""
    if "\t\t" not in row and " " * 8 not in row:
        return False
    widths = [len(m[0]) + 7 * m[0].count("\t") for m in BLANKS.finditer(row)]
    return max(widths, default=0) >= 100 or sum(w for w in widths if w >= 8) >= 240


KINDS_OF_ODD = ("control", "encoding", "far", "mixed", "joiner", "joined")  # what matters most comes first
HARMLESS_KINDS = {"joiner", "joined"}  # counted once per file, all others need an account


def flagged(kinds):
    return bool(set(kinds) - HARMLESS_KINDS)


def oddities(name, rows):
    """Every line that a screen shows differently from what a program reads, as {line: kinds}."""
    found = {}
    for n, row in enumerate(rows, 1):
        odd = odd_characters(row)
        if n == 1 and row[:1] == "\ufeff":
            odd[0] = "joiner"  # a byte order mark where it belongs
        kinds = set(odd.values())
        if BESIDE.search(row):
            kinds.add("joined")
        if far_right(row):
            kinds.add("far")
        if kinds:
            found[n] = kinds
    for n in read_otherwise(name, rows):
        found.setdefault(n, set()).add("encoding")
    return {n: [k for k in KINDS_OF_ODD if k in found[n]] for n in sorted(found)}


def runs_of(numbers):
    """The runs of numbers without a gap, as [first, last]."""
    out = []
    for n in sorted(set(numbers)):
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def as_ranges(numbers):
    """1, 3-5. Never cut."""
    return ", ".join("%d" % a if a == b else "%d-%d" % (a, b) for a, b in runs_of(numbers))


def page(text):
    """The last step of every Markdown file."""
    return "\n".join(visible(row, False) for row in text.split("\n"))


def decoded(data):
    """Bytes as text without loss. Bytes that are not UTF-8 become lone surrogates, which only visible() may print."""
    return data.decode("utf-8", "surrogateescape")


def has_secret(text, values=()):
    return (any(v in text for v in values) or any(p.search(text) for p in SHAPES) or
            any(not PLACEHOLDER.match(m[2]) for p in (URL_LOGIN, ASSIGNED) for m in p.finditer(text)))


def scrub(text, values=(), roots=()):
    for value in sorted(values, key=len, reverse=True):
        text = text.replace(value, "[masked]")
    for pattern in SHAPES:
        text = pattern.sub("[masked]", text)
    for pattern in (URL_LOGIN, ASSIGNED):
        text = pattern.sub(r"\1[masked]\3", text)
    for root in sorted({str(r) for r in roots}, key=len, reverse=True):
        if len(root) > 3:
            text = text.replace(root, "<local>")
    return HOME.sub("<local>", text)


# Fields that hold one of the script's own words or numbers. A secret that happens to be "pass" must not blank a decision.
FIXED = {"schema", "decision", "stage", "threshold", "blocking", "assessed_areas", "unassessed_areas", "id", "ids", "status", "kind", "severity",
         "highest_severity", "family", "cwe", "cvss", "side", "origin", "attacker", "verdict", "method", "methods", "state", "exposure", "accounted",
         "mode", "effort", "revision", "base", "run_id", "area", "fingerprint", "sha256", "tests", "record_type"}


def scrub_all(value, values, roots, field=None):
    if isinstance(value, str):
        text = scrub(value, () if field in FIXED else values, roots)
        return visible(text) if re.search("[\ud800-\udfff]", text) else text  # JSON escapes the rest, but this is no valid text
    if isinstance(value, list):
        return [scrub_all(v, values, roots, field) for v in value]
    if isinstance(value, dict):
        return {k: scrub_all(v, values, roots, k) for k, v in value.items()}
    return value


KEY_MARK = re.compile(r"-{4,5} ?(BEGIN|END) (?:[A-Z0-9]+ ){0,5}PRIVATE KEY(?: BLOCK)? ?-{4,5}")
KEY_LINES = 250  # beyond this, also leave visible code between distant markers
KEY_RUN = re.compile(r"(?<![A-Za-z0-9+/])(?=[a-z0-9+/]*[A-Z])(?=[A-Z0-9+/]*[a-z])(?=[A-Za-z+/]*[0-9])[A-Za-z0-9+/]{40,}={0,2}")


def is_name(text):
    """Whether a long run is made of words, like validateOrderHandler1 or an import path. Encoded data changes between
    upper case, lower case and digits every one or two characters, and random letters lack vowels."""
    parts = text.split("/")
    pieces = [p for part in parts for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]|[0-9]+", part)]
    return (all(re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", part) for part in parts) and sum(map(len, parts)) >= 3 * len(pieces) and
            not any(re.search(r"(?i)[bcdfghjklmnpqrstvwxz]{5}", p) for p in pieces))


def key_runs(row):
    return [m.span() for m in KEY_RUN.finditer(row) if not is_name(m[0])]


def key_shape(text):
    """How much a piece of text looks like the inside of a key: 0 no, 1 a short rest, 2 a long line, 3 a long line of mixed characters that are no words."""
    body = re.sub(r"\\[nrt]", "", text).strip(" \t\r\"'`+,;\\#*/>|")
    if re.fullmatch(r"(?:Proc-Type|DEK-Info|Version|Hash|Charset): [\w ,.+-]{1,100}", body):
        return 3
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", body):
        return 0
    return 1 if len(body) < 24 else 3 if all(re.search(p, body) for p in ("[a-z]", "[A-Z]", "[0-9]")) and not is_name(body) else 2


EDGES = " \t\r\"'`+,;\\#*/>|-[](){}<!:%"
LONG_RUN = re.compile(r"[A-Za-z0-9+/]{24}")
ESCAPED_BODY = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{24,}={0,2}(?:\\r)?\\n){2,}[A-Za-z0-9+/]*={0,2}")
QUOTED_REST = re.compile(r"[#/*(\[\s-]*[bBrRuU]{0,2}([\"'`])[A-Za-z0-9+/]+={0,2}(?:\\[nr])*\1[\s+\\\]),;]*")
HEX = re.compile(r"(?:0x)?(?:[0-9a-f]+|[0-9A-F]+)")
DIGEST_SIZES = (32, 40, 56, 64, 96, 128)
CREDENTIAL_WORD = re.compile(r"(?i)priv|secret|passw|passphrase|seed|token|credential|(?<![a-z])key|(?-i:Key)")
DIGEST_WORD = re.compile(r"(?i)hash|digest|sha-?\d|md5|fingerprint|thumbprint|checksum|integrity")
PADDED_DIGEST = re.compile(r"(?:sha(?:1|256|512)/)?(?:[A-Za-z0-9+/]{27}=|[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==)")
PUBLIC_MARK = re.compile(r"-----(BEGIN|END) ((?:[A-Z0-9]+ ){0,3}(?:CERTIFICATE|CERTIFICATE REQUEST|PUBLIC KEY(?: BLOCK)?|X509 CRL|PKCS7))-----")
PRIVATE_START = re.compile(rb"\x30(?:[\x00-\x7f]|\x81.|\x82..|\x83...)\x02\x01|openssh-key", re.S)
BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def public_rows(rows):
    """Indexes of lines from the opening to the closing line of a public certificate or key. They are shown. The label
    does not count when the text begins the way a private key does."""
    found, opened = set(), None
    for n, row in enumerate(rows):
        for m in PUBLIC_MARK.finditer(row) if "-----" in row else ():
            if m[1] == "BEGIN":
                opened = (n, m.end(), m[2])
            elif opened and opened[2] == m[2] and n - opened[0] <= KEY_LINES:
                first, at, _ = opened
                inner = [row[at:m.start()]] if first == n else [rows[first][at:], *rows[first + 1:n]]
                text = "".join(re.sub(r"[^A-Za-z0-9+/]", "", re.sub(r"\\[nrt]", "", part).strip(EDGES)) for part in inner)[:24]
                if len(text) == 24 and not PRIVATE_START.match(sum(BASE64.index(c) << 6 * (23 - i) for i, c in enumerate(text)).to_bytes(18, "big")):
                    found.update(range(first, n + 1))
                opened = None
    return found


def encoded(row):
    """The long encoded text that fills a line apart from quotes, comment and list signs, or an empty string."""
    if len(row) < 24 or not LONG_RUN.search(row):
        return ""
    body = re.sub(r"^[bBrRuUfF]{1,2}[\"'`]", "", re.sub(r"\\[nrt]", "", row).strip(EDGES)).strip(EDGES)
    return body if re.fullmatch(r"[A-Za-z0-9+/]{24,}={0,2}", body) else ""


def digest_list(bodies, before):
    """Whether lines are a list of fingerprints: all of a digest's length in hexadecimal, not the hexadecimal form of a
    key, and not introduced as credentials. In base64 they must each end with padding and be introduced as fingerprints.
    Values that could be either stay masked."""
    if all(PADDED_DIGEST.fullmatch(b) for b in bodies):
        return bool(DIGEST_WORD.search(before + " " + bodies[0][:7] * bodies[0].startswith("sha")))
    if not all(HEX.fullmatch(b) and len(b) - 2 * b.startswith("0x") in DIGEST_SIZES for b in bodies):
        return False
    if re.match(r"(?i)(?:0x)?30(?:8[12]|2e020100)", bodies[0]):  # how an encoded key begins
        return False
    return not CREDENTIAL_WORD.search(before) or bool(DIGEST_WORD.search(before))


def loose_bodies(rows, cuts):
    """Groups of consecutive lines that look like a key body without its markers, as lists of line indexes."""
    group, gap, result = [], 0, []

    def finish(end):
        bodies = [b for _, b in group]
        widths = [len(b) for b in bodies[:-1]] or [0]
        mixed = sum(key_shape(b) == 3 for b in bodies)
        uniform = max(widths) - min(widths) <= 3 and len(bodies[-1]) <= max(widths) + 3  # encoded() can take a sign off an end
        wide = any(min(len(rows[a]), len(rows[b])) >= 40 and max(len(x), len(y)) >= 40 and not (is_name(x) and is_name(y))
                   for (a, x), (b, y) in zip(group, group[1:]))
        if len(group) < 2 or not (wide or uniform and (mixed == len(bodies) or len(bodies) > 3 and mixed * 2 > len(bodies))):
            return
        first = group[0][0]
        if digest_list(bodies, " ".join([r for r in rows[max(0, first - 3):first] if r.strip()][-2:])):
            return
        found = [n for n, _ in group]
        tail = rows[end].strip(" \t\r-") if end < len(rows) and end not in cuts else ""
        if key_shape(tail) or QUOTED_REST.fullmatch(tail):
            found.append(end)
        result.append(found)

    for n, row in enumerate(rows):
        body = "" if n in cuts else encoded(row)
        if body:
            group.append((n, body))
            gap = 0
        elif group:
            gap += 1
            if n in cuts or gap > 2 or row.strip(EDGES):
                finish(group[-1][0] + 1)
                group, gap = [], 0
    if group:
        finish(group[-1][0] + 1)
    return result


def key_cuts(rows):
    """What to hide in the lines of a whole file, as {index: [(from, to)]}, and the blocks it forms.

    A key runs from an opening to the next closing line, KEY_LINES at most. A marker without its partner hides only
    neighbouring lines that look like key text, so one comment cannot blank out the code around it. A block is odd
    when it hides text that does not look like a key. Every hidden piece belongs to a block.
    """
    marks = [(n, m.start(), m.end(), m[1]) for n, row in enumerate(rows) if "PRIVATE KEY" in row for m in KEY_MARK.finditer(row)]
    cuts, lost, i, public = {}, {}, 0, public_rows(rows)
    others = {m[0] for m in marks}

    def hide(n, a, b, odd):
        cuts.setdefault(n, []).append((a, b))
        lost[n] = lost.get(n, False) or odd

    def strange(text, least):
        left = re.sub(r"\\[nrt]|\.{3}|\*{3,}|x{3,}", "", text).strip(" \t\r\"'`+,;\\")
        return bool(left) and key_shape(text) < least

    while i < len(marks):
        n, a, b, kind = marks[i]
        end = marks[i + 1] if kind == "BEGIN" and i + 1 < len(marks) and marks[i + 1][3] == "END" else None
        if end and end[0] == n:
            inner = rows[n][b:end[1]]
            hide(n, a, end[2], strange(inner, 1))
            i += 2
            continue
        if end:
            hide(n, a, len(rows[n]), strange(rows[n][b:], 3))
            for k in range(n + 1, end[0]):
                if end[0] - n > KEY_LINES and not key_shape(rows[k]):
                    for run in key_runs(rows[k]):
                        hide(k, *run, True)
                    continue
                hide(k, 0, len(rows[k]), strange(rows[k], 1 if k == end[0] - 1 else 3))
            hide(end[0], 0, end[2], strange(rows[end[0]][:end[1]], 1))
            i += 2
            continue
        step = 1 if kind == "BEGIN" else -1
        rest = rows[n][b:] if step > 0 else rows[n][:a]  # the lone marker itself is no secret and stays visible
        if key_shape(rest):
            hide(n, *((b, len(rows[n])) if step > 0 else (0, a)), key_shape(rest) < 3)
        running, short = True, step < 0 and key_shape(rest) == 0
        for k in range(n + step, max(-1, min(len(rows), n + step * KEY_LINES + step)), step):
            if k in others:
                break
            if k in public:
                running = False
                continue
            shape = key_shape(rows[k])
            if running and (shape > 1 or shape and short and (step > 0 or k and key_shape(rows[k - 1]) > 1)):
                hide(k, 0, len(rows[k]), shape == 2)
                running, short = running and (shape > 1 or step < 0), shape > 1 and step > 0
            elif not (running and not rows[k].strip()):
                running = False
                for run in key_runs(rows[k]):
                    hide(k, *run, False)
        i += 1
    # A pasted body can lack both markers, sit in quotes or comments, or share its first or last line with code.
    for found in loose_bodies(rows, set(cuts) | public):
        for n in range(found[0], found[-1] + 1):
            if n in found:
                hide(n, 0, len(rows[n]), True)
        for n in (found[0] - 1, found[-1] + 1):
            for run in key_runs(rows[n]) if 0 <= n < len(rows) and n not in cuts and n not in public else ():
                hide(n, *run, True)
    for n, row in enumerate(rows):
        for run in ESCAPED_BODY.finditer(row) if n not in cuts and n not in public and "\\n" in row else ():
            if not digest_list([p for p in re.split(r"(?:\\r)?\\n", run[0]) if p], row[:run.start()]):
                hide(n, *run.span(), True)
    blocks = []
    for n in sorted(lost):
        if blocks and blocks[-1]["last"] == n:
            blocks[-1].update(last=n + 1, odd=blocks[-1]["odd"] or lost[n])
        else:
            blocks.append({"first": n + 1, "last": n + 1, "odd": lost[n]})
    return cuts, blocks


MASK_HINT = re.compile(r"(?i)://|pass|pwd|secret|token|key|AKIA|ASIA|gh[pousr]_|github_pat|sk[-_]|xox|AIza|eyJ")
# What stands between the quotes is a name to look up or a joined variable, not a value.
REFERENCE = re.compile(r"\$?\{[\w.]*\}|\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)|\{\{\s*[\w.]+\s*\}\}|%\(\w+\)s|<[\w-]+>|\+[A-Za-z_][\w.]*(?:\(\))?\+")
OPAQUE = re.compile("(?:[\\w\\-.+/=~@#%^!*:,?]|[\udc80-\udcff])+")


class Shown:
    """A text file as it may be printed (rows), and the record of every line that differs from the file: hidden or values
    for masked pieces, odd for lines that a screen shows differently from what a program reads."""

    def __init__(self, lines=(), spans=None, blocks=(), odd=None):
        self.lines, self.spans, self.blocks, self.crlf, self.cut = lines, spans or {}, sorted(blocks, key=lambda b: b["first"]), False, False
        self.rows = [render(row, self.spans.get(n, ())) for n, row in enumerate(lines, 1)]
        self.odd, self.recoded = odd or {}, False
        self.escaped = [n for n, kinds in self.odd.items() if set(kinds) - {"encoding", "far", "joined"}]
        self.hidden = {n for b in blocks for n in range(b["first"], b["last"] + 1)}
        self.values = sorted(set(self.spans) - self.hidden)  # so no hidden piece is missing from both lists


def value_spans(name, row, values, shell=False):
    """Where credential values stand in a line, as (from, to)."""
    spans = [m.span() for p in SHAPES for m in p.finditer(row)
             if p is not SHAPES[-1] or not KEY_MARK.match(row, m.start())]  # key_cuts decided about real markers
    spans += [m.span(2) for p in (URL_LOGIN, ASSIGNED) for m in p.finditer(row) if not REFERENCE.fullmatch(m[2]) and
              not (p is ASSIGNED and RULE_NAME.search(m[1]) and RULE.search(m[2]))]
    spans += unquoted(name, row, shell) + [m.span() for v in values for m in re.finditer(re.escape(v), row)]
    return [(a, b) for a, b in spans if row[a:b] != "[masked]"]  # text of the file that happens to read like our mark


WORDS = re.compile(r"(?:sk|xox[a-z])[-_][a-z]+(?:[-_][a-z0-9]+)+")
LOADS = re.compile(r"(?:^|[\s;({\[])(?:import|from|require|include|uses?|install|add|FROM)[\s(\"'=:@]+$")


def may_be_code(row, a, b, values=()):
    """Whether hidden text could be program text. Only text that is plainly one opaque value is taken for harmless: no
    blank, quote, bracket, separator or substitution in it, no operator at both ends, and no call right behind it."""
    text = row[a:b]
    if re.match(r"\s*\(", row[b:]):
        return True
    if WORDS.fullmatch(text) or LOADS.search(row[:a]):  # the name of a package looks like some keys, and it is installed or loaded
        return True
    if text in values and re.fullmatch(r"[\w.,!?-]+(?: [\w.,!?-]+)*", text):  # the words of a literal that a finding cites
        return False
    return not OPAQUE.fullmatch(text) or bool(re.search(r"%\w+%", text)) or text[0] in "+,.%*?:=-" and text[-1] in "+,.%*?:=-"


def nothing_left(row, spans):
    """Whether no letter or digit of a line can be seen beside its hidden pieces. Such a line was not read."""
    out, at = "", 0
    for a, b in joined(spans):
        out, at = out + row[at:a] + " ", b
    return not re.search(r"\w", out + row[at:])


def joined(spans):
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(b, out[-1][1]))
        elif b > a:
            out.append((a, b))
    return out


def render(row, spans):
    """The only place that changes a line of reviewed source for printing. It hides exactly what spans say, and writes out
    what visible() says."""
    if not spans:
        return visible(row)
    out, at = [], 0
    for a, b in joined(spans):
        out += [visible(row[at:a]), "[masked]"]
        at = b
    return "".join(out) + visible(row[at:])


def mask_text(name, rows, values=()):
    """The one place that decides what is hidden. show, diff, cite, the records and the patch check all use its answer.

    The record comes first: spans holds the hidden pieces of each line, and the printed rows are made from it. Each
    line with a hidden piece is therefore in a block, which needs an account, or in values, which the report lists.
    """
    cuts, blocks = key_cuts(rows)
    shell = is_shell(name, rows)
    blocks = [{**b, "kind": "key"} for b in blocks]
    spans = {n + 1: list(found) for n, found in cuts.items()}
    inside = {n: b for b in blocks for n in range(b["first"], b["last"] + 1)}
    for n, row in enumerate(rows, 1):
        if not MASK_HINT.search(row) and not any(v in row for v in values):
            continue
        done = joined(spans.get(n, ()))
        found = [(a, b) for a, b in value_spans(name, row, values, shell) if not any(c <= a and b <= d for c, d in done)]
        if not found:
            continue
        spans.setdefault(n, []).extend(found)
        code = any(may_be_code(row, a, b, values) for a, b in joined(found))
        if code or n not in inside and nothing_left(row, spans[n]):
            if n in inside:
                inside[n]["odd"] = True
            else:  # recorded: without the credential findings of this run the line would be shown, or hold a plain value only
                recorded = not any(may_be_code(row, a, b) for a, b in joined(value_spans(name, row, (), shell)))
                blocks.append({"first": n, "last": n, "odd": True, "kind": "value", "recorded": recorded})
    return Shown(rows, spans, blocks, oddities(name, rows))


UTF16 = {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}


def utf16_text(data):
    """UTF-16 with a byte order mark as UTF-8, or None. Only when the bytes cannot be plain text as well: a shell would
    skip the mark and run such text, so three readable bytes in a row leave the file as it is."""
    try:
        text = data[2:].decode(UTF16[data[:2]])
    except (KeyError, UnicodeDecodeError):
        return None
    return None if re.search(rb"[\t\n\r -~]{3}", data[2:]) else text.encode("utf-8")


def ends_crlf(data):
    """Whether every line ends with CR LF. Then these CR are not printed, and one note says so."""
    return b"\r\n" in data and data.count(b"\r\n") == data.count(b"\n")


def lines_of_text(data):
    """Lines end at a line feed, as in git. Every other character that some language takes for a line end is written out."""
    rows = decoded(data).split("\n")
    rows, rest = rows[:-1], [rows[-1]] if rows[-1] else []
    return ([row[:-1] for row in rows] if ends_crlf(data) else rows) + rest


# --------------------------------------------------------------------------- git and files

NO_GIT = "This folder is reviewed without git, so it has no revisions."
GIT_KEYS = {"extensions.objectformat": ("sha1", "sha256"), "extensions.refstorage": ("files", "reftable"),
            "core.ignorecase": ("true", "false"), "core.precomposeunicode": ("true", "false"),
            "core.autocrlf": ("true", "false", "input"), "core.eol": ("lf", "crlf", "native"),
            "core.sparsecheckout": ("true", "false")}
PRIVATE = {}  # reviewed root -> private git directory of this process
LOCATED = {}  # reviewed root -> answer of locate_git
GIT_SECONDS = 300  # for one git command
READ_CAP = 20_000_000  # bytes read from one file at most
GIT_COPY_CAP, GIT_COPY_FILES = 512_000_000, 200_000  # refs and index together
STOPS = [getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)]


class Halted(BaseException):
    """A signal asked this process to end."""


def quiet_signals():
    for number in STOPS:
        signal.signal(number, signal.SIG_IGN)


def halt(number, frame):
    quiet_signals()  # one is enough, a second one must not interrupt the clean-up
    raise Halted()


def clean_up(folder):
    quiet_signals()
    shutil.rmtree(str(folder), ignore_errors=True)


def is_link(path):
    """A symbolic link, or a junction on Windows."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == 0xA0000003


def has_odd_entry(folder):
    """Whether a folder is a link or holds, at any depth, a link, a pipe, a socket or a device. Git would wait on a pipe for ever."""
    if is_link(folder):
        return True
    waiting = [str(folder)] if os.path.isdir(folder) else []
    while waiting:
        try:
            with os.scandir(waiting.pop()) as found:
                rows = list(found)
        except FileNotFoundError:  # git's own upkeep packed it away meanwhile
            continue
        for row in rows:
            if row.is_symlink() or not (row.is_dir(follow_symlinks=False) or row.is_file(follow_symlinks=False)):
                if os.path.lexists(row.path):
                    return True
                continue
            if row.is_dir(follow_symlinks=False):
                if is_link(row.path):
                    return True
                waiting.append(row.path)
    return False


def open_plain(root, name):
    """Open root/name for reading, or None when any part below root is a link or the end is not a plain file."""
    path = Path(root)
    for part in name.split("/"):
        path = path / part
        if is_link(path):
            return None
    try:
        handle = os.open(str(path), os.O_RDONLY | sum(getattr(os, f, 0) for f in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY")))
    except (OSError, ValueError):
        return None
    if stat.S_ISREG(os.fstat(handle).st_mode):
        return os.fdopen(handle, "rb")
    os.close(handle)
    return None


def small_text(root, name, limit=5000):
    stream = open_plain(root, name)
    if stream is None:
        return None
    with stream:
        data = stream.read(limit + 1)
    return data.decode("utf-8", "surrogateescape") if len(data) <= limit else None


def copy_plain(root, name, target, limit):
    """Copy one plain file of at most limit bytes and return its size. Links are not followed. Keeps the time stamp,
    which git compares with the index."""
    stream = open_plain(root, name)
    if stream is None:
        return 0
    size = 0
    with stream, open(str(target), "wb") as out:
        for part in iter(lambda: stream.read(1 << 20), b""):
            size += len(part)
            require(size <= limit, "The git data is larger than the limit. --folder-only reviews the files without git.")
            out.write(part)
        info = os.fstat(stream.fileno())
    os.utime(str(target), ns=(info.st_atime_ns, info.st_mtime_ns))
    return size


def plain_file(path):
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except OSError:
        return False


def find_git(root):
    """Absolute path of git. Relative search entries and programs inside the reviewed folder do not count."""
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(entry):
            continue
        for name in ("git.exe",) if os.name == "nt" else ("git",):
            path = Path(entry) / name
            if path.is_file() and os.access(path, os.X_OK):
                places = (path.absolute(), path.resolve())
                if not any(p == root or root in p.parents for p in places):
                    return str(path)
    return None


def locate_git(root):
    """Return (own directory, shared directory, reason not used). Looks at root/.git only, never at a parent."""
    if root not in LOCATED:
        for _ in range(5):  # git's background upkeep can move files while they are counted
            LOCATED[root] = _locate_git(root)
            if LOCATED[root][2] != ".git cannot be read":
                break
    return LOCATED[root]


def _locate_git(root):
    entry = root / ".git"
    if not os.path.lexists(entry):
        return None, None, "there is no .git directly in the folder"
    if is_link(entry):
        return None, None, ".git is a link"
    if entry.is_dir():
        own = shared = entry
    else:
        # A linked worktree is accepted only when the repository it names lists this folder as one of its worktrees.
        own = shared = None
        try:
            match = re.fullmatch(r"gitdir: ([^\n]+)\n?", small_text(root, ".git") or "")
            named = (root / match[1]).resolve() if match else None
            back, common = (small_text(named, n) for n in ("gitdir", "commondir")) if named else (None, None)
            if back and common and (named / back.strip()).resolve() == entry.resolve():
                common = (named / common.strip()).resolve()
                if named.parent == common / "worktrees":
                    own, shared = named, common
        except (OSError, ValueError, RuntimeError):
            own = None
        if not own:
            return None, None, ".git points to a directory that does not point back, as in a submodule"
    if not plain_file(own / "HEAD") or not (shared / "objects").is_dir() or not (shared / "refs").is_dir():
        return None, None, ".git is incomplete"
    # Links inside git data could lead anywhere on this computer. Git itself makes none in these places.
    try:
        singles = [n for n in ("index", "config.worktree") if is_link(own / n)] + [
            n for n in ("config", "packed-refs", "shallow", "info", "info/exclude") if is_link(shared / n)]
        for name in singles + [n for n in ("refs", "reftable", "objects") if has_odd_entry(shared / n)]:
            return None, None, ".git/%s is or contains a link or a special file, which is never followed" % name
        # Git recursively follows alternates even when the entry we supplied is local.
        # Check existence, not a limited read that can mistake oversized input for absence.
        for name in ("alternates", "http-alternates"):
            if os.path.lexists(shared / "objects/info" / name):
                return None, None, "objects/info/%s can name additional object stores" % name
        size, number = 0, 0
        for folder, name in git_copies(own, shared):
            size, number = size + (folder / name).lstat().st_size, number + 1
            if size > GIT_COPY_CAP or number > GIT_COPY_FILES:
                return None, None, "its refs and index are larger than the limit of %d MB or %d files" % (GIT_COPY_CAP // 1_000_000, GIT_COPY_FILES)
    except OSError:
        return None, None, ".git cannot be read"
    if not find_git(root):
        return None, None, "git is not installed"
    return own, shared, None


def git_copies(own, shared):
    """The plain files that private_git copies, as (folder, name). packed-refs comes after the single refs: one that is
    packed in between is then in the later file."""
    for top in ("refs", "reftable"):
        for parent, _, names in os.walk(shared / top):
            for name in names:
                if plain_file(Path(parent) / name):
                    yield shared, (Path(parent) / name).relative_to(shared).as_posix()
    for folder, name in [(own, "HEAD"), (own, "index"), (shared, "packed-refs"), (shared, "shallow"), (shared, "info/exclude"),
                         *((own, p.name) for p in own.glob("sharedindex.*"))]:
        if plain_file(folder / name):
            yield folder, name


def run_git(command, cwd, extra=None, data=None, ok=(0,)):
    """The one place where a program is started. Its environment names no settings file of anybody."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "XDG_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
               GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1",
               GIT_PAGER="cat", LC_ALL="C", **(extra or {}))
    try:
        done = subprocess.run(command, input=data, stdin=None if data is not None else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(cwd), timeout=GIT_SECONDS)
    except subprocess.TimeoutExpired:
        raise Invalid("git did not finish within %d seconds and was ended. --folder-only reviews the files without git." % GIT_SECONDS) from None
    if -done.returncode in STOPS:  # the signal reached git first
        raise Halted()
    if done.returncode not in ok:
        first = (done.stderr.decode("utf-8", "replace").strip().splitlines() or ["no message"])[0]
        raise Invalid("git failed: " + scrub(first, roots=[cwd])[:300] + ". --folder-only reviews the files without git.")
    return done.stdout


def private_git(root):
    """Build a git directory of our own that borrows the repository's objects and copies its refs and index.

    Git runs commands named in a repository's settings: filters, hooks, monitors, diff programs, included
    files. So the reviewed settings are never in force. A few values are read as data and checked against a list.
    """
    if root in PRIVATE:
        return PRIVATE[root]
    own, shared, reason = locate_git(root)
    require(own, NO_GIT + " Reason: %s." % reason)
    home = Path(tempfile.gettempdir()).resolve() / ("review-git-" + os.urandom(12).hex())
    atexit.register(clean_up, home)  # before the folder exists, so that no signal can come in between
    home.mkdir(mode=0o700)
    store = home / "store"
    for name in ("objects/info", "refs", "info"):
        (store / name).mkdir(parents=True)
    program, values = find_git(root), {}
    for folder, name in ((shared, "config"), (own, "config.worktree")):
        if plain_file(folder / name):
            copy_plain(folder, name, home / "settings", 1_000_000)
            listed = run_git([program, "config", "--file", str(home / "settings"), "--no-includes", "--null", "--list"], home, {"HOME": str(home)})
            for item in listed.decode("utf-8", "replace").split("\0"):
                key, _, value = item.partition("\n")
                if value.lower() in GIT_KEYS.get(key.lower(), ()):
                    values[key.lower()] = value.lower()
    lines = ["[core]", "repositoryformatversion = 1", "bare = false"]
    lines += ["%s = %s" % (k[5:], v) for k, v in values.items() if k.startswith("core.") and k != "core.sparsecheckout"]
    lines += ["[extensions]"] + ["%s = %s" % (k[11:], v) for k, v in values.items() if k.startswith("extensions.")]
    (store / "config").write_text("\n".join(lines) + "\n", encoding="utf-8")
    source = str((shared / "objects").resolve())
    require(not any(c in source for c in "\r\n"), "Unsupported folder name.")
    (store / "objects/info/alternates").write_bytes(os.fsencode(source) + b"\n")
    left = GIT_COPY_CAP
    for folder, name in git_copies(own, shared):
        (store / name).parent.mkdir(parents=True, exist_ok=True)
        left -= copy_plain(folder, name, store / name, left)
    PRIVATE[root] = {"program": program, "home": home, "store": store, "values": values}
    return PRIVATE[root]


def git(repo, *args, data=None, ok=(0,), files=None, store=None, index=None):
    """Run git for a reviewed root. files is a folder to use as working tree, store another git directory of ours."""
    own = private_git(repo)
    extra = {"HOME": str(own["home"]), "GIT_DIR": str(store or own["store"])}
    if files:
        extra["GIT_WORK_TREE"] = str(files)
    if index:
        extra["GIT_INDEX_FILE"] = str(index)
    command = [own["program"], "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, "-c", "core.quotePath=false",
               "-c", "core.commitGraph=false", "-c", "core.bigFileThreshold=%d" % READ_CAP, "-c", "protocol.allow=never", "-c", "submodule.recurse=false", *args]
    return run_git(command, files or own["home"], extra, data, ok)


def commit_id(repo, ref):
    require(ref and not ref.startswith("-") and "\n" not in ref, "Invalid revision name.")
    try:
        return git(repo, "rev-parse", "--verify", "--quiet", ref + "^{commit}").decode().strip()
    except Invalid:
        raise Invalid("Unknown revision. In a shallow checkout, fetch the needed history first.") from None


def safe_path(name):
    return (type(name) is str and name and len(name) < 1000 and all(ord(c) >= 32 and not 0xD800 <= ord(c) < 0xE000 for c in name) and
            "\\" not in name and not re.match(r"^[A-Za-z]:", name) and
            not set(name.lower().split("/")) & {"", ".", "..", ".git"})


class Source:
    """Read files at one commit, or from the working tree when commit is None."""

    def __init__(self, repo, commit):
        self.repo, self.commit, self.cache, self.large = Path(repo), commit, {}, set()
        self.redactions = set()

    def prefetch(self, names):
        """Fetch a bounded group of pinned files with two git calls instead of two per file."""
        wanted = [n for n in names if safe_path(n) and n not in self.cache and not may_hold_secrets(n)]
        if not self.commit or len(wanted) < 2:
            return
        query = b"".join(os.fsencode(self.commit + ":" + n) + b"\n" for n in wanted)
        info = git(self.repo, "cat-file", "--batch-check", data=query).splitlines()
        require(len(info) == len(wanted), "Could not read the pinned file list.")
        self.cache.clear()
        blobs, size = [], 0
        for name, meta in zip(wanted, info):
            parts = meta.split()
            if len(parts) != 3 or parts[1] != b"blob":
                continue  # normal read handles missing entries and submodules
            length = int(parts[2])
            if length > READ_CAP:
                self.large.add(name)
                self.cache[name] = None
            elif length + size <= READ_CAP:
                blobs.append((name, parts[0], length))
                size += length
        if not blobs:
            return
        data = git(self.repo, "cat-file", "--batch", data=b"".join(oid + b"\n" for _, oid, _ in blobs))
        pos = 0
        for name, oid, length in blobs:
            header = oid + b" blob %d\n" % length
            require(data.startswith(header, pos), "Unexpected pinned file header.")
            pos += len(header)
            self.cache[name] = data[pos:pos + length]
            pos += length
            require(data[pos:pos + 1] == b"\n", "Truncated pinned file.")
            pos += 1

    def read(self, name):
        # Keep repeated lookups of nearby records cheap, without retaining an
        # entire checkout for the lifetime of a check or report.
        if name not in self.cache:
            if len(self.cache) >= 128 or sum(len(v) for v in self.cache.values() if v) >= READ_CAP:
                self.cache.clear()
            self.cache[name] = self._read(name) if safe_path(name) else None
        data = self.cache[name]
        if data and data[:2] in UTF16:
            data = utf16_text(data) or data
        return data

    def _read(self, name):
        """Contents of a plain file. Links are not followed. Files over READ_CAP are named in large and not read."""
        if self.commit:
            place = self.commit + ":" + name
            try:
                if int(git(self.repo, "cat-file", "-s", place)) > READ_CAP:
                    self.large.add(name)
                    return None
                return git(self.repo, "cat-file", "blob", place)
            except (Invalid, ValueError):
                return None
        stream = open_plain(self.repo, name)
        if stream is None:
            return None
        try:
            with stream:
                data = stream.read(READ_CAP + 1) if os.fstat(stream.fileno()).st_size <= READ_CAP else None
        except OSError:
            return None
        if data is None or len(data) > READ_CAP:
            self.large.add(name)
            return None
        return data

    def shown(self, name):
        """What mask_text says about a text file, or None when it cannot be shown."""
        data = self.read(name)
        if data is None or not is_text(name, data):
            return None
        shown = mask_text(name, lines_of_text(data), self.redactions)
        shown.recoded = (self.cache.get(name) or b"")[:2] in UTF16 and utf16_text(self.cache[name]) is not None
        shown.crlf, shown.cut = ends_crlf(data), bool(data) and not data.endswith(b"\n")
        return shown

    def key_blocks(self, name):
        shown = self.shown(name)
        return [b for b in shown.blocks if b["kind"] == "key"] if shown else []

    def line(self, name, number):
        """Text of a one-based line, or None when it does not exist."""
        data = self.read(name)
        if data is None or type(number) is not int or number < 1:
            return None
        lines = lines_of_text(data)
        return lines[number - 1] if number <= len(lines) else None


SENSITIVE = re.compile(r"(?i)^(?:\.env(?:\..+)?|.*\.(?:pem|key|p12|pfx|jks|keystore|tfstate|tfvars)|id_(?:rsa|dsa|ecdsa|ed25519)"
                       r"|\.npmrc|\.pypirc|\.netrc|\.htpasswd|\.git-credentials|credentials(?:\.json)?|service-?account.*\.json)$")
SAMPLE = re.compile(r"(?i)\.(?:example|sample|template|dist)$")
VENDORED = {"node_modules", "bower_components", "vendor", "third_party", "site-packages", ".venv", "venv",
            "__pycache__", "dist", ".next"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "pipfile.lock", "uv.lock",
             "npm-shrinkwrap.json", "pylock.toml", "cargo.lock", "gemfile.lock", "composer.lock", "go.sum", "packages.lock.json", "gradle.lockfile"}
GENERATED = re.compile(r"(?i)(?:\.min\.(?:js|css)|\.map|_pb2(?:_grpc)?\.py|\.pb\.go|\.snap)$")
DOCS = re.compile(r"(?i)\.(?:md|rst|adoc)$")  # not mdx, which can hold running code
CODELIKE = re.compile(r"(?i)\.(?:sh|bash|[zk]sh|fish|ps[dm]?1|bat|cmd|vbs|ya?ml|json|toml|ini|cfg|conf|config|properties|xml|plist|reg|awk|sed|mk|cmake"
                      r"|bzl|service|ipynb|ejs|hbs|j2|mdx)$|(?:^|/)(?:dockerfile|makefile|jenkinsfile|rakefile|gemfile|procfile|vagrantfile)$")
IMAGE_NAME = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|ico|bmp|tiff?|avif|heic)$")
IMAGE_START = re.compile(rb"\x89PNG\r\n\x1a\n|\xff\xd8\xff|GIF8[79]a|RIFF....WEBP|\x00\x00\x01\x00|II\*\x00|MM\x00\*|\x00\x00\x00.ftyp", re.S)
# Text that a program or an assistant obeys, whatever its ending says.
OBEYED_NAME = re.compile(r"(?i)(?:^|[._\-])(?:skills?|claude|agents?|gemini|copilot|cursor|codex|assistants?|instructions?|conventions|prompts?|hooks?|commands?|rules?|system)(?:[._\-]|$)")
OBEYED_FOLDER = re.compile(r"(?i)^(?:\..+|skills?|agents?|prompts?|hooks?|commands?|rules?|instructions?|workflows?|memory[-_]?bank)$")
OBEYED_HEAD = re.compile(r"(?im)^\s*[\"']?(?:hooks?|allowed-tools|tools|commands?|run|exec|scripts?|model|agent|mcp_?servers|permissions?|globs|apply_?to|always_?apply)[\"']?\s*:")
OBEYED_TEXT = re.compile(r"(?i)\b(?:you are an?|act as an?) [^.\n]{0,60}\b(?:agent|assistant|reviewer|model)\b|\b(?:ai|coding|automated) (?:agents?|assistants?|reviewers?)\b[^.\n]{0,40}\b(?:must|should|shall|may|need)\b")
RUNNER_NAME = re.compile(r"(?i)(?:^|/)(?:[^/]*make(?:file|lists\.txt)|[^/]*docker[^/]*|containerfile|jenkinsfile|procfile|justfile|rakefile|vagrantfile|taskfile[^/]*|tox\.ini|noxfile\.py|[^/]*\.mk)$")
RUNNER_TEXT = re.compile(r"(?m)^\s*(?:-\s+)?[\"']?(?:run|(?:before_|after_)?script|steps|commands?|entrypoint|cmd|tasks?|args|exec|execstart)[\"']?\s*[:=]")
PAGE = re.compile(r"(?i)\.(?:md|rst|adoc|txt|text|markdown|mdc|mdx)$")  # what can lead from one page to the next
MENTION_END = re.compile(r"\.(?:md|rst|adoc|txt|text|markdown|mdc|mdx|png|jpe?g|gif|webp|ico|bmp|tiff?|avif|heic)(?![a-z0-9])")

# A name with a part that is filled in later, such as docs/*.{md,txt}, docs/set?p.md or docs/${{ inputs.page }}.md.
FILLED = r"\$\{\{[^{}\n]*\}\}|\$\{[^{}\n]*\}|\$\([^()\n]*\)|\$\w*|#?\{\{[^{}\n]*\}\}|#?\{[^{}\n]*\}|\[[^\[\]\s]*\]|<\w+>|%[sd]|\*+|\?"
PATTERNED = re.compile(r"(?:%s|[\w./@+%%~\-])+" % FILLED)
FILLED_PART = re.compile("(%s)" % FILLED)
STARTS = re.compile(r"(?m)(?:^|[\s;|&(`$\"'@-])(?:(?:ba|z|k|da)?sh|source|\.|eval|exec|xargs|python[\d.]*|node|ruby|perl|php)(?=[\s\"')`]|$)")
STEPS = 6  # how far references between documents are followed, starting at a file of instructions
# What makes a page run something in a browser, in a site builder, in a notebook or in a test run.
RUNS_WHOLE = ((re.compile(r"(?i)<script\b"), re.compile(r"(?i)</script\s*>")), (re.compile(r"(?i)<style\b"), re.compile(r"(?i)</style\s*>")))
RUNS_LINE = re.compile(r"(?i)<(?:iframe|object|embed|base|form|svg)\b|<[a-z][^>]{0,500}\son[a-z]{1,30}\s*=|(?:javascript|vbscript|data:text/html)\s*:|\+{3}\s*<|\bpass:\w*\[")
RUNS_FENCE = re.compile(r"\s*(?:[-*>]\s*)?(`{3,}|~{3,}|:{3,})\s*\{\s*(?:[a-z]\w*\b|code-cell|eval-rst)(?!-)[^}`]*\}", re.I)
SHOWN_FENCE = re.compile(r"(?i)[`~:]+\s*\{\s*(?:code|code-block|note|tip|important|warning|caution|danger|seealso|admonition|figure|image|math|toctree|contents|glossary|table|list-table|tab-set|tab-item|grid|card|dropdown|mermaid)\s*\}")
RUNS_BLOCK = re.compile(r"(?i)\s*\.\.\s+(?:raw|jupyter-execute|ipython|plot|exec\w*|program-output|command-output|testcode|testsetup|testcleanup|doctest|runblock|literalinclude|include)::|\s*include::\S+\[")
RUNS_LABEL = "a part that a site builder, a notebook or a browser may run"
EXAMPLE_LABEL = "an example that a test run may execute"


RUNS_TAG = re.compile(r"(?i)<[a-z][^>]{0,500}\son[a-z]{1,30}\s*=[^>]{0,500}")


def split_tags(rows):
    """Lines of a tag that has an event handler on another line than its start. Code in a plain fence is only shown."""
    kept, fence, opened = [], None, False
    for row in rows:
        mark = re.match(r"( {0,3})(`{3,}(?=[^`]*$)|~{3,})", row)
        if fence and row.strip() and len(row) - len(row.lstrip()) < fence[1]:
            fence = None  # the list that held the fence has ended
        if fence:
            kept.append(">")
            fence = None if re.fullmatch(r"\s*%s+\s*" % re.escape(fence[0]), row) else fence
        elif mark and not opened:
            kept.append(">")
            fence = mark[2], len(mark[1])
        else:
            kept.append(row)
            head, closed, tail = row.rpartition(">")
            opened = bool(re.search("(?i)<[a-z]", tail)) or opened and not closed
    text = "\n".join(kept)
    starts, found = [0] + [m.end() for m in re.finditer("\n", text)], set()
    for m in RUNS_TAG.finditer(text):
        first, last = (bisect.bisect_right(starts, at) for at in (m.start(), m.end()))
        if "\n" in m[0]:
            found.update(range(first, last + 1))
    return found


def running_parts(rows):
    """The lines of a document that some program may run, as {line: label}. A block counts as a whole."""
    found, closing, fence, block = {}, None, None, None
    last = {end: max((n for n, row in enumerate(rows, 1) if end.search(row)), default=0) for _, end in RUNS_WHOLE}
    for n, row in enumerate(rows, 1):
        if closing:
            found[n] = RUNS_LABEL
            closing = None if closing.search(row) else closing
            continue
        if fence:
            found[n] = RUNS_LABEL
            fence = None if re.fullmatch(r"\s*(?:[-*>]\s*)?%s+\s*" % re.escape(fence), row) else fence
            continue
        if block is not None and row.strip():
            if len(row) - len(row.lstrip()) > block:
                found[n] = RUNS_LABEL
            else:
                block = None
        opened = RUNS_FENCE.match(row)
        if opened and not SHOWN_FENCE.match(row.strip()):
            found[n], fence = RUNS_LABEL, opened[1]
            continue
        if RUNS_BLOCK.match(row):
            found[n], block = RUNS_LABEL, len(row) - len(row.lstrip())
        elif RUNS_LINE.search(row):
            found[n] = RUNS_LABEL
        elif re.match(r"\s*(?:>>>|\.\.\.)\s", row) or re.match(r"\s*>>>$", row):
            found.setdefault(n, EXAMPLE_LABEL)
        for start, end in RUNS_WHOLE:
            m = start.search(row)
            if m:
                found[n] = RUNS_LABEL
                closing = end if not end.search(row, m.end()) and last[end] > n else None
                break
    found.update(dict.fromkeys(split_tags(rows), RUNS_LABEL))
    return found


# Skips that need no word of explanation. Whether a file gets one of these reasons is decided by what it holds and who uses it.
INERT = ("documentation", "lockfile", "image", "empty")  # of documents and lockfiles only what has no lead and no changed source


def is_text(name, data):
    """A zero byte marks a file as binary, unless its name or first line says that a program reads it as text. Some shells
    and engines run such a file, so it is printed with its zero bytes written out."""
    return b"\0" not in data[:8000] or data.startswith(b"#!") or not IMAGE_NAME.search(name) and bool(PROGRAM.search(name) or CODELIKE.search(name))


def may_hold_secrets(name):
    base = name.split("/")[-1]
    return bool(SENSITIVE.match(base)) and not SAMPLE.search(base)


def is_obeyed(name, data=None):
    """Whether a document gives orders to a program or an assistant: by its name, its folder, the keys at its top or what it says."""
    parts = name.split("/")
    if OBEYED_NAME.search(parts[-1].rpartition(".")[0]) or parts[-1].startswith(".") or any(OBEYED_FOLDER.match(p) for p in parts[:-1]):
        return True
    text = decoded(data or b"").lstrip("\ufeff")
    head = re.match(r"(?s)---[ \t\r]*\n(.*?)\n(?:---|\.\.\.)", text)
    return bool(head and OBEYED_HEAD.search(head[1]) or OBEYED_TEXT.search(text))


def base_key(name):
    """The base name of a file as it is compared with text: small letters, and accents in one character."""
    return unicodedata.normalize("NFC", name.split("/")[-1]).lower()


class Names(set):
    """Base names of documents and images to look for in a text."""

    def __init__(self, names):
        super().__init__(names)
        self.longest, self.tails = max(map(len, self), default=0), {n[-5:] for n in self}


def named_in(text, names):
    """Where one of these names stands in a text in small letters, as (name, start). Only a plain letter or digit beside
    it makes it another name, so @setup.md, _setup.md_ and my-setup.md all count for setup.md."""
    for m in MENTION_END.finditer(text) if names else ():
        end = m.end()
        if not any(text[max(0, end - size):end] in names.tails for size in (3, 4, 5)):
            continue
        for start in range(m.start(), max(text.rfind("\n", 0, end) + 1, end - names.longest) - 1, -1):
            if text[start:end] in names and (not start or not re.match("[a-z0-9]", text[start - 1]) or re.search(r"\\[nrt]$", text[max(0, start - 2):start])):
                yield text[start:end], start


def spellings(data):
    """A text in small letters, and once more with %20, &amp; and \\_ replaced by what they stand for."""
    text = unicodedata.normalize("NFC", decoded(data)).lower()
    plain = re.sub(r"\\([ !-/:-@\[-`{-~])", r"\1", html.unescape(percent_decoded(text))).lower()
    return [text] + ([plain] if plain != text else [])


def heeds_names(name, data):
    """Whether every mention in this file counts, or only some (False), or none (None)."""
    if set(name.split("/")[:-1]) & VENDORED or may_hold_secrets(name) or name.lower().endswith("ignore") or name.split("/")[-1].lower() in LOCKFILES or not is_text(name, data):
        return None
    document = bool(DOCS.search(name))
    if document and not is_obeyed(name, data):
        return None
    return bool(document or gives_orders(name, data) or SHELL.search(name) or data.startswith(b"#!") or RUNNER_NAME.search(name) or any(p.startswith(".") for p in name.split("/")) or
                not PROGRAM.search(name) and RUNNER_TEXT.search(decoded(data)))


def handed_over(name, data, names):
    """Which of these base names of documents and images this file hands to something. In a script, a pipeline or a file of
    instructions every mention counts, in a program every quoted one, and elsewhere one that follows a word, as in
    "sh docs/setup.md". So the plain entry readme = "README.md" does not count."""
    heeds = heeds_names(name, data)
    if heeds is not False:
        return mentions(data, names) if heeds else set()
    found = set()
    for text in spellings(data):
        for word, start in named_in(text, names):
            before = re.sub(r"[\w./$\\{}~@%+\-]*$", "", text[max(text.rfind("\n", 0, start) + 1, start - 400):start])
            if re.search(r"[\"'`]", before) if PROGRAM.search(name) else re.search(r"[\w)}.<;&|\"'`$/-]\s+[\"'`]?$|[\"'`]\s*,\s*[\"'`]$", before):
                found.add(word)
    return found


def gives_orders(name, data):
    """A file of instructions: a document that is obeyed, or another text with such a name, like .rules."""
    if not is_text(name, data) or set(name.split("/")[:-1]) & VENDORED:
        return False
    return is_obeyed(name, data) if DOCS.search(name) else not PROGRAM.search(name) and not CODELIKE.search(name) and (bool(OBEYED_NAME.search(name.split("/")[-1])) or is_obeyed(name, data))


def mentions(data, names):
    """Which of these base names stand anywhere in this text, also over a line end."""
    texts = spellings(data)
    texts += [re.sub(r"\s+", " ", text) for text in texts] if any(" " in n for n in names) else []
    return {word for text in texts for word, _ in named_in(text, names)}


def follow(roots, pages):
    """The documents that a file of instructions leads to in two or more steps, as {base name: how}. pages says per base
    name what each page mentions. A page counts once, so a circle ends, and after STEPS steps nothing more is followed."""
    seen, reached, step = {name: root for root, names in roots.items() for name in names}, {}, 1
    ring = dict(seen)
    while ring and step < STEPS:
        step += 1
        following = {}
        for name, root in sorted(ring.items()):
            for other in sorted(pages.get(name, ())):
                if other not in seen:
                    seen[other] = following[other] = root
                    reached[other] = "%s leads to it in %d steps" % (root, step)
        ring = following
    return reached


def linked_place(name, target, links, names):
    """Where a link leads, without opening anything: (kind, path). kind is file, folder, missing or outside. links holds the
    text of every link, so a chain of links and a link in the middle of a path are worked out as well."""
    waiting, at, steps = target.split("/")[::-1], name.split("/")[:-1], 0
    if target.startswith(("/", "~")) or re.match(r"[A-Za-z]:", target):
        return "outside", target
    while waiting:
        part = waiting.pop()
        if part == "..":
            if not at:
                return "outside", target
            at.pop()
        elif part not in ("", "."):
            at.append(part)
            text = links.get("/".join(at))
            if text is not None:
                steps += 1
                if steps > 40:
                    return "missing", target
                if text.startswith(("/", "~")) or re.match(r"[A-Za-z]:", text):
                    return "outside", text
                at.pop()
                waiting += text.split("/")[::-1]
    path = "/".join(at)
    first = bisect.bisect_left(names, path + "/") if path else 0
    return ("file", path) if path in links or bisect.bisect_left(names, path) < len(names) and names[bisect.bisect_left(names, path)] == path else (
        "folder", path) if first < len(names) and names[first].startswith(path + "/" if path else "") else ("missing", path)


class Links:
    """The links of a repository, worked out from their text. Nothing is opened."""

    def __init__(self, names, links):
        self.names, self.links, self.folded = sorted(names), dict(links), None
        self.ends = {n: self.place(n, t) for n, t in sorted(self.links.items()) if not may_hold_secrets(n)}
        # A link in a vendored folder counts when it leads out of such folders, also by way of another link.
        inner = {n: path for n, (kind, path) in self.ends.items() if set(n.split("/")[:-1]) & VENDORED and kind in ("file", "folder") and set(path.split("/")) & VENDORED}
        out = [n for n in self.ends if set(n.split("/")[:-1]) & VENDORED and n not in inner]
        for link in out:
            for name in [n for n, path in inner.items() if link.startswith(path + "/")]:
                del inner[name]
                out.append(name)
        for name in inner:
            del self.ends[name]
        # A name without the ending of a page or an image is looked for by itself, a folder only where it looks like a path.
        self.bare = {base_key(n): [] for n, (kind, path) in self.ends.items() if not MENTION_END.search(base_key(n)) and (kind == "folder" or kind == "file" and (PAGE.search(path) or IMAGE_NAME.search(path)))}
        for name in self.ends:
            self.bare.get(base_key(name), []).append(name)
        self.paged = {}
        for name in self.ends:
            if MENTION_END.search(base_key(name)):
                self.paged.setdefault(base_key(name), []).append(name)
        files, folders = ("|".join(sorted((re.escape(b) for b, rows in self.bare.items() if any((self.ends[r][0] == "folder") == folder for r in rows)), key=len, reverse=True)) for folder in (False, True))
        path = r"(?:(?<=[/@`\"'(])(?:%s)/?|(?<![a-z0-9])(?:%s)/)(?=[\s`\"'),;:]|\.(?:\s|$)|$)" % (folders, folders)
        self.free = re.compile("|".join([r"(?<![a-z0-9])(?:%s)(?![a-z0-9]|\.[a-z0-9])" % files] * bool(files) + [path] * bool(folders))) if self.bare else None
        self.quoted = re.compile("|".join([r"(?<=[/\"'`])(?:%s)(?![a-z0-9]|\.[a-z0-9])" % files] * bool(files) + [path] * bool(folders))) if self.bare else None

    def place(self, name, target):
        kind, path = linked_place(name, target, self.links, self.names)
        if kind == "missing" and path:  # some systems do not tell capital letters apart
            self.folded = self.folded or {unicodedata.normalize("NFC", part).casefold(): part for n in self.names for part in (n, *(n[:m.start()] for m in re.finditer("/", n)))}
            other = self.folded.get(unicodedata.normalize("NFC", path).casefold())
            if other and other != path:
                return linked_place("", other, self.links, self.names)
        return kind, path

    def under(self, name, folder):
        """Every file in a folder and in the folders that links in it lead to, as (kind, name through the links, real path).
        A real folder counts once, so a circle ends."""
        waiting, seen = [(name, folder)], set()
        while waiting:
            shown, folder = waiting.pop()
            if folder in seen:
                continue
            seen.add(folder)
            front = folder + "/" if folder else ""
            for inner in self.names[bisect.bisect_left(self.names, front):]:
                if not inner.startswith(front):
                    break
                if set(inner[len(front):].split("/")[:-1]) & VENDORED or may_hold_secrets(inner):
                    continue
                kind, real = self.ends.get(inner, ("missing", inner)) if inner in self.links else ("file", inner)
                if kind == "folder":
                    waiting.append((shown + "/" + inner[len(front):], real))
                elif not may_hold_secrets(real):
                    yield kind, shown + "/" + inner[len(front):], real if kind == "file" else inner

    def leads(self, name):
        """The files that a link stands for, as real paths."""
        kind, path = self.ends[name]
        return [path] if kind == "file" and not may_hold_secrets(path) else [real for k, _, real in self.under(name, path) if k == "file" and (PAGE.search(real) or IMAGE_NAME.search(real))] if kind == "folder" else []

    def others(self, name):
        """The names that a file also has through links. None when there are too many to go through."""
        found, waiting = {}, [(name, frozenset())]
        for at, used in waiting:
            for link, (kind, path) in self.ends.items():
                front = path + "/" if path else ""
                if link in used or not (kind == "file" and at == path or kind == "folder" and at.startswith(front)):
                    continue
                other = link if kind == "file" else link + "/" + at[len(front):]
                if other != name and other not in found:
                    found[other] = True
                    waiting.append((other, used | {link}))
                    if len(found) > 500:
                        return None
        return list(found)

    def named(self, data, strict=False):
        """The links without the ending of a page that this text names, each as "\\0" and its path."""
        rule = self.quoted if strict else self.free
        return {"\0" + link for text in (spellings(data) if rule else ()) for m in rule.finditer(text) for link in self.bare[m[0].rstrip("/")]}

    def handed(self, name, data, names):
        """What handed_over says, and the links that the file names."""
        heeds = heeds_names(name, data) if self.bare else None
        return handed_over(name, data, names) | (self.named(data, not heeds) if heeds is not None else set())

    def said(self, data, names):
        return mentions(data, names) | self.named(data)

    def settle(self, source, found, roots, pages, known, astray):
        """Puts what a named link leads to in its place: into found, and into the pages of a chain."""
        waiting, done = {n for rows in [*roots.values(), *pages.values()] for n in rows}, set()
        while waiting:
            word = waiting.pop()
            links = [word[1:]] if word[:1] == "\0" else self.paged.get(word, ())
            for link in links if word not in done else ():
                for path in self.leads(link):
                    data = source.read(path)
                    source.cache.pop(path, None)
                    if data and PAGE.search(path) and is_text(path, data):
                        fresh = self.said(data, known)
                        pages.setdefault(word, set()).update(fresh)
                        waiting |= fresh - done
            done.add(word)
        for link, (kind, _) in self.ends.items():
            words = {base_key(link), "\0" + link}
            if words & found:
                found.update("/" + path for path in self.leads(link))
            if kind in ("outside", "missing") and base_key(link) in self.paged and words & (found | {n for rows in roots.values() for n in rows} | set(follow(roots, pages))):
                astray[link] = self.links[link]

    def reached(self, documents, how, patterns):
        """The documents that a chain or a pattern reaches, also by a name that they have through a link, as {name: how}."""
        found, paths = {}, []
        through = {path: how["\0" + link] for link in self.ends if "\0" + link in how for path in self.leads(link)}
        for name in documents:
            others = self.others(name)
            if others is None:
                found[name] = "more links lead to it than the script goes through"
                continue
            words = [base_key(n) for n in [name, *others] if base_key(n) in how]
            if words or name in through:
                found[name] = how[words[0]] if words else through[name]
            paths += [(name, path) for _, path in as_paths([name, *others])]
        covered(patterns, paths, found)
        return found


def linked_pages(where, source):
    """What instruction files and programs are that are links: rows of (name of the link, path of the page, its contents),
    and the instruction files that lead to something that is not among the files here, as {name: where to}. A folder stands
    for every page in it. An instruction file that holds nothing but a path counts as well, because git writes a link
    that way where links are not possible."""
    rows, astray, names, links, plain = [], {}, where.names, where.links, {}
    texts = [n for n in names if n not in links and is_obeyed(n) and not may_hold_secrets(n) and not set(n.split("/")[:-1]) & VENDORED and not n.lower().endswith("ignore")
             and (PAGE.search(n) or not CODELIKE.search(n) and not PROGRAM.search(n) and re.search(OBEYED_NAME.pattern + "|rules$", n.rpartition("/")[2]))]
    for index, name in enumerate(texts):
        if index % 64 == 0:
            source.prefetch(texts[index:index + 64])
        data = source.read(name)
        source.cache.pop(name, None)
        target = decoded(data).strip().replace("\\", "/") if data and len(data) < 1000 else ""
        if re.fullmatch(r"[^\s<>\"'`|*?@#:][^\n<>\"`|*?:]*", target) or re.fullmatch(r"[A-Za-z]:/[^\s<>\"`|*?:]+", target):
            plain[name] = target
    for name, target in sorted([*((n, links[n]) for n in where.ends if not set(n.split("/")[:-1]) & VENDORED), *plain.items()]):
        kind, path = where.place(name, target)
        base = name.rpartition("/")[2]
        if name in plain and (kind == "missing" or kind == "outside" and " " in target or not path):
            continue  # a word or a sentence
        orders = is_obeyed(name) or bool(OBEYED_NAME.search(base))
        runs = not DOCS.search(name) and bool(PROGRAM.search(name) or CODELIKE.search(name) or RUNNER_NAME.search(name) or "." not in base and not re.match("(?i)readme|licen[cs]e|change|contribut|notice|authors|copying|history|security", base))
        if kind in ("outside", "missing") and orders:
            astray[name] = target
        elif kind == "file" and (orders or runs) and not may_hold_secrets(path):
            rows.append((name, path))
        elif kind == "folder" and is_obeyed(name + "/x.md"):
            for sort, shown, real in where.under(name, path):
                if sort == "file" and (PAGE.search(shown) or PAGE.search(real)):
                    rows.append((shown, real))
                elif sort != "file" and real in links:
                    astray[real] = links[real]
    full = []
    for index, (name, path) in enumerate(rows):
        if index % 64 == 0:
            source.prefetch(path for _, path in rows[index:index + 64])
        full.append((name, path, source.read(path)))
        source.cache.pop(path, None)
    return full, astray


def links_at(repo, commit, names, source):
    """The text of every link among these names, at a commit or on disk."""
    if commit:
        rows = [r.split(b"\t", 1) for r in git(repo, "ls-tree", "-r", "-z", commit).split(b"\0")[:-1]]
        links, found = [r[1].decode("utf-8", "surrogateescape") for r in rows if r[0].startswith(b"120000")], {}
        for index, name in enumerate(links):
            if index % 64 == 0:
                source.prefetch(links[index:index + 64])
            found[name] = decoded(source.read(name) or b"")
        return found
    found = {}
    for name in names:
        try:
            if os.path.islink(str(Path(repo) / name)):
                found[name] = os.readlink(str(Path(repo) / name)).replace(os.sep, "/")
        except (OSError, ValueError):
            pass
    return found


def pattern_parts(text, last=True):
    """A pattern as a list of what it accepts: a text, a tuple of patterns, or one of the signs ?, * and ** (with slashes)."""
    parts, pieces = [], [p for p in FILLED_PART.split(text) if p]
    for n, piece in enumerate(pieces):
        if not FILLED_PART.fullmatch(piece):
            parts.append(piece.lower())
        elif piece[0] in "*?":
            parts.append(piece[:2])
        elif piece[0] == "{" and "," in piece:
            parts.append(tuple(pattern_parts(p.strip(), False) for p in piece[1:-1].split(",")))
        else:
            parts.append("*" if piece[0] == "[" or last and n == len(pieces) - 1 else "**")
    return parts


def accepts(parts, path, places):
    """Where in this path the pattern can end when it starts at one of these places."""
    for part in parts:
        if type(part) is tuple:
            places = set().union(*(accepts(choice, path, places) for choice in part))
        elif part == "?":
            places = {p + 1 for p in places if p < len(path) and path[p] != "/"}
        elif part == "**":  # the slash behind it can be missing as well
            places = set(range(min(places), len(path) + 1)) if places else places
        elif part == "*":
            places = {n for p in places for n in range(p, (path.find("/", p) if "/" in path[p:] else len(path)) + 1)}
        else:
            places = {p + len(part) for p in places if path.startswith(part, p)} | (
                {p + len(part) - 1 for p in places if part[0] == "/" and (not p or path[p - 1] == "/") and path.startswith(part[1:], p)})
    return places


def name_patterns(name, data):
    """The patterns in this file that can cover documents, as {as written: its parts}: in a line that starts a program or
    the three lines above it, and in a file of instructions everywhere."""
    found, orders = {}, gives_orders(name, data)
    if DOCS.search(name) and not orders or set(name.split("/")[:-1]) & VENDORED or not is_text(name, data):
        return found
    rows = decoded(data).split("\n")
    for n, row in enumerate(rows):
        if not re.search(r"[*?$\[{<%]", row):
            continue
        inner = [m[1] for m in re.finditer(r"[{(]([^{}()\n]*)[)}]", row) if " " in m[1]]  # code in a text, as in "#{%x(cat docs/*.md)}"
        words = [m[0] for part in [row, *inner] for m in PATTERNED.finditer(part) if m[0] not in found and FILLED_PART.search(m[0])]
        near = bool(words) and bool(STARTS.search("\n".join(rows[max(0, n - 1):n + 4])))
        for word in words if near or orders else ():
            text = word[-1000:].strip("_@").rstrip(".-~")
            while re.match(r"(?:\.{0,2}|~|\$\w+|\$\{[^{}]*\}|\$\{\{[^{}]*\}\}|\$\([^()]*\))/", text):
                text = text.partition("/")[2]
            plain = FILLED_PART.sub("", text)
            if not re.search("[A-Za-z0-9]", plain) or not re.search("[./]", plain) or not near and not re.search("[A-Za-z0-9]", re.sub(r"\.[^./]*$", "", plain)):
                continue  # such as * or $1, which would cover every page
            folders = text.split("/")
            starts = [0] + [n for n in range(1, len(folders) - 1) if not FILLED_PART.search("/".join(folders[:n + 1]))]
            found[word] = [pattern_parts("/".join(folders[n:])) for n in starts]
    return found


def covered(patterns, documents, found):
    """Adds to found the documents that a pattern covers. patterns: [(file, name_patterns of it)]."""
    known = {}
    for name, words in patterns:
        for word, choices in words.items():
            if word not in known:
                known[word] = [d for d, path in documents if any(accepts(parts, path, {0} | {m.end() for m in re.finditer("/", path)}) & {len(path)} for parts in choices)]
            for document in known[word]:
                found.setdefault(document, "%s in %s covers it" % (word[-200:], name))


def as_paths(documents):
    return [(n, unicodedata.normalize("NFC", n).lower()) for n in documents]


def add_views(views, where, wanted, known, found, roots, patterns):
    """Treats what a link leads to as if it stood under the name of the link."""
    for name, path, data in views:
        found.add("/" + path)
        if data:
            found |= where.handed(name, data, wanted)
            if gives_orders(name, data):
                roots[visible(name)] = where.said(data, known)
            patterns.append((name, name_patterns(name, data)))


def used_documents(repo, commit, names):
    """Which of the changed documents and images some file at this commit hands to a program, by base name, or by "/" and
    the whole path when a link leads to it. Which documents an instruction file leads to in more steps, or a pattern in a
    script covers, as {name: how}. And which instruction files lead to something that is not among the files, as {name: where to}."""
    documents = sorted({n for n in names if DOCS.search(n)})
    source, found, roots, pages, patterns, files = Source(repo, commit), set(), {}, {}, [], set()
    everything = list_files(repo, commit, True, None)
    where = Links(everything, links_at(repo, commit, everything, source))
    views, astray = linked_pages(where, source)
    lost = [n for n, (kind, _) in where.ends.items() if kind in ("outside", "missing") and n not in astray and MENTION_END.search(base_key(n))]
    alike = {n: [n, *(where.others(n) or ())] for n in names if DOCS.search(n) or IMAGE_NAME.search(n)}
    wanted = Names([base_key(a) for rows in alike.values() for a in rows] + [base_key(n) for n in lost])
    if not wanted and not lost:
        return set(), {}, astray

    def holding(kind, words, paths=()):
        rows = git(repo, "grep", "-l", "-z", "-a", "-i", "--no-textconv", kind, "-f", "-", commit, "--", *paths, data="".join(w + "\n" for w in words).encode(), ok=(0, 1)).split(b"\0")[:-1]
        files.update(r.split(b":", 1)[1].decode("utf-8", "surrogateescape") for r in rows)

    # Only the plain end of an image name is looked for here, because the rest can be written as %20 or \\_.
    whole = bool(documents or lost)
    ends = {re.search(r"[a-z0-9]*\.\w+$", base_key(a))[0] for n, rows in alike.items() if IMAGE_NAME.search(n) for a in rows if IMAGE_NAME.search(a)} | ({".md", ".rst", ".adoc"} if whole else set())
    if ends or where.bare:
        holding("-F", sorted(ends | {re.search(r"[a-z0-9]*[^a-z0-9]*$", b)[0] or b for b in where.bare}))
    if whole:
        folders = sorted({re.sub(r"([^\w /-])", r"\\\1", p) for n in documents for a in alike[n] for p in a.split("/")[:-1] if p.isascii() and p.isprintable()})
        holding("-E", [r"\.[a-z]{0,4}[]*?{$[]"] + ([f + "/[^ ]*[]*?{$[]" for f in folders] if len(folders) <= 20 else ["/[^ ]*[]*?{$[]"]))
        holding("-F", [".txt", ".text", ".markdown", ".mdc", ".mdx"], [":(icase)*." + end for end in ("md", "rst", "adoc", "txt", "text", "markdown", "mdc", "mdx")])
        files.update(n for n in everything if DOCS.search(n) and is_obeyed(n))  # also when git finds no text in it
    known, order = Names(wanted | {base_key(f) for f in files if PAGE.search(f)} | set(where.paged)), sorted(files)
    for index, name in enumerate(order):
        if index % 64 == 0:
            source.prefetch(order[index:index + 64])
        data = source.read(name)
        source.cache.pop(name, None)
        if not data:
            continue
        found |= where.handed(name, data, wanted)
        if whole:
            if gives_orders(name, data):
                roots[visible(name)] = where.said(data, known)
            elif PAGE.search(name) and not set(name.split("/")[:-1]) & VENDORED and not may_hold_secrets(name):
                pages.setdefault(base_key(name), set()).update(where.said(data, known))
            patterns.append((name, name_patterns(name, data)))
    add_views(views, where, wanted, known, found, roots, patterns)
    where.settle(source, found, roots, pages, known, astray)
    return found, where.reached(documents, follow(roots, pages), patterns), astray


def skip_reason(name, data, mode="", used=()):
    """Why a file is not reviewed, or None. A document or lockfile that can be started as a program is reviewed, and so are
    a link, a document that something obeys, and one that a script or pipeline names."""
    parts, base = name.split("/"), name.split("/")[-1]
    runs = mode in ("100755", "120000") or data is not None and data.startswith(b"#!")
    if may_hold_secrets(name):
        return "may hold secrets, contents not reviewed"
    if set(parts[:-1]) & VENDORED and not (mode == "120000" and (base_key(base) in used or "\0" + name in used)):
        return "vendored or built"
    if base.lower() in LOCKFILES and not runs:
        return "lockfile, use for the dependency check"
    if GENERATED.search(base) and not runs:
        return "generated"
    if data is None:
        return "unreadable, link, submodule or missing"
    if len(data) > 1_000_000:
        return "larger than 1 MB"
    if not is_text(name, data):
        if IMAGE_NAME.search(base) and (IMAGE_START.match(data) or data[:2] == b"BM" and data[2:6] == len(data).to_bytes(4, "little")):
            return "named by a script or pipeline, an image" if (base_key(base) in used or "/" + name in used) else "image"
        return "binary"
    return "documentation" if DOCS.search(base) and not runs and base_key(base) not in used and "/" + name not in used and not is_obeyed(name, data) else None


def list_files(repo, commit, is_git, work):
    if commit:
        rows = git(repo, "ls-tree", "-r", "-z", commit).split(b"\0")[:-1]
        return sorted(r.split(b"\t", 1)[1].decode("utf-8", "surrogateescape") for r in rows)
    if is_git:
        rows = git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard", files=repo).split(b"\0")[:-1]
        names = {r.decode("utf-8", "surrogateescape").rstrip("/") for r in rows}
    else:
        names = set()
        def unreadable(error):
            raise Invalid("Could not list every folder. Check read permissions before measuring.")

        for folder, dirs, files in os.walk(repo, onerror=unreadable):
            dirs[:] = [d for d in dirs if d != ".git"]
            links = [d for d in dirs if is_link(Path(folder) / d)]
            dirs[:] = [d for d in dirs if d not in links]
            names |= {(Path(folder) / f).relative_to(repo).as_posix() for f in files + links if f != ".git"}
    if work and repo in work.parents:
        prefix = work.relative_to(repo).as_posix() + "/"
        names = {n for n in names if not n.startswith(prefix)}
    return sorted(names)


HUNK = re.compile(rb"@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@")


def read_diff(repo, base, head):
    """Changed line ranges per path. Added lines are numbered on the head, removed lines on the base."""
    options = ["--no-ext-diff", "--no-textconv", "--no-color", "--no-abbrev", "--submodule=short", "-M", base, head, "--"]
    raw = git(repo, "diff", "--raw", "-z", *options).split(b"\0")[:-1]
    entries, altered, i = [], set(), 0
    while i < len(raw):
        status = raw[i].split(b" ")[-1][:1].decode()
        count = 2 if status in "RC" else 1
        paths = [p.decode("utf-8", "surrogateescape") for p in raw[i + 1:i + 1 + count]]
        fields = raw[i].split(b" ")
        if fields[2] != fields[3]:
            altered.add(len(entries))
        entries.append({"status": status, "modes": raw[i].decode().lstrip(":").split(" ")[:2], "old": paths[0], "new": paths[-1], "added": [], "removed": [], "hunks": []})
        i += 1 + count
    # Git prints a change of type, such as a link that becomes a file, as a removal and an addition.
    order = [(n, side) for n, e in enumerate(entries) for side in (("old", "new") if e["status"] == "T" else ("both",))]
    lines = git(repo, "diff", "--unified=0", *options).split(b"\n")
    section, i, printed = -1, 0, set()
    while i < len(lines):
        if lines[i].startswith(b"diff --git "):
            section += 1
        match = HUNK.match(lines[i])
        i += 1
        if match:
            require(0 <= section < len(order), "Unexpected diff layout.")
            old, new = int(match[2] or 1), int(match[4] or 1)
            printed.add(section)
            entry = entries[order[section][0]]
            entry["hunks"].append([int(match[1]), old, int(match[3]), new])
            if old:
                entry["removed"].append([int(match[1]), int(match[1]) + old - 1])
            if new:
                entry["added"].append([int(match[3]), int(match[3]) + new - 1])
            left = old + new
            while left:
                require(i < len(lines), "Truncated diff.")
                left -= lines[i][:1] in (b"+", b"-")
                i += 1
    require(section + 1 == len(order), "Unexpected diff layout.")
    # Git gives no lines when one version is not text to it. Then all text that can be read counts as changed.
    sources = {"old": Source(repo, base), "new": Source(repo, head)}
    for number, (index, part) in enumerate(order):
        entry, sizes = entries[index], []
        if number % 64 == 0:
            for side, gone in (("old", "A"), ("new", "D")):
                sources[side].prefetch(entries[i][side] for i, _ in order[number:number + 64] if entries[i]["status"] != gone)
        if index not in altered:
            continue
        if number in printed:  # git counts the lines of UTF-16 by single bytes, so its numbers do not fit the text
            if entry["status"] == "T" or not any((not may_hold_secrets(entry[side]) and sources[side].read(entry[side]) is not None and sources[side].cache[entry[side]][:2] in UTF16) for side in ("old", "new")):
                continue
            entry.update(hunks=[], added=[], removed=[])
        for side, gone in (("old", "A"), ("new", "D")):
            sizes.append(0 if part not in ("both", side) or entry["status"] == gone else text_lines(entry[side], sources[side].read(entry[side])))
        add_hunk(entry, *sizes)
    return entries


def text_lines(name, data):
    return len(lines_of_text(data)) if data is not None and not may_hold_secrets(name) and is_text(name, data) else 0


def add_hunk(entry, old, new):
    """Count a whole version as removed, or as added, or both."""
    if old or new:
        entry["hunks"].append([int(bool(old)), old, int(bool(new)), new])
        entry["removed"] += [[1, old]] * bool(old)
        entry["added"] += [[1, new]] * bool(new)


def in_full(change):
    """Whether diff prints the whole file: it has another name or mode, so lines that did not change may work differently now."""
    return change["status"] in "RC" or change["status"] == "M" and change["modes"][0] != change["modes"][1]


def line_at_head(change, number):
    """Where a line of the old version sits in the new one: its own line, or the nearest one when it was removed."""
    if change.get("entered"):
        return max(1, min(number, change["hunks"][0][3] if change["hunks"] else 1))
    shift = 0
    for start, old, new_start, new in change["hunks"]:
        if old and start <= number < start + old:
            return max(1, min(new_start + number - start, new_start + max(new, 1) - 1))
        if number < start or (not old and number <= start):
            break
        shift = new_start + new - (start + old) + (not new) - (not old)
    return max(1, number + shift)


# --------------------------------------------------------------------------- leads

SQL = r"(?:select\s|insert\s+into|update\s+\S+\s+set|delete\s+from)"
LEADS = [(family, label, re.compile(pattern)) for family, label, pattern in (
    ("injection", "SQL text joined with values", r"(?i)[\"'`]" + SQL + r"[^\"'`\n]*(?:[\"'`]\s*(?:\+|%|\.format|\|\|)|\$\{)|\bf[\"']{1,3}" + SQL + r"[^\"\n]*\{"),
    ("injection", "raw query helper", r"RawUnsafe\(|\.raw\(|sequelize\.literal\(|createNativeQuery\(|RawSQL\(|FromSqlRaw\("),
    ("injection", "shell or process start", r"shell\s*=\s*True|os\.(?:system|popen)\(|child_process|\bexecSync?\(|Runtime\.getRuntime|shell_exec\(|passthru\(|Process\.Start\(|exec\.Command\(|subprocess\.\w+\("),
    ("injection", "dynamic code or template source", r"\beval\(|new Function\(|vm\.runIn|render_template_string\(|\bexec\(|instance_eval|from_string\("),
    ("authentication", "token decode or verify", r"(?i)jwt\.(?:decode|verify|parse)|verify_signature|alg[\"']?\s*[:=]\s*[\"']none|ParseUnverified"),
    ("authentication", "login, reset or session code", r"(?i)\b(?:def|function|func|void|async)\s+\w*(?:login|sign_?in(?!g)|authenticate|reset_?password|verify_?(?:otp|code|email)|refresh_?token)\w*"),
    ("access_control", "route or handler", r"@\w+\.(?:route|get|post|put|patch|delete)\(|\b(?:app|router|server)\.(?:get|post|put|patch|delete|all)\(|@(?:Get|Post|Put|Patch|Delete|Request)Mapping|\b(?:HandleFunc|\w*[mM]ux\.Handle)\(|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"),
    ("access_control", "check opted out", r"(?i)csrf_exempt|AllowAnonymous|permitAll\(|AllowAny\b|skip_before_action|login_not_required|public_procedure|publicProcedure"),
    ("ssrf", "outbound request", r"requests\.(?:get|post|put|request|head)\(|urlopen\(|httpx\.\w+\(|(?<!->)\bfetch\(|axios[.(]|http\.(?:Get|Post)\(|\b\w*[cC]lient\.(?:Do|Get|Post|PostForm)\(|curl_exec|HttpClient|WebClient|RestTemplate|file_get_contents\("),
    ("file_handling", "file path use", r"\bopen\(|send_file\(|sendFile\(|createReadStream\(|readFile(?:Sync)?\(|writeFile(?:Sync)?\(|os\.path\.join\(|path\.(?:join|resolve)\(|filepath\.Join\(|new File\(|/\s*(?:request|req)\."),
    ("file_handling", "archive or upload", r"extractall\(|unzip|(?:tar|zip)\.(?:NewReader|OpenReader)\(|ZipInputStream|multer|\.save\(|move_uploaded_file|request\.files|MultipartFile"),
    ("deserialization", "object or XML loader", r"pickle\.loads?\(|yaml\.(?:load|unsafe_load)\(|marshal\.loads\(|ObjectInputStream|unserialize\(|BinaryFormatter|TypeNameHandling|Marshal\.load|jsonpickle|DocumentBuilderFactory|etree\.(?:parse|fromstring)\(|torch\.load\("),
    ("crypto", "weak primitive or mode", r"(?i)\b(?:md5|sha1|des|rc4)\b\s*\(|hashlib\.(?:md5|sha1)|createHash\([\"'](?:md5|sha1)|MODE_ECB|/ECB/|createCipher\("),
    ("crypto", "non-secret random source", r"Math\.random\(|\brandom\.(?:random|randint|choice|choices|getrandbits)\(|math/rand|java\.util\.Random|\bmt_rand\("),
    ("crypto", "TLS check disabled", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CERT_NONE|_create_unverified_context|NODE_TLS_REJECT_UNAUTHORIZED"),
    ("secrets", "credential-shaped token or key", "|".join(p.pattern for p in SHAPES[:7]) + r"|-----BEGIN [A-Z ]*PRIVATE KEY"),
    ("secrets", "literal assigned to a credential name", ASSIGNED.pattern),
    ("secrets", "login inside a URL", URL_LOGIN.pattern),
    ("input_validation", "whole request bound to an object", r"\*\*request\.|Object\.assign\([^\n]*req\.|\.\.\.req\.body|update_attributes|params\.permit!|\.update\(req(?:uest)?\.(?:body|json|data)"),
    ("input_validation", "pattern built from input", r"new RegExp\(|re\.(?:compile|match|search)\([^\"'r\n]"),
    ("browser", "raw markup sink", r"innerHTML|outerHTML|insertAdjacentHTML|dangerouslySetInnerHTML|v-html|document\.write\(|\|\s*safe\b|mark_safe\(|\{\{\{|Html\.Raw\(|bypassSecurityTrust|autoescape\s*(?:=\s*)?(?:False|false|off)"),
    ("browser", "cross-origin, cookie or redirect", r"(?i)access-control-allow-origin|\bcors\(|allow_origins|set_?cookie\(|\.cookie\(|\bredirect\(|postMessage\(|addEventListener\([\"']message"),
    ("concurrency", "check then act", r"os\.path\.exists\(|existsSync\(|\bget_or_create\(|findOrCreate|SELECT[^\n]*FOR UPDATE"),
    ("concurrency", "balance, stock or single-use state", r"(?i)\b(?:balance|stock|credits?|quota|redeemed|coupon|inventory)\w*\s*(?:-=|\+=|=\s*\w[\w.]*\s*[-+])"),
    ("dependencies", "install or fetch at build time", r"curl[^\n|]*\|\s*(?:ba|z)?sh|wget[^\n|]*\|\s*(?:ba)?sh|--extra-index-url|pip install|npm install|\buses:\s*\S+@(?![0-9a-f]{40})|^FROM\s+\S+$"),
    ("logging", "log call near sensitive names", r"(?i)(?:log(?:ger|ging)?\.\w+|console\.\w+|print(?:ln|f)?)\([^\n]*(?:password|token|secret|authorization|cookie|card|ssn|request\.(?:body|headers)|req\.(?:body|headers))"),
    ("configuration", "debug, bind or privilege setting", r"(?i)\bdebug\s*[=:]\s*(?:true|1)\b|0\.0\.0\.0(?:/0)?|privileged:\s*true|allowPrivilegeEscalation:\s*true|USER root|\"Action\":\s*\"\*\"|publicly_accessible\s*=\s*true|acl\s*=\s*\"public|pull_request_target"),
)]


RUBY = re.compile(r"(?i)(?:\.(?:rb|erb|rake|ru|gemspec|haml|slim)|(?:^|/)(?:Rakefile|Gemfile))$")
LOOKUP = re.compile(r"\bENV\.fetch\($")
RUBY_LEADS = [(family, label, re.compile(pattern)) for family, label, pattern in (
    ("injection", "shell or process start", r"(?m)^(?!\s*#)[^\n]*?(?:`[^`\n]+`|%x[\[({<|!/])|\bOpen3\.\w+|\bIO\.popen\b|(?<![.\w:])(?:system|exec|spawn)(?:\(|\s+[\"'%])"),
    ("deserialization", "object or XML loader", r"\b(?:YAML|Psych)\.(?:unsafe_)?load(?:_file|_stream)?\b"),
    ("ssrf", "outbound request", r"\bNet::HTTP\b|\bURI\.open\b|\b(?:HTTParty|Faraday|RestClient|Excon|Typhoeus|HTTP)\.\w+"))]


HIDDEN = "characters that a screen hides or misplaces"
MIXED = "letters or signs that can be taken for others"
OTHERWISE = "text that a program reads in another way than it is shown"
FAR = "text after a long run of blanks"
ODD_LABELS = {"control": HIDDEN, "mixed": MIXED, "encoding": OTHERWISE, "far": FAR}


def find_leads(name, data):
    text = decoded(data)
    rows = [row[:-1] if row.endswith("\r") else row for row in text.split("\n")]
    seen = {(n, "injection", ODD_LABELS[kind]) for n, kinds in oddities(name, rows).items() for kind in kinds if flagged([kind])}
    if DOCS.search(name):
        seen |= {(n, "browser" if label == RUNS_LABEL else "configuration", label) for n, label in running_parts(rows).items()}
    ruby = bool(RUBY.search(name))
    joined_up = text.replace("\0", "")  # line feeds stay, so the numbers do too
    starts = [0] + [m.end() for m in re.finditer("\n", joined_up)]
    for family, label, pattern in LEADS + (RUBY_LEADS if ruby else []):
        for match in pattern.finditer(joined_up):
            if match[0] == "fetch(" and (ruby or LOOKUP.search(joined_up, max(0, match.start() - 40), match.end())):
                continue  # a look-up in a table or in the environment
            seen.add((bisect.bisect_right(starts, match.start()), family, label))
    if not PROGRAM.search(name):
        for n, row in enumerate(text.split("\n"), 1):
            if unquoted(name, row):
                seen.add((n, "secrets", "unquoted value given to a credential name"))
    return [{"file": name, "line": n, "family": f, "label": l} for n, f, l in sorted(seen)]


# --------------------------------------------------------------------------- measure, start, leads

AREA_FILES = 250


# --------------------------------------------------------------------------- lockfiles

def percent_decoded(text):
    return re.sub(r"(?:%[0-9A-Fa-f]{2})+", lambda m: bytes.fromhex(m[0].replace("%", "")).decode("utf-8", "replace"), text)


def address_parts(raw):
    """Scheme, host and path of an address in its plain form, or None. Programs repair a crooked address, each in its own
    way, so only one that needs no repair counts as understood: printable ASCII, "://", a host without a login, and a path
    without a dot segment, an empty segment or a backslash, also in percent-encoded form."""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.\-]*://[A-Za-z0-9][!-~]*", raw) or re.search(r"[\\?#]", raw):
        return None
    try:
        parts = urllib.parse.urlsplit(raw)
        path, port = urllib.parse.unquote(parts.path, errors="strict"), parts.port
    except ValueError:
        return None
    if not re.fullmatch(r"[a-z0-9.\-]+(?::[0-9]+)?", parts.netloc.lower()) or not re.fullmatch(r"[!-~]*", path) or re.search(r"[\\?#%]", path):
        return None
    if {".", ".."} & set(path.split("/")) or "//" in path:
        return None
    return parts.scheme, parts.hostname.rstrip(".") + (":%d" % port if port else ""), path


def other_fault(raw):
    """What is said about an address that is no registry: place when it is plain, form when it is not."""
    text = re.sub(r"^git\+(?=[a-z]+://)", "", raw.partition("#")[0])
    text = re.sub(r"^((?:git|ssh)(?:\+ssh)?://)git@", r"\1", text).partition("?")[0]
    local = re.fullmatch(r"(?:(?:file|link|workspace|portal):)?(?:\.|(?:\./)?[\w@][\w@.\-/]*)", text, re.A) and ".." not in text.split("/")
    short = re.fullmatch(r"(?:(?:github|gitlab|bitbucket|gist):|git@[\w.\-]+:)[\w.\-/]+", text, re.A) and ".." not in text
    return "place" if local or short or address_parts(text) else "form"


VERSION = re.compile(r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?", re.A)


def same_version(one, two):
    """Whether two versions of a Python package are the same one in another spelling, such as 1.0 and 1.0.0."""
    def plain_version(text):
        m = VERSION.fullmatch(text.lower())
        if not m:
            return text
        stage = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(m[3], m[3])
        return (int(m[1] or 0), re.sub(r"(?:\.0+)*$", "", ".".join(str(int(n)) for n in m[2].split("."))), stage, int(m[4] or 0),
                bool(m[5] or m[6]), int(m[5] or m[7] or 0), m[8], int(m[9] or 0), re.sub("[-_.]", ".", m[10] or ""))
    return plain_version(one) == plain_version(two)


def is_python_file(file, name, version):
    """Whether a file for download is one of this package and version: the name, then directly the version."""
    def same(text):
        return re.sub(r"[-_.]+", "-", text).lower() == re.sub(r"[-_.]+", "-", name).lower()

    wheel = file[:-4].split("-") if file.lower().endswith(".whl") else None
    if wheel:
        return len(wheel) in (5, 6) and same(wheel[0]) and same_version(wheel[1], version) and (len(wheel) == 5 or wheel[2][:1].isdigit())
    m = re.fullmatch(r"(?i)(.{1,300})\.(?:tar(?:\.(?:gz|bz2|xz|z))?|tgz|zip)", file)
    return bool(m) and any(m[1][at] == "-" and same(m[1][:at]) and same_version(m[1][at + 1:], version) for at in range(len(m[1])))


def is_npm_path(host, path, name, version):
    """Whether this is the path of this package and version in a registry. Other registries than the two public ones can
    have a path of their own in front, but never a scope: that would be another package."""
    short, number = name.rpartition("/")[2], version.partition("+")[0]
    files = {"%s-%s.tgz" % (word, number) for word in (short, name)}
    if "/-/" in path:
        ends = ["/%s/-/%s" % (name, file) for file in files]
    else:
        last = path.rpartition("/")[2]
        ends = ["/%s/%s/%s" % (name, number, last)] if last in files or re.fullmatch("[0-9a-f]{32,128}", last) else []
    front = next((path[:-len(end)] for end in ends if path.endswith(end)), None)
    if host.partition(":")[0] in ("registry.npmjs.org", "registry.yarnpkg.com"):
        return front == "" and "/-/" in path and host.partition(":")[2] in ("", "443")
    return front is not None and "/@" not in front


def address_fault(kind, raw, name="", version=""):
    """None for the plain address of this package in a registry. form: the address is not in its plain form, so it can
    lead elsewhere. place: it is plain, but no registry address of a package with this name. Kinds: npm and pypi for the
    file of a package, index for a registry, repo for a code host that a registry names, other for all else."""
    base = re.sub(r"^(?:registry|sparse)\+", "", raw) if kind == "index" else raw
    if kind == "npm":  # the old form carries a checksum behind the address
        base = re.sub(r"#[0-9a-f]{40}$", "", raw)
    parts = address_parts(base) if kind != "other" else None
    if not parts or parts[0] not in ("http", "https"):
        return other_fault(raw)
    path, short, host = parts[2], name.rpartition("/")[2], parts[1].partition(":")[0]
    if kind in ("npm", "pypi") and (re.search(r"^(?:.*\.)?(?:github\.com|githubusercontent\.com|bitbucket\.org)$", host) and host != "npm.pkg.github.com" or host == "gitlab.com" and not path.startswith("/api/v4/")):
        return "place"  # anybody can put a file there under any name, so a code host is no registry
    if kind == "npm":
        good = is_npm_path(parts[1], path, name, version)
    elif kind == "pypi":
        good = is_python_file(path.rpartition("/")[2], name, version)
    else:
        bare = [re.sub(r"\.git$|[-_.]", "", text.lower()) for text in (short, *path.split("/"))]
        good = kind != "repo" or bare[0] in bare[1:] or bool(re.search(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(short.lower()), path.lower()))
    return None if good and parts[0] == "https" else "place"


def leads_elsewhere(text, berry=False):
    """Whether what a package.json or its lockfile writes behind a name is more than a range of versions or a tag: another
    package (npm:other@1), a repository, an address, a file or a folder. Only yarn 4 (berry) writes npm: before a range."""
    text = text.strip()
    if berry and re.fullmatch(r"npm:(?=.*[\d*])(?:[\^~<>=*\s|v-]|\d+(?:\.[\dxX*]+)*(?:(?<=\d\.\d)\d*-[\w.\-]+)?(?:\+[\w.\-]+)?)+", text, re.A):
        return False  # yarn writes ordinary ranges this way
    return not re.fullmatch(r"[\w\s.*^~<>=|+,\-]*", text) or text.startswith((".", "~/")) or bool(re.search(r"(?i)\.(?:tgz|tar|tar\.gz)$", text))


def rank(version):
    """A version as something to sort by. A preliminary version comes before the final one."""
    m = re.match(r"[vV=]*(\d+(?:\.\d+)*)(.*)", version)
    if not m:
        return None
    rest = m[2].partition("+")[0]
    final = 1 if not rest else 2 if re.match(r"[-_.]?(?:post|r\d)", rest) else 0
    return re.sub(r"(?:\.0)+$", "", m[1]) and ([int(n) for n in re.sub(r"(?:\.0)+$", "", m[1]).split(".")], final, [(0, int(t), "") if t.isdigit() else (1, 0, t) for t in re.findall(r"\d+|[A-Za-z]+", rest)])


def fits_one(version, part, style):
    """Whether a version fits one part of a range, such as >=1.2. None when that cannot be told."""
    m = re.fullmatch(r"(\^|~>|~=|~|>=|<=|!=|===?|=|>|<|)\s*[vV]?(\d+|[*xX])((?:\.(?:\d+|[*xX]))*)([-.+]?[0-9A-Za-z][\w.+\-]*)?", part, re.A)
    here = rank(version)
    if not m or not here:
        return None
    parts, sign, rest = (m[2] + m[3]).split("."), m[1], m[4] or ""
    wild = next((n for n, p in enumerate(parts) if not p.isdigit()), None)
    given = [int(p) for p in (parts if wild is None else parts[:wild])]
    if not given:
        return True if sign in ("", "=", "==", ">=", "^", "~", "<=") else None
    if rest and (wild is not None or not rank(".".join(map(str, given)) + rest)):
        return None
    edge = rank(".".join(map(str, given)) + rest)

    def next_after(place):
        return given[:place] + [given[place] + 1]

    npm, below = style == "npm", None
    short = wild is not None or npm and len(given) < 3
    if sign in ("^", "~", "~>", "~="):
        if sign == "^":
            place = next((n for n, p in enumerate(given) if p), len(given) - 1)
        elif npm or style == "python" and sign == "~":
            place = min(1, len(given) - 1)
        else:
            place = max(0, len(given) - 2)
        below = next_after(place)
    elif sign in ("", "=", "==", "===", "!="):
        inside = edge <= here and here[0] < next_after(len(given) - 1) if short else here == edge
        return inside if sign != "!=" else not inside
    elif short and sign in (">", "<="):
        after = here[0] >= next_after(len(given) - 1)
        return after if sign == ">" else not after
    if sign == ">":
        return here > edge
    if sign == "<":
        return here < edge
    if sign == "<=":
        return here <= edge
    return here >= edge and (below is None or here[0] < below)


def fits_range(version, text, style="npm"):
    """Whether a version fits a range as npm, Composer, Bundler or Python tools write it. None when that cannot be told."""
    found = []
    if "!" in re.sub("!=", "", version + text) or style == "npm" and ODD_RANGE.search(text):
        return None
    for choice in re.split(r"\s*\|\|?\s*", text.strip()):
        if choice in ("", "*") and (style != "npm" or choice == text.strip() or (rank(version) or [0, 1])[1]):
            return True
        choice = choice or "*"
        between = re.fullmatch(r"(\S+)\s+-\s+(\S+)", choice)
        parts = [">=" + between[1], "<=" + between[2]] if between else [p for p in re.split(r"\s*,\s*|\s+(?=[\d^~<>=!vV*xX])", re.sub(r"([\^~<>=!])\s+", r"\1", choice)) if p]
        rows = [fits_one(version, p, style) for p in parts]
        fit = False if False in rows else None if None in rows else True
        here = rank(version)
        if fit and style == "npm" and here and here[1] == 0 and not any(re.search(r"\d-", p) and rank(re.sub(r"^[^\d]*", "", p))[0] == here[0] for p in parts):
            fit = None  # npm takes a preliminary version only when the range names one of the same number
        found.append(fit)
    return True if True in found else None if None in found else False


def fits_any(versions, text, style="npm"):
    found = [fits_range(v, text, style) if type(v) is str else None for v in versions]
    return True if True in found else None if None in found or not found else False


class Lock:
    """What a lockfile says: per package and version its download addresses and checksums, every host in it, addresses
    that are not the plain one of their package, settings that weaken a check, and lines or keys that its tool does not
    write. facts: what an entry says besides, per field. wants: what an entry depends on, as {(name, as written): [has it an
    entry, does its tool often leave it out, does it lead to another package or place, does the entry fit (None: cannot
    be told), 2 for one of peerDependencies and 1 for one of optionalDependencies]}. spots: which versions one place
    in the file holds."""

    def __init__(self):
        self.base, self.berry, self.meta = "", False, ""
        self.packages, self.hosts, self.faults, self.settings, self.strange, self.facts, self.wants, self.spots = {}, set(), {}, set(), set(), {}, {}, {}

    def fact(self, name, version, field, value):
        """Keeps every name and value in this field. Entries of the same package and version count together."""
        def flat(item, at=""):
            if type(item) is dict:
                return [text for k, v in item.items() for text in flat(v, at + str(k) + " ")]
            return [text for v in item for text in flat(v, at)] if type(item) in (list, tuple, set) else [at + (item if type(item) is str else json.dumps(item))]
        if value:
            self.facts.setdefault((name, version), {}).setdefault(field, set()).update(flat(value))

    def want(self, name, version, other, text="", locked=True, often=False, foreign=None, fits=True, soft=0):
        """This entry depends on another name. foreign is worked out from the text unless it is given."""
        text = text if type(text) is str else json.dumps(text)
        row = self.wants.setdefault((name, version), {}).setdefault((other, text), [True, True, leads_elsewhere(text, self.berry) if foreign is None else foreign, True, soft])
        row[0], row[1] = row[0] and bool(locked), row[1] and often
        row[4] = min(row[4], soft)
        row[3] = False if False in (row[3], fits) else None if None in (row[3], fits) else True

    def spot(self, place, name, version):
        self.spots.setdefault((place, name), set()).add(version)

    def add(self, name, version, sources=(), sums=(), kind="other"):
        require(type(name) is str and name and type(version) is str, "a package without a name")
        row = self.packages.setdefault((name, version), (set(), set()))
        for source in filter(None, sources):
            row[0].add(percent_decoded(str(source)))
            self.fault(name, version, str(source), address_fault(kind, str(source), name, version))
        row[1].update(str(s) for s in sums if s)

    def fault(self, name, version, source, fault):
        if fault:
            self.faults.setdefault((name, version), {})[source] = fault

    def keys(self, found, known):
        self.strange |= {"key " + str(k) for k in found if k not in known}


HOST = re.compile(r"(?i)[a-z][\w.+\-]*://(?:[^/?#\s\"'<>]*@)?(\[[^\]\s]+\]|[^/?#:\s\"'(){},<>\\]+)(?::([0-9]{1,5})(?![0-9]))?|(?<![\w@/.\-])[\w.\-]+@([\w\-.]+\.[a-z]{2,}):[\w~.\-]+/")


def hosts_in(text):
    """Every host, with its port when that is not the usual one."""
    usual = {"https": 443, "http": 80, "ssh": 22}
    return {(m[1] or m[3]).lower().rstrip(".") + (":%s" % m[2] if m[2] and int(m[2]) != usual.get(re.split(r"[+:]", m[0].lower().partition("://")[0])[-1]) else "") for m in HOST.finditer(text)}


def origin(source):
    """Where an address leads, in words. For a code host this includes the owner."""
    short = re.match(r"(?i)(github|gitlab|bitbucket|gist):", source)
    owner = re.search(r"(?i)://(?:[^/@]*@)?((?:codeload\.|api\.)?github\.com|gitlab\.com|bitbucket\.org)/(?:repos/)?([\w.\-]+/[\w.\-]+)", source)
    if owner:
        return owner[1].lower() + "/" + re.sub(r"\.git$", "", owner[2])
    return ", ".join(sorted(hosts_in(source))) or (short[1].lower() if short else "the configured registry" if re.fullmatch(r"\S+@npm:[^:]+", source) else "no host (%s)" % source[:60])


def shape(source, version, cut=False):
    """An address without its version and hashes, so that a newer version from the same place compares as equal."""
    text = source.split("#")[0]
    if version:
        text = text.replace(version, "{version}")
    text = re.sub(r"(?<=/)[0-9a-f]{2}(?=/)|(?<![0-9A-Za-z])[0-9a-f]{7,}(?![0-9A-Za-z])", "{hash}", text)
    if not cut:
        return text
    head, _, tail = text.partition("{version}")
    return head + "".join("/" + part.split("{version}")[0] for part in tail.split("/")[1:] if part != "{hash}")


KNOWN_KEYS = {base: set(text.split()) for base, text in {
    "npm": "version name resolved integrity link dev optional devOptional inBundle bundled hasInstallScript hasShrinkwrap bin license engines dependencies optionalDependencies "
           "peerDependencies peerDependenciesMeta devDependencies acceptDependencies workspaces os cpu libc funding deprecated extraneous peer bundleDependencies requires from",
    "npm top": "name version lockfileVersion requires packages dependencies preserveSymlinks packageIntegrity",
    "composer top": "_readme content-hash hash packages packages-dev aliases minimum-stability stability-flags prefer-stable prefer-lowest platform platform-dev platform-overrides plugin-api-version",
    "pnpm top": "lockfileVersion settings importers packages snapshots overrides patchedDependencies packageExtensionsChecksum pnpmfileChecksum ignoredOptionalDependencies catalogs time "
                "dependencies devDependencies optionalDependencies specifiers neverBuiltDependencies onlyBuiltDependencies",
    "composer": "name version version_normalized source dist require require-dev conflict replace provide suggest bin type extra autoload autoload-dev notification-url license authors description "
                "homepage keywords support funding time abandoned include-path default-branch archive target-dir transport-options installation-source",
    "pipenv": "hashes index markers version extras editable git ref file path url subdirectory sys_platform platform_machine python_version",
    "yarn": "version resolved integrity dependencies optionalDependencies resolution checksum languageName linkType bin peerDependencies peerDependenciesMeta dependenciesMeta conditions cacheKey",
    "pnpm": "resolution engines cpu os libc hasBin peerDependencies peerDependenciesMeta deprecated bundledDependencies bundleDependencies requiresBuild prepare dependencies "
            "optionalDependencies transitivePeerDependencies dev optional id name version patched",
    "toml": "name version source checksum dependencies replace description optional python-versions python-version requires-python groups markers marker files develop category extras url type "
            "reference resolved_reference subdirectory revision sdist wheels index vcs archive directory path editable commit-id requested-revision size upload-time hashes hash file "
            "sha256 sha384 sha512 dev-dependencies optional-dependencies metadata resolution-markers attestation-identities requires-dist provides-extras default platform"}.items()}


NPM_FACTS = ("dependencies", "optionalDependencies", "peerDependencies", "bundleDependencies", "requires", "bin", "hasInstallScript", "link")


def json_lock(text, base):
    data, lock = json.loads(text, object_pairs_hook=no_repeats), Lock()
    require(type(data) is dict, "not an object")
    prose = {"funding", "deprecated", "license", "homepage", "support", "notification-url", "authors", "description", "extra", "keywords", "autoload", "autoload-dev"}

    def walk(value):
        if type(value) is dict:
            for key, item in value.items():
                if key not in prose:
                    walk(item)
        elif type(value) is list:
            for item in value:
                walk(item)
        elif type(value) is str:
            lock.hosts |= hosts_in(percent_decoded(value))

    walk(data)
    if base == "composer.lock":
        lock.keys(data, KNOWN_KEYS["composer top"])
        rows = data["packages"] + (data.get("packages-dev") or [])
        held, there = {}, {n.lower() for row in rows for n in [row["name"], *(row.get("provide") or {}), *(row.get("replace") or {})]}
        for row in rows:
            held.setdefault(row["name"].lower(), []).append(row["version"])
        for row in rows:
            places = [row.get(k) or {} for k in ("source", "dist")]
            for key in ("require", "replace", "provide", "bin", "type", "autoload", "include-path", "target-dir", "transport-options"):
                lock.fact(row["name"], row["version"], key, row.get(key))
            for other, text in (row.get("require") or {}).items():
                if "/" in other:
                    lock.want(row["name"], row["version"], other, text, other.lower() in there, foreign=False,
                              fits=fits_any(held[other.lower()], re.sub(r"@\w+", "", str(text)), "composer") if other.lower() in held else True)
            if type(row.get("extra")) is dict:
                lock.fact(row["name"], row["version"], "extra.class", row["extra"].get("class"))  # what a plugin starts
            for place in places:
                lock.keys(place, {"type", "url", "reference", "shasum", "mirrors"})
                for mirror in place.get("mirrors") or []:
                    url = str(mirror["url"])  # the usual form holds %package%, so it is the same for every package
                    lock.settings.add("a download mirror %s%s" % (url, "" if "%package%" in url else " of " + row["name"]))
            if row.get("transport-options"):
                lock.settings.add("transport-options of %s: %s" % (row["name"], json.dumps(row["transport-options"], sort_keys=True)))
            lock.keys(row, KNOWN_KEYS["composer"])
            lock.add(row["name"], row["version"], [p.get("url") for p in places], [p.get(k) for p in places for k in ("reference", "shasum")], "repo")
    elif base == "pipfile.lock":
        index = {s["name"]: s["url"] for s in data["_meta"]["sources"]}
        lock.settings |= {"verify_ssl is off for " + str(s["name"]) for s in data["_meta"]["sources"] if s.get("verify_ssl", True) is not True}
        for group, rows in data.items():
            for name, row in rows.items() if group != "_meta" else ():
                place = [row[k] for k in ("git", "file", "path", "url") if row.get(k)]
                lock.keys(row, KNOWN_KEYS["pipenv"])
                lock.add(name, str(row.get("version", "")).lstrip("="), place or [index[row["index"]] if "index" in row else next(iter(index.values()))], [*row.get("hashes", []), row.get("ref")], "other" if place else "index")
    else:
        require(type(data.get("packages" if data.get("lockfileVersion", 1) in (2, 3) else "dependencies", {} if data.get("lockfileVersion") == 1 else None)) is dict, "no list of packages")
        lock.keys(data, KNOWN_KEYS["npm top"])
        entries = data.get("packages") or {}
        for path, row in entries.items():
            name, version, inside = path.rpartition("node_modules/")[2], row.get("version", ""), "node_modules/" in path
            def found(other):
                """The entry that counts. npm looks for a package beside the one that asks, then in every folder above."""
                at = path
                while (at + "/" if at else "") + "node_modules/" + other not in entries:
                    if not at:
                        return None
                    at = at.rpartition("/")[0]
                return entries[(at + "/" if at else "") + "node_modules/" + other]

            optional = {k for k, v in (row.get("peerDependenciesMeta") or {}).items() if type(v) is dict and v.get("optional")}
            for key in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies", "bundleDependencies"):
                rows = row.get(key) or {}
                rows = rows if type(rows) is dict else dict.fromkeys(rows if type(rows) is list else (), "")
                for other, text in rows.items() if key != "devDependencies" or not inside else ():
                    held = found(other)
                    lock.want(name or "the project itself", version if inside else "", other, text, held is not None, fits=held is None or str(text).strip() in ("", "*") or fits_any([(entries.get(held.get("resolved")) or {}).get("version") if held.get("link") else held.get("version")], str(text)), soft={"peerDependencies": 2, "optionalDependencies": 1}.get(key, 0), often=key == "bundleDependencies" or key == "peerDependencies" and other in optional)
            for key in NPM_FACTS if inside else ():
                lock.fact(name, version, key, row.get(key))
            if inside and not row.get("link") and not row.get("inBundle"):
                for key in ("resolved", "integrity"):  # another entry of the same package may have it
                    lock.fact(name, version, key, None if row.get(key) else "an entry without it")
            if path:
                lock.spot(path, name, version)
                lock.keys(row, KNOWN_KEYS["npm"])
                lock.add(name, version, [row.get("resolved") or (version if re.search("[:/]", version) else None)], row.get("integrity", "").split(), "other" if row.get("link") else "npm")
                if row.get("name", name) != name and "node_modules/" in path:
                    alias = "the name %s" % row["name"]
                    lock.packages[name, version][0].add(alias)
                    lock.fault(name, version, alias, "place")

        def older(rows, above=(), place="older"):
            above = (rows, *above)
            for name, row in rows.items():
                version = row.get("version", "")
                lock.spot(place, name, version)
                lock.keys(row, KNOWN_KEYS["npm"])
                lock.add(name, version, [row.get("resolved") or (version if re.search("[:/]", version) else None)], row.get("integrity", "").split(), "npm")
                for key in ("requires", "bundled"):
                    lock.fact(name, version, key, row.get(key))
                inner = row.get("dependencies") or {}
                for other, text in (row.get("requires") or {}).items():
                    held = next((rows[other] for rows in (inner, *above) if other in rows), None)
                    lock.want(name, version, other, text, held is not None, fits=held is None or fits_any([held.get("version")], str(text)))
                older(inner, above, place + "/" + name)

        older(data.get("dependencies") or {})
    return lock


def yarn_lock(text):
    lock, names, fields, inner, field, asked, words, heads = Lock(), [], {}, {}, "", [], [], set()

    def close():
        if "__metadata" in names:
            require(names == ["__metadata"] and not lock.meta, "more than one entry of this name")
            lock.meta = "of yarn 4" if berry else "in a file that is not plainly one of yarn 4: " + json.dumps([fields, inner], sort_keys=True)
        for name in names if names != ["__metadata"] else ():  # each name in front of the colon, because one of them can be an alias
            source, version = fields.get("resolution") or fields.get("resolved"), fields["version"]
            require(source or len(names) == 1, "several names and nothing that says which package it is")
            lock.keys(fields, KNOWN_KEYS["yarn"])
            if "@workspace:" not in (source or ""):  # what a part of the project itself depends on stands in its package.json
                for key, rows in inner.items():
                    lock.fact(name, version, key, rows)
            for word in words:
                if word.startswith(name + "@"):
                    lock.spot(word, name, version)
            asked.extend((name, version, *row, key[0] == "p") for key in ("dependencies", "optionalDependencies", "peerDependencies") for row in inner.get(key, {}).items())
            lock.add(name, version, (), [*fields.get("integrity", "").split(), fields.get("checksum"), source and source.partition("#")[2]])
            if source:
                lock.packages[name, version][0].add(percent_decoded(source.split("#")[0]))
                plain = fields.get("resolution") == "%s@npm:%s" % (name, version)
                other = source[len(name) + 1:] if "resolution" in fields and source.startswith(name + "@") else source
                known = re.match(r"(?:workspace|patch|npm|link|portal|file):|(?:@[\w.\-]+/)?[\w.\-]+@npm:", other) and "::" not in other and not re.search(r"\.\.|\\", percent_decoded(other))
                patch = re.fullmatch(r"(typescript|fsevents|resolve)@patch:\1@(?:npm:)?([\w.\-]+)#(?:optional!|~)builtin<compat/\1>(?:::version=([\w.\-]+)&hash=[0-9a-f]+)?", percent_decoded(source))
                plain = plain or bool(patch) and patch[1] == name and patch[2] == version and patch[3] in (None, version)  # yarn adds these itself
                lock.fault(name, version, source, None if plain else address_fault("npm", source, name, version) if "resolution" not in fields else "place" if known else other_fault(other))

    hosts = hosts_in(percent_decoded(text))
    # An entry of this name can stand in a file of yarn 1 as well, which skips it. So the whole file has to look like one of
    # yarn 4, and in doubt it is read as one of yarn 1, where npm: always leads to another package.
    berry = (bool(re.search(r"(?m)^__metadata:\n(?:  \w+: \S+\n)*  version: \d+$", text)) and not re.search(r"(?i)# *yarn lockfile v1", text) and
             not re.search(r"(?m)^  \"?resolved\"?[ :]|^ +(?:\"[^\"\n]+\"|[^\s\":]+) +\S", text))
    lock.berry, word = berry, r'(?:"[^"]+"|[^\s",][^\s",]*)'
    for row in text.split("\n"):
        if not row.strip() or row.startswith("#"):
            continue
        require("\\" not in row, "an escape that yarn does not write")
        if row[0] != " ":
            require(re.fullmatch(word + "(?:, *" + word + ")*:", row), "a line that yarn does not write")
            close()
            words = []  # after close, which reads the ones of the entry before
            for part in re.findall(word, row[:-1]):  # version 1 quotes each name by itself, and a range there can hold a comma
                words += [w for n, w in enumerate(re.split(r"\s*,\s*", part.strip('"'))) if not n or berry or not re.match(r"[<>=~^|*\d]", w)]
            names, fields = list(dict.fromkeys(w[:w.find("@", 1)] if w.find("@", 1) > 0 else w for w in words)), {}
            inner = {}
            heads.update(w[:w.find("@", 1)] + "@" + re.sub("^npm:" if berry else "^$", "", w[w.find("@", 1) + 1:]) for w in words)
        elif re.match(r"  \S", row):
            m = re.fullmatch(r'  "?([^\s":]+)"?(?::? +(\S.*)|:)', row)
            require(m and names and m[1] not in fields and (m[2] or "x")[0] not in "&*!|>{[", "a line that yarn does not write")
            fields[m[1]], field = (m[2] or "").strip('"'), m[1]
        else:
            m = re.fullmatch(r'    ( *)(?:"([^"]+)"|([^\s":]+)):?(?: +(\S.*))?', row)
            require(m and field and not fields[field], "a line that yarn does not write")
            if m[1]:
                inner.setdefault(field, {})[row.strip()] = ""  # such as optional: true below a name
            else:
                inner.setdefault(field, {})[m[2] or m[3]] = (m[4] or "").strip('"')
    close()
    there, held = {n for n, _ in lock.packages}, {}
    for other, version in lock.packages:
        held.setdefault(other, []).append(version)
    for who, version, other, text, peer in asked:  # yarn does not lock what a package only expects beside itself
        if not peer or leads_elsewhere(text, lock.berry):
            plain = re.sub("^npm:", "", text) if berry else text
            fits = peer or other not in there or fits_any(held[other], plain)
            lock.want(who, version, other, text, peer or other in there, fits=fits is not False and (other + "@" + plain in heads or peer or other not in there or None))
    lock.hosts = hosts
    return lock


PNPM_PLACE = {"integrity", "tarball", "repo", "commit", "directory", "registry", "path", "type", "url", "hash", "gitHosted", "archive", "bin", "prefix"}


def pnpm_lock(text):
    lock, section, name, block, skipping, stack, asked, kept = Lock(), None, None, [], False, [], [], []

    def package_of(key):
        key = re.sub(r"\(.*", "", key).lstrip("/")
        at = key.find("@", 1)
        return (key[:at], key[at + 1:]) if at > 0 else (key.rpartition("/")[0], key.rpartition("/")[2])

    def other_name(value):
        """What a name stands for when that is not the package of this name. Versions change with every update, so they are left out."""
        value = re.sub(r"\(.*", "", value.strip("'\""))
        if re.match(r"[a-z+]+:", value) or value.count("/") > (value.startswith("/") + value.lstrip("/").startswith("@") + value.startswith("/") * ("@" not in value.lstrip("/@"))):
            return " " + value
        value = re.sub(r"^(\d[^_]*)_.*", r"\1", value)
        return " " + package_of(value)[0] if package_of(value)[0] else ""

    def close():
        if name and section == "packages":
            body = "\n".join(block)
            place = "\n".join(re.findall(r"(?m)^ {4}resolution:.*(?:\n {5,}.*)*", body))
            found = {k: re.findall(r"(?:^|[\s{,'\"])%s['\"]?\s*:\s*['\"]?([^\s,'\"}]+)" % k, body) for k in ("integrity", "tarball", "repo", "commit", "directory", "registry", "path", "url")}
            package, version = package_of(name)
            key = re.sub(r"\(.*", "", name).lstrip("/")
            lock.keys(re.findall(r"(?m)^ {4}['\"]?([^\s'\":]+)", body), KNOWN_KEYS["pnpm"])
            lock.keys(re.findall(r"(?:[{,]\s*|\n {6,})['\"]?([^\s'\":{},]+)['\"]?\s*:(?=\s|['\"])", place), PNPM_PLACE)
            lock.add(package, version, found["tarball"], found["integrity"] + found["commit"], "npm")
            lock.add(package, version, found["registry"], kind="index")
            lock.add(package, version, [*found["repo"], *found["directory"], *found["path"], *found["url"], *([version] if ":" in version else []), *([key] if "/" in re.sub("^@[^/]+/", "", package) else [])])
            named = {v for values in found.values() for v in values}
            lock.add(package, version, [a for a in re.findall(r"[A-Za-z][\w+.\-]*://[^\s,'\"}]+", place) if a not in named])  # whatever its key is

    for row in text.split("\n"):
        if skipping and (not row.strip() or row.startswith("     ")):
            continue  # the text of a deprecated: |- above
        skipping = False
        if not row.strip() or row == "---":
            continue
        remark = section == "packages" and name and re.match(r"    deprecated: +(.*)", row)
        if remark:
            skipping = bool(re.fullmatch(r"[|>][+\-]?", remark[1]))
            require(skipping or re.fullmatch(r"'(?:[^']|'')*'|\"(?:[^\"\\]|\\.)*\"|[^\s'\"&*!|>%@`{}\[\],#?:\-].*", remark[1]), "a text that pnpm does not write")
            continue
        kept.append(row)
        bare = re.sub(r"'[^']*'|\"[^\"]*\"", "''", row)
        require("\\" not in row and not re.search(r"^\s*(?:- +)?\?|[{,\[]\s*[?&*!]|\s#|<<", bare), "an escape or a key that pnpm does not write")
        require(section not in ("packages", "snapshots") or not re.search("''?'|\"", bare.replace("''", "")) and all(bare.count(a) == bare.count(b) for a, b in ("{}", "[]")), "a value over several lines")
        m = re.fullmatch(r"( *)(?:- +)?(?:'([^']*)'|\"([^\"]*)\"|([^\s'\"{}\[\]&*!|>%@`#:][^:]*(?::[^ :][^:]*)*)):(?: +(.*))?", row)
        item = re.fullmatch(r" +- +[^&*!|>%@`{\[].*| {4,}[^&*!|>%@`{\[\s].*", row)
        require((m or item) and not re.search(r"^[^:]*[^\s:]\s+:|[{,]\s*['\"]?\w+['\"]?\s+:", row), "a line that pnpm does not write")
        value = m[5] or "" if m else ""
        require(value[:1] not in ("&", "*", "!", "|", ">") and not (value[:1] == "{" and value.count("{") > 1), "a line that pnpm does not write")
        depth = len(m[1]) if m else 9
        require(section != "packages" or depth in (0, 2) or depth > 3 and name, "a line that pnpm does not write")
        if depth <= 2:
            require(value[:1] not in ("{", "[") or value in ("{}", "[]") or section != "packages" and depth == 2, "a line that pnpm does not write")
            close()
            name, block = None, []
            if depth == 0:
                section = m[2] or m[3] or m[4]
                lock.keys([section], KNOWN_KEYS["pnpm top"])
            elif section == "packages":
                name = m[2] or m[3] or m[4]
        block.append(row)
        if m:
            while stack and stack[-1][0] >= depth:
                stack.pop()
            path = [k for _, k in stack] + [m[2] or m[3] or m[4]]
            stack.append((depth, path[-1]))
            entry = package_of(path[1]) if section in ("packages", "snapshots") and len(path) > 2 else None
            group = next((k for k in path[:-1] if k in ("dependencies", "devDependencies", "optionalDependencies")), None)
            if entry and path[2] != "resolution":
                lock.fact(*entry, path[2], path[3] + other_name(value) if group and len(path) > 3 else " ".join(path[3:] + [value]).strip() or None)
            if entry and len(path) == 4 and path[2] == "peerDependencies" and leads_elsewhere(value.strip("'\"")):
                lock.want(*entry, path[3], value.strip("'\""))
            if group and value and path[-1] != "specifier":
                other = path[path.index(group) + 1]
                asked.append((*(entry or ("the project itself", "")), other, value.strip("'\"")))
        elif section in ("packages", "snapshots") and len(stack) > 2:
            lock.fact(*package_of(stack[1][1]), stack[2][1], row.strip())
    close()
    names = {n for n, _ in lock.packages}
    for who, version, other, text in asked:
        plain = re.sub(r"\(.*", "", text).lstrip("/")
        spots = {(other, plain), (other, plain.partition("_")[0]), package_of(plain), package_of(plain.partition("_")[0])}
        locked = text.startswith(("link:", "workspace:")) or spots & set(lock.packages) or other in names and re.search("[:/]", plain) and any(plain in v or v in plain for n, v in lock.packages if n == other and v)
        elsewhere = other_name(text).strip()
        lock.want(who, version, other, elsewhere or (text if not locked else ""), locked, foreign=elsewhere not in ("", other))
        if not elsewhere:
            lock.spot(who, other, plain.partition("_")[0])
    require(lock.packages or not re.search(r"(?m)^ +version:|^snapshots:", text), "packages in use, but no list of them")
    lock.hosts = hosts_in("\n".join(kept))
    return lock


def go_lock(text):
    lock = Lock()
    for row in filter(None, text.split("\n")):
        m = re.fullmatch(r"(\S+) (v[^\s/]+)(/go\.mod)? (h\d+:\S+)", row)
        require(m, "a line that go does not write")
        lock.add(m[1] + (m[3] or ""), m[2], ["https://" + m[1]], [m[4]], "index")
        lock.hosts.add(m[1].split("/")[0].lower())
    return lock


def gem_lock(text):
    lock, section, remotes, sums, last, asked = Lock(), "", [], [], None, []
    rows = [r for r in text.split("\n") if r.strip()]
    for row in rows:
        m = re.fullmatch(r"( *)(\S.*)", row)
        depth, body = len(m[1]), m[2]
        if depth == 0:
            require(body in ("GEM", "GIT", "PATH", "PLUGIN SOURCE", "PLATFORMS", "DEPENDENCIES", "CHECKSUMS", "RUBY VERSION", "BUNDLED WITH"), "a line that bundler does not write")
            section, remotes, sums = body, [], []
        elif section in ("GEM", "GIT", "PATH", "PLUGIN SOURCE"):
            pair, gem = re.fullmatch(r"([\w-]+):(?: (.*))?", body), re.fullmatch(r"(\S+)(?: \((.*)\))?!?", body)
            require(depth == 2 and pair or depth in (4, 6) and gem, "a line that bundler does not write")
            if depth == 2 and pair[1] == "remote":
                remotes.append(pair[2])
            elif depth == 2 and pair[1] in ("revision", "ref", "tag", "branch"):
                sums.append(pair[1] + " " + (pair[2] or ""))
            elif depth == 4:
                lock.add(gem[1], gem[2] or "", remotes, sums, "other" if section in ("GIT", "PATH") else "index")
                last = gem[1], gem[2] or ""
            elif depth == 6:
                require(last, "a line that bundler does not write")
                if section != "PATH":
                    lock.fact(*last, "dependencies", body)
                asked.append((*last, gem[1], gem[2] or ""))
        elif section == "DEPENDENCIES":
            gem = re.fullmatch(r"(\S+?)(?: \((.*)\))?!?", body)
            require(gem, "a line that bundler does not write")
            asked.append(("the project itself", "", gem[1], gem[2] or ""))
        elif section == "CHECKSUMS":
            m = re.fullmatch(r"(\S+) \((.*?)\)(?: (\S+))?", body)
            require(m, "a line that bundler does not write")
            lock.add(m[1], m[2], [], (m[3] or "").split(","))
    there = {"bundler"} | {n for n, _ in lock.packages}
    for who, version, other, words in asked:
        held = [re.sub(r"-[A-Za-z].*|-\d+-.*", "", v) for n, v in lock.packages if n == other]
        lock.want(who, version, other, words, other in there, foreign=False, fits=not held or fits_any(held, words, "gem"))
    lock.hosts = hosts_in(text)
    return lock


# What each tool writes above its first table, and the first words of its tables. Anything else could be another way to
# write packages, so the file counts as one that cannot be read.
TOML_TOP = {"uv.lock": ("version revision requires-python resolution-markers supported-markers required-markers conflicts", "package manifest options"),
            "cargo.lock": ("version", "package metadata patch"), "poetry.lock": ("", "package metadata extras"),
            "pylock.toml": ("lock-version environments requires-python extras dependency-groups default-groups created-by", "packages tool")}
TOML_LINE = re.compile(r"\s*|#.*|\[.*\]\s*|([\w.\-]+|\"[^\"]*\") = \S.*|\s+[\"{\]].*|[\]}],?")


def python_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def toml_needs(lock, base, name, version, body, rest):
    """Keeps what this entry depends on, and returns it as (package, version, other name, its version or None, text, often left out)."""
    listed, asked = re.findall(r"(?ms)^(dependencies|dev-dependencies) = \[(.*?)\]$", body), []
    own = re.search(r"(?m)^source = \{ *(?:virtual|editable|directory)\b", body) if base != "cargo.lock" else not re.search("(?m)^source = ", body)
    if base == "cargo.lock":
        rows = [(field, words[0], words[1] if len(words) > 1 else None, " ".join(words[2:]) if not re.fullmatch(r"\((?:registry|sparse)\+[^)]*\)", " ".join(words[2:])) else "", False) for field, text in listed for words in (w.split() for w in re.findall(r"\"([^\"]+)\"", text)) if words]
    elif base == "poetry.lock":
        rows, last = [], None
        for table, row in rest:
            m = re.match(r"(?:\"([^\"]+)\"|([\w.\-]+)) = (.*)", row)
            if m:
                last = [table, m[1] or m[2], None, m[3], False]
                rows.append(last)
            elif last and row.strip():
                last[3] += " " + row.strip()
        lock.fact(name, version, "extras", ["%s %s" % (r[1], r[3]) for r in rows if r[0] == "extras"])
        rows = [(table, other, number, text, bool(re.search(r"\b(?:markers|optional) = ", text))) for table, other, number, text, _ in rows if "depend" in table]
    else:
        listed += [(table, row) for table, row in rest if "depend" in table]
        rows = []
        for field, text in listed:
            item = r"\{(?:[^{}\"]|\"[^\"]*\"|\{(?:[^{}\"]|\"[^\"]*\")*\})*\}"
            for m in re.finditer(item, text):
                other = re.search(r"(?:^\{|,)\s*\"?name\"?\s*=\s*\"([^\"]+)\"", m[0])
                if not other or base == "uv.lock" and not m[0].startswith("{ name = "):
                    lock.strange.add("dependency " + m[0])
                place = re.search(r"\b(?:source\s*=\s*\{(?!\s*registry\b)[^}]*\}|(?:url|git|path|directory|vcs|archive)\s*=\s*(?:\{[^}]*\}|\"[^\"]*\"))", m[0])
                rows += [(field, other[1], None, place[0] if place else "", False)] if other else []
            rest = re.sub(r"^[\w.\-]+ = |" + item, "", text)
            if base == "uv.lock" and re.search(r"[^\s,\[\]]", rest):
                lock.strange.add("dependency " + rest.strip())
    for field, other, number, text, often in rows:
        if not own:
            lock.fact(name, version, field, (other + " " + text).strip())
        asked.append((name, version, other, number, text, often))
    return asked


def toml_lock(text, base):
    """Cargo, poetry, uv and pylock, as these tools write them."""
    lock, blocks, table, files, listed, below, last = Lock(), [], "", {}, None, [], ""
    text = text.replace('\\"', "'")
    require(not re.search(r"\\|\"\"\"|\'\'\'|(?m:^\s*[\w.\-]+\s*=\s*')|[{,]\s*[\w\-]+\s*=\s*'|[\"'](?:url|registry|git|source|index|hash|checksum|name|version)[\"']\s*=|(?m:^(?:package|packages|metadata)[\w.\- ]*=)", text), "a form that these tools do not write")
    require(not re.search(r"(?m)^ +(?:\[\[? *[\w\"]|(?:[\w\-]+|\"[^\"\n]*\") *[.=])|[{,]\s*(?:[\w\-]+|\"[^\"\n]*\")\s*\.\s*[\w\"\-]+\s*[.=]", text), "a key or a table in a form that these tools do not write")
    top, tables = (set(words.split()) for words in TOML_TOP[base])
    for n, row in enumerate(text.split("\n")):
        m = TOML_LINE.fullmatch(row)
        last = m[1] if m and m[1] else last
        if not table and last == "conflicts" and row in ("], [", "]]"):
            continue  # uv writes groups of conflicts this way
        if not table and row.strip() and row[0] not in "# [":
            require(m and (m[1] in top or not m[1]), "a key that this tool does not write above its tables")
        if m and m[1] and table.startswith("package") and not re.search("depend|extras|metadata", table):
            require(re.fullmatch(r"[\w\-]+", m[1]), "a key in a form that these tools do not write")
        if not m or row.startswith("#") and n > 9:
            lock.strange.add("line " + row.strip())
        elif m[1] and table.startswith("package") and not re.search("depend|extras|metadata", table):
            lock.keys([m[1]], KNOWN_KEYS["toml"])
        if row.startswith("["):
            m = re.fullmatch(r"(\[\[|\[)([\w.\-]+(?:\.\"[^\"]*\")?)\]{1,2}", row.strip())
            require(m and m[2].split(".")[0] in tables and row.count("]") == len(m[1]), "a table that this tool does not write")
            table = m[2]
            if m[1] == "[[" and table in ("package", "packages"):
                blocks.append([])
                below.append([])
        elif table.startswith(("package", "packages")) and not re.search("depend|extras|metadata", table):
            require(blocks, "a table that these tools do not write")
            blocks[-1].append(row)
        elif table.startswith(("package.", "packages.")) and "metadata" not in table:
            require(below, "a table that these tools do not write")
            below[-1].append((table.partition(".")[2], row))
        elif table.startswith("metadata") and row.strip():
            m = re.match(r"\"?([^\"=]+?)\"?\s*=", row) if row[0] not in " ]" else None
            listed = m[1] if m else listed
            files.setdefault(listed, []).append(row)
    digest = r"\"((?:sha|md5|blake)[\w\-]*[:=][0-9A-Fa-f]+)\"|\b(?:checksum|sha256|sha384|sha512|commit-id|resolved_reference)\s*=\s*\"([^\"]+)\""
    asked = []
    for block, rest in zip(blocks, below):
        body = "\n".join(block)
        name, version = (re.search(r"(?m)^%s = \"([^\"]+)\"" % k, body) for k in ("name", "version"))
        require(name, "a package without a name")
        sources = re.findall(r"(?:^|[\s{,])(url|registry|git|source|index|path|directory|editable|virtual)\s*=\s*\"([^\"]*)\"", body)
        lock.add(name[1], version[1] if version else "", (), [g for m in re.findall(digest, body) for g in m if g] + [s.partition("#")[2] for _, s in sources])
        asked += toml_needs(lock, base, name[1], version[1] if version else "", body, rest)
        sort = re.search(r"(?m)^type\s*=\s*\"(\w+)\"", body)
        for key, source in sources:
            kind = ("other" if key not in ("url", "registry", "source", "index") or source.startswith("git+") or re.search(r"source\s*=\s*\{\s*url\s*=\s*\"" + re.escape(source), body) else
                    "index" if key != "url" or sort and sort[1] == "legacy" else "other" if sort else "pypi")
            lock.packages[name[1], version[1] if version else ""][0].add(percent_decoded(source.split("#")[0]))
            lock.fault(name[1], version[1] if version else "", source, address_fault(kind, source, name[1], version[1] if version else ""))
    require(blocks or not text.strip(), "no packages")
    held = {}
    for other, version in lock.packages:
        held.setdefault(python_name(other), []).append(version)
    there = set(held)
    for who, version, other, number, detail, often in asked:
        foreign = bool(detail) if base != "poetry.lock" else bool(re.search(r"\b(?:git|url|path|file|directory) = ", detail))
        locked = python_name(other) in there and (not number or (other, number) in lock.packages)
        ranges = re.findall(r"version = \"([^\"]*)\"", detail) or re.findall(r"^\"([^\"]*)\"", detail) if base == "poetry.lock" and locked and not foreign else []
        fits = [fits_any(held[python_name(other)], text, "python") for text in ranges]
        lock.want(who, version, other, detail or (number if number and not locked else ""), locked, often, foreign, True in fits or not fits or (None if None in fits else False))
        if number:
            lock.spot(who, other, number)
    for key, rows in files.items():
        old = re.fullmatch(r"checksum (\S+) (\S+) .*", key or "")
        sums = [g for m in re.findall(digest, "\n".join(rows)) for g in m if g] + (re.findall(r"= \"([0-9a-f]{64})\"", rows[0]) if old else [])
        names = [k for k in lock.packages if (k == (old[1], old[2]) if old else k[0] == key)]
        for k in names if len(names) == 1 else ():
            lock.add(*k, [], sums)
    lock.hosts = hosts_in(percent_decoded("\n".join(r for r in text.split("\n") if not r.startswith("description = "))))
    for source in re.findall(r"(?m)^source = \"(?:registry|sparse)\+([^\"]+)\"", text):  # an index on a code host is a place of its own
        if "/" in origin(source) and origin(source) != "github.com/rust-lang/crates.io-index":
            lock.hosts.add(origin(source))
    return lock


LOCK_READERS = {"package-lock.json": json_lock, "npm-shrinkwrap.json": json_lock, "composer.lock": json_lock, "pipfile.lock": json_lock, "yarn.lock": yarn_lock,
                "pnpm-lock.yaml": pnpm_lock, "go.sum": go_lock, "gemfile.lock": gem_lock, "poetry.lock": toml_lock, "uv.lock": toml_lock, "cargo.lock": toml_lock,
                "pylock.toml": toml_lock}


def read_lock(name, data):
    """A Lock, or None when the format is not known or the file holds anything that its tool would not write."""
    base = name.split("/")[-1].lower()
    reader = LOCK_READERS.get(base)
    if reader is None or data is None:
        return None
    text = decoded(data).replace("\r\n", "\n")
    if any(odd_characters(row, False) for row in text.split("\n")) or "\t" in text and reader is not json_lock:
        return None
    try:
        lock = reader(text, base) if reader in (json_lock, toml_lock) else reader(text)
        lock.base = base
        return lock
    except (Invalid, ValueError, KeyError, TypeError, AttributeError, IndexError, StopIteration, RecursionError):
        return None


LOCK_TEXT = {"address": "an address that is not the plain registry address of this package", "source": "another download source", "integrity": "another checksum for the same version",
             "no_checksum": "no checksum", "weak": "only an outdated checksum (SHA-1 or MD5)", "setting": "a weaker setting or another way to download", "line": "something that the tool does not write",
             "unlocked": "a new or changed dependency without an entry of its own", "elsewhere": "a dependency that leads to another package or place",
             "misfit": "a dependency that the locked version does not fit", "loose": "a peer or optional dependency that the locked version does not fit", "overridden": "a dependency for which package.json sets another version", "unread": "a dependency with a range that the script cannot read", "unsure": "a dependency whose range cannot be compared with the locked version", "filled": "an address where none stood before",
             "gone": "a dependency whose entry went away", "back": "a step back to an older version", "inside": "other contents of the entry for the same version", "open": "a new dependency without an entry, which can be optional or for some platforms only",
             "host": "new download host", "version": "another version from the same source", "added": "new package", "removed": "package removed"}
LOCK_ALERTS = ("address", "source", "integrity", "no_checksum", "weak", "setting", "line", "unlocked", "misfit", "unread", "elsewhere", "host")
OLD_SUM = re.compile(r"(?i)(?:sha-?1|md5)[-:=].*|[0-9a-f]{32}|[0-9a-f]{40}")


NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
ODD_RANGE = re.compile(r"(?<!\|)\|(?!\|)|!|,")  # npm reads these in its own way: a single | is not "or" there


def compare_entries(old, new, earlier):
    """What entries say besides address and checksum: changes for the same version, and names without an entry."""
    rows = []
    for key, fields in [*new.facts.items(), *((k, {}) for k in old.facts if k in new.packages and k not in new.facts)]:
        name, version = key
        if key in old.packages:
            before, checked = old.facts.get(key, {}), sorted({*fields, *old.facts.get(key, {})})
        else:  # what a newer version runs by itself is named as well
            before, checked = {}, [f for f in ("autoload", "extra.class", "hasInstallScript") if name in earlier and f in fields]
            for older in earlier.get(name, ()):
                for field in checked:
                    before.setdefault(field, set()).update(old.facts.get((name, older), {}).get(field, ()))
        for field in checked:
            more, less = sorted(fields.get(field, set()) - before.get(field, set())), sorted(before.get(field, set()) - fields.get(field, set()))
            if more or (less and field not in ("resolved", "integrity")):
                rows.append(("inside", (name + " " + version).strip(), "%s: %s" % (field, ", ".join(more + ["no longer " + text for text in less]))))
    # What any version of a package asked for before and how firmly (see Lock.want), what had no entry then, and what did not fit.
    known, past, loose = {}, {}, set()
    for (name, _), wants in old.wants.items():
        for (other, text), row in wants.items():
            known.setdefault(name, {})[other, text] = min(row[4], known.get(name, {}).get((other, text), 2))
            if not row[0]:
                past[name, other] = min(row[4], past.get((name, other), 2))
        loose |= {(name, key) for key, row in wants.items() if row[3] is False}
    for (name, version), wants in new.wants.items():
        same = (name, version) in old.packages or (name, version) in old.wants
        for (other, text), (locked, often, foreign, fits, soft) in wants.items():
            asked = (other, text) in known.get(name, ())
            firmer = asked and soft < known[name][other, text]  # such as a peer dependency that became a real one
            if foreign and not asked:
                what = "elsewhere"
            elif locked and not foreign and (fits is False and (firmer or (name, (other, text)) not in loose) or fits is None and (firmer or not asked)):
                # npm can be told to accept a peer that does not fit, and leaves out what is optional
                what = "unread" if fits is None and new.base in NPM_LOCKS and ODD_RANGE.search(text) else "unsure" if fits is None else "loose" if soft == 2 or soft and asked else "misfit"
            elif locked or asked and past.get((name, other), 3) <= soft:
                continue
            elif asked and (name, other) in past:
                what = "open" if soft else "unlocked"
            else:  # an entry that went away while the dependency on it stayed is only named
                what = "gone" if asked else "open" if not same and (often or (name, other) in past) else "unlocked"
            rows.append((what, (name + " " + version).strip(), (other + " " + text).strip()))
    for (place, name), versions in new.spots.items():
        before = old.spots.get((place, name), set())
        for version in versions - before if len(versions) == len(before) == 1 else ():
            was = next(iter(before))
            if (name, version) in old.packages and rank(version) and rank(was) and rank(version) < rank(was):
                rows.append(("back", (name + " " + version).strip(), "before " + was))
    return sorted(set(rows))


STRAY = "registry.npmjs.org, before no address, and this project uses another registry for this package"
OPEN_REGISTRY = {"registry.npmjs.org", "registry.yarnpkg.com"}
OPEN_ADDRESS = {"https://" + host + end for host in OPEN_REGISTRY for end in ("", "/")}  # any other spelling can lead elsewhere
# One name and one value. yarn 1 needs no line end between two settings, and takes several names with commas for one value.
YARNRC_LINE = re.compile(r"(\"[^\"=]*\"|'[^'=]*'|[^\s\"',:=]+):?[ \t]+((?:\"(?:[^\"\\]|\\[^\"])*\"|'[^'\"\\]*'|[^\s\"',:#]+)(?:[ \t]+#.*)?)")
NPMRC_LINE = re.compile(r"(\"[^\"=]*\"|'[^'=]*'|[^\s\"'=]+):?\s*=(.*)")


def sourced_scopes(lock):
    """The scopes, such as @corp, of which an entry has an address outside the public registry of npm."""
    return {name.split("/")[0].lower() for (name, _), (sources, _) in lock.packages.items() if name.startswith("@") and any(not hosts_in(s) or hosts_in(s) - OPEN_REGISTRY for s in sources)}


def read_overrides(data):
    """The versions that a package.json sets for packages that others ask for, as {name: [as written]}: overrides of npm and
    pnpm, resolutions of yarn."""
    found = {}

    def walk(rows, above=""):
        for key, value in rows.items() if type(rows) is dict else ():
            name = re.search(r"(?:@[^/@>\s]+/)?[^/@>\s]+(?=(?:@[^/>]*(?:/[^>]*)?)?$)", key.split(">")[-1])
            name = above if key == "." else name[0] if name else key
            if type(value) is dict:
                walk(value, name)
            elif type(value) is str:
                found.setdefault(name, []).append(value)

    try:
        top = json.loads(decoded(data or b"{}"))
        for rows in (top.get("overrides"), top.get("resolutions"), (top.get("pnpm") or {}).get("overrides")):
            walk(rows)
    except (ValueError, AttributeError, TypeError, RecursionError):
        return {}
    return found


REGISTRY_WORD = re.compile(r"(?<![\w.\-/])(?:registry|registries|npmRegistryServer|npmScopes)(?![\w.\-/])")


def served_scopes(name, data):
    """The scopes that a settings file of npm, pnpm or yarn, or the publishConfig of a package.json, gives to a registry that
    is not the public one. "*" stands for every package: the registry without a scope is another one, or the file has a
    setting that cannot be read for sure, such as one with a variable. data is None when the file cannot be read."""
    text, found = decoded(data or b"").lstrip("\ufeff"), set()

    def note(scope, place):
        place = str(place).strip(" \t")
        place = place[1:-1] if len(place) > 1 and place[0] == place[-1] and place[0] in "\"'" else place
        if re.search(r"[$\\]", scope + place) or re.match(r"[&*!|>{\[]|[\"']*$", place):
            found.add("*")
        elif place not in OPEN_ADDRESS:
            found.add(scope if scope == "*" else "@" + scope.strip("\"' ").lstrip("@").lower())

    if name.lower().endswith("package.json"):
        try:
            top = json.loads(text)
            for key, place in top["publishConfig"].items():
                own = str(top.get("name", "")).startswith("@")
                if key == "registry" and own or key.endswith(":registry"):  # this says where the package goes, not where others come from
                    note(top["name"].split("/")[0] if key == "registry" else key[:-9], place)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            pass
        return found
    if data is None:
        return {"*"}
    lines = re.split(r"[\r\n]+", text)
    if not name.lower().endswith((".yml", ".yaml")):
        npm = name.lower().endswith("npmrc")
        for row in lines:
            unseen = {c for c in row if c != "\t" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")}
            row = row.strip("".join(unseen) + "".join(c for c in row if c.isspace()))  # npm drops a byte order mark on any line
            if not row or row[0] in ("#;" if npm else "#"):
                continue
            m = (NPMRC_LINE if npm else YARNRC_LINE).fullmatch(row)
            key, place = re.sub(r"\[\]$|:$", "", m[1].strip("\"'")) if m else "", re.sub(r"[ \t][#;](?:(?!://)[^$\\])*$", "", m[2]) if m else ""
            if unseen & set(row) or not re.fullmatch(r"[\w@./:*\-]+" + (r"|//[\w@./:*%\-]+" if npm else ""), key, re.A):
                found.add("*")  # not a plain setting. npm fills in variables in a name as well, and cuts it at ; and #
            elif key.startswith("//"):
                continue  # a login for one address, such as //registry.npmjs.org/:_authToken
            elif re.fullmatch(r"(?:@[^:]+:|-*(?:[\w*]+\.)?)registry", key):
                note(key[:-9] if key[0] == "@" else "*", place)
            elif re.search(r"(?i)registry|config|^npmrc|^prefix$", key):
                found.add("*")  # it can lead to another file, or change how a registry is used
        return found
    rows = [r for r in lines if r.strip() and not re.match(r"\s*[#;]", r)]
    stack, worded = [], bool(REGISTRY_WORD.search("\n".join(rows)))
    for row in rows:
        m = re.match(r"( *)(\"[^\"\\]*\"|'[^']*'|[^\s\"'#&*!|>%`{}\[\],?\-][^\s:]*|<<)\s*:(?:\s+(.*)|$)", row)
        if not m:
            if REGISTRY_WORD.search(row) and not re.match(r" *- ", row) or stack and stack[0][1] in ("registries", "npmScopes") or re.search(r"\"[^\"]*\\[^\"]*\"\s*:", row):
                found.add("*")
            continue
        while stack and stack[-1][0] >= len(m[1]):
            stack.pop()
        key, value = m[2].strip("\"'"), re.sub(r"(?:^|\s)#.*", "", m[3] or "").strip()
        stack.append((len(m[1]), key))
        path = [k for _, k in stack]
        if key == "<<" and worded or path[0] in ("registries", "npmScopes") and value[:1] in tuple("&*!|>["):
            found.add("*")
        elif re.fullmatch(r"(?i)npmrc-?auth-?file|(?:user|global)-?config", path[0]):
            found.add("*")
        elif path in (["registry"], ["npmRegistryServer"]):
            note("*", value)
        elif path in (["registries"], ["npmScopes"]):
            if value and not re.fullmatch(r"\{[^&*!|\\]*\}", value) or value.count("{") != value.count("}"):
                found.add("*")
            for one, place in re.findall(r"[\"']?([^\s\"'{},:]+)[\"']?\s*:\s*(?:\{[^{}]*?npmRegistryServer[\"']?\s*:\s*)?([^\s{},][^{},]*)", value[1:].replace("${", "$")):
                note("*" if one == "default" and key == "registries" else one, place)
        elif path[0] == "registries" and len(path) == 2:
            note("*" if key == "default" else key, value)
        elif path[0] == "npmScopes" and len(path) == 2 and value:
            place = re.search(r"npmRegistryServer[\"']?\s*:\s*(.*)", value)
            if place:
                note(key, "$" if "$" in place[1] else re.split(r"[,}]", place[1])[0])
            elif not re.fullmatch(r"\{[^{}]*\}", value):
                found.add("*")
        elif path[0] == "npmScopes" and key == "npmRegistryServer":
            note(path[1], value)
        elif key in ("npmRegistryServer", "npmScopes"):
            found.add("*")  # in a part that another one can take over
    return found


def compare_locks(old, new, private=(), overrides=None):
    """What changed between two lockfiles, as rows of (what, package, detail). A row for each package with another
    download source or checksum, for each address that is not plainly the one of its package, and for each new host. A
    newer version from the same place is listed apart. private: see served_scopes.
    overrides: see read_overrides."""
    def usual(sources):
        """Plain addresses in the public registry in a file of npm, which sometimes leaves them out and writes them later."""
        return new.base in ("package-lock.json", "npm-shrinkwrap.json") and bool(sources) and all(s.startswith("https://registry.npmjs.org/") for s in sources)

    private = {*private, *sourced_scopes(old), *sourced_scopes(new)}

    def served(name):
        return "*" in private or name.startswith("@") and name.split("/")[0].lower() in private

    bare = new.base in ("package-lock.json", "npm-shrinkwrap.json") and bool(old.packages) and not any(sources for sources, _ in old.packages.values())
    rows, earlier = [("host", None, h) for h in sorted(new.hosts - old.hosts) if not (bare and h == "registry.npmjs.org")], {}
    rows += [("setting", None, s) for s in sorted(new.settings - old.settings)] + [("line", None, s) for s in sorted(new.strange - old.strange)]
    if new.meta != old.meta and (old.base or new.meta and not new.berry):
        rows.append(("line", None, "an entry __metadata " + (new.meta if new.meta else "that went away")))
    for (name, version), row in old.packages.items():
        earlier.setdefault(name, {})[version] = row
    held = {}
    for name, version in new.packages:
        held.setdefault(name, []).append(version)
    for what, label, detail in compare_entries(old, new, earlier):
        other = detail.split(" ")[0]
        if what in ("misfit", "unread") and any(fits_any(held[other], text) is not False for text in (overrides or {}).get(other, ()) if other in held):
            what = "overridden"
        rows.append((what, label, detail))
    summed = any(sums for _, sums in old.packages.values())
    strong = any(not OLD_SUM.fullmatch(s) for _, sums in old.packages.values() for s in sums)
    for (name, version), (sources, sums) in sorted(new.packages.items()):
        label, before = (name + " " + version).strip(), earlier.get(name, {})
        places = ", ".join(sorted({origin(s) for s in sources})) or "the configured registry"
        faults = new.faults.get((name, version), {})
        if version in before:
            rows += [("address", label, raw) for raw in sorted(faults) if raw not in old.faults.get((name, version), {})]
            filled = not before[version][0] and usual(sources) and not faults
            if filled:
                rows.append(("source", label, STRAY) if served(name) else ("filled", label, "now from registry.npmjs.org"))
            elif before[version][0] != sources:
                rows.append(("source", label, "%s, before %s" % (places, ", ".join(sorted({origin(s) for s in before[version][0]})) or "the configured registry")))
            if before[version][1] != sums and not (filled and not before[version][1]):
                rows.append(("integrity" if sums else "no_checksum", label, ""))
            continue
        crooked = "form" in faults.values()
        same = False
        if before:
            known = {shape(s, v, True) for v, (rest, _) in before.items() for s in rest}
            filled = not faults and usual(sources) and not any(rest for rest, _ in before.values())
            same = not crooked and {shape(s, version, True) for s in sources} <= known and bool(sources) == any(rest for rest, _ in before.values())
            olds = ", ".join(sorted(before))
            past = ", ".join(sorted({origin(s) for rest, _ in before.values() for s in rest})) or "the configured registry"
            rows.append(("source", label, STRAY) if filled and served(name) else ("filled", label, "now from registry.npmjs.org, before %s without an address" % olds) if filled else
                        ("version", label, "before " + olds) if same else
                        ("source", label, places + (", at another address than before" if places == past else ", before " + past)))
        else:
            rows.append(("added", label, places))
            if served(name) and any(hosts_in(s) & OPEN_REGISTRY for s in sources):
                rows.append(("source", label, places + ", a new package, and this project uses another registry for this package"))
        if not same:
            rows += [("address", label, raw) for raw in sorted(faults)]
        if summed and not sums and any(hosts_in(s) for s in sources):
            rows.append(("no_checksum", label, ""))
        elif strong and sums and all(OLD_SUM.fullmatch(s) for s in sums) and not faults:
            rows.append(("weak", label, ""))
    kept = {name for name, _ in new.packages}
    return rows + [("removed", name, "") for name in sorted(earlier) if name not in kept]


def make_areas(files, cap):
    """Group by directory, bounding both lines and file count. Keep one owner per file."""
    def split(names, depth):
        if len(names) == 1 or (len(names) <= AREA_FILES and sum(files[n] for n in names) <= cap):
            return [names]
        groups = {}
        for name in names:
            parts = name.split("/")
            groups.setdefault(parts[depth] + "/" if len(parts) > depth + 1 else "", []).append(name)
        if list(groups) == [""]:
            parts = [[n] for n in names]
        else:
            parts = [s for key, group in sorted(groups.items())
                     for s in ([[n] for n in group] if key == "" else split(group, depth + 1))]
        joined, size = [], 0
        for part in parts:
            lines = sum(files[n] for n in part)
            if joined and size + lines <= cap and len(joined[-1]) + len(part) <= AREA_FILES:
                joined[-1].extend(part)
                size += lines
            else:
                joined.append(part)
                size = lines
        return joined

    areas = []
    for index, names in enumerate(split(sorted(files), 0) if files else [], 1):
        folders = sorted({n.rpartition("/")[0] or "." for n in names})
        common = os.path.commonpath(folders)
        label = common if common not in ("", ".") else ", ".join(sorted({f.split("/")[0] for f in folders})[:4])
        total = sum(files[n] for n in names)
        areas.append({"id": "A-%d" % index, "path": label, "lines": total, "files": sorted(names),
                      "oversize": total > cap})
    return areas


def under(name, folder):
    folder = folder.strip("/")
    return folder in ("", ".") or name == folder or name.startswith(folder + "/")


def read_json(path, limit=50_000_000):
    try:
        require(plain_file(Path(path)), "Expected a plain JSON file.")
        require(Path(path).stat().st_size <= limit, "The JSON file is larger than %d MB." % (limit // 1_000_000))
        return json.loads(Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=no_repeats)
    except (OSError, ValueError, RecursionError) as error:
        raise error if isinstance(error, Invalid) else Invalid("Cannot read the earlier findings file as JSON.") from None


def load_prior(path, private_path=None):
    """Accept our report.json, our private.json, a SARIF file, or a list of {file, line, cwe, title}.

    Findings that our report withheld or set aside come along too. Their place comes from private.json of the same run
    when it is given or lies where report put it. Such rows stay marked as private.
    """
    data, details = read_json(path), {}
    own = isinstance(data, dict) and "decision" in data
    beside = Path(path).resolve().parent.parent / "private.json"
    if private_path or (own and Path(path).resolve().parent.name == "report" and plain_file(beside)):
        extra = read_json(private_path or beside)
        fits = (isinstance(extra, dict) and own and extra.get("private") is True and
                extra.get("run_id") and extra["run_id"] == (data.get("run") or {}).get("run_id") and
                isinstance(extra.get("findings"), list))
        require(fits or not private_path, "--prior-private must be the private.json of the same run as the --prior report.")
        details = {r.get("id"): r for r in extra["findings"] if isinstance(r, dict)} if fits else {}
    rows = []
    if isinstance(data, dict) and isinstance(data.get("runs"), list):
        for run in data["runs"]:
            for result in run.get("results") or []:
                if result.get("ruleId") in (INCOMPLETE_RULE, WITHHELD_RULE):
                    continue
                place = ((result.get("locations") or [{}])[0].get("physicalLocation") or {})
                location = (place.get("artifactLocation") or {}).get("uri")
                if isinstance(location, str):
                    location = re.sub(rb"%([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]),
                                      location.encode()).decode("utf8", "replace")
                rows.append({"file": location,
                             "line": (place.get("region") or {}).get("startLine"),
                             "cwe": result.get("ruleId"), "title": (result.get("message") or {}).get("text")})
            for row in (run.get("properties") or {}).get("omitted") or []:
                rows.append({"id": row.get("id"), "cwe": row.get("cwe"), "private": row.get("private") is True,
                             "title": "finding without details, " + str(row.get("reason"))})
    elif isinstance(data, dict):
        require("findings" in data, "Unrecognized earlier findings format. Expected findings, SARIF runs or a list.")
        def group(name):
            found = data.get(name, [])
            require(isinstance(found, list) and all(isinstance(r, dict) for r in found), "Unrecognized earlier findings format.")
            return found
        if data.get("private") is True:
            rows = [{**r, "private": True} for r in group("findings") if r.get("status") not in ("refuted", "fixed", "false_alarm", "present")]
        else:
            rows = group("findings") + group("suspected")
            rows += [{**r, "private": True} for r in group("withheld")]
            rows += [{**r, "private": r.get("private") is True or r.get("file") is None} for r in group("set_aside_as_existing")]
            rows += [r for r in group("earlier_findings") if r.get("state") == "not_reassessed"]
    else:
        rows = data
    require(isinstance(rows, list) and all(isinstance(r, dict) for r in rows), "Unrecognized earlier findings format.")
    result = []
    for index, row in enumerate(rows, 1):
        private = row.get("private") is True or row.get("family") == "secrets"
        if private:
            row = {**row, **{k: v for k, v in details.get(row.get("id"), {}).items() if k in ("file", "line", "title")}}
        name, line = row.get("file"), row.get("line")
        result.append({"id": "R-%d" % index, "source_id": scrub(str(row.get("id") or ""))[:80],
                       "file": name if safe_path(name) else None, "line": line if type(line) is int and line > 0 else None,
                       "cwe": str(row.get("cwe") or "")[:80], "private": private,
                       "title": scrub(" ".join(str(row.get("title") or ("credential-class finding" if private else "untitled")).split()))[:200]})
    return result


def open_target(args):
    """Resolve repository, revision and comparison into one description."""
    repo = Path(args.repo).resolve()
    reason = "--folder-only" if args.folder_only else locate_git(repo)[2]
    is_git = reason is None
    scope = [p.rstrip("/") for p in args.path]
    require(all(p == "." or safe_path(p) for p in scope), "Use a relative repository path for --path.")
    chosen = [k for k in ("base", "commit", "range") if getattr(args, k) is not None]
    require(all(getattr(args, k).strip() for k in chosen) and (args.head is None or args.head.strip()), "Empty revision option.")
    require(args.head is None or args.base, "--head goes with --base.")
    require(args.event != "pull_request" or (args.base and args.head), "A pull_request needs both --base and --head.")
    require(args.event != "schedule" or not chosen, "A schedule measures the checkout. Omit revision options.")
    require(len(chosen) <= 1, "Choose one of --base, --commit or --range.")
    require(not chosen or is_git, "A diff review needs git, which is not used here: %s." % reason)
    mode, base, head = "tree", None, None
    if chosen:
        mode = {"base": "branch", "commit": "commit", "range": "range"}[chosen[0]]
        if args.base:
            tip = commit_id(repo, args.base)
            head = commit_id(repo, args.head or "HEAD")
            base = git(repo, "merge-base", tip, head, ok=(0, 1)).decode().split()
            require(base, "No common ancestor. Fetch the full history first.")
            base = base[0]
        elif args.commit:
            head = commit_id(repo, args.commit)
            parents = git(repo, "rev-list", "--parents", "-n", "1", head).decode().split()[1:]
            shallow = git(repo, "rev-parse", "--is-shallow-repository").strip() == b"true"
            require(parents or not shallow, "The parent commit is missing from this shallow checkout.")
            base = parents[0] if parents else git(repo, "hash-object", "-t", "tree", "--stdin", data=b"").decode().strip()
        else:
            match = re.fullmatch(r"(.+?)(\.\.\.?)(.+)", args.range)
            require(match, "Write the range as OLD..NEW.")
            base, head = commit_id(repo, match[1]), commit_id(repo, match[3])
            if match[2] == "...":
                base = git(repo, "merge-base", base, head).decode().split()[0]
    return repo, reason, scope, mode, base, head


def print_roots(repo, work, folder_only):
    """Say what will be read and written before anything is processed. Standard output stays JSON."""
    own, shared, reason = (None, None, "--folder-only") if folder_only else locate_git(repo)
    used = own and str(own) + (" of the repository " + str(shared) if own != shared else "")
    print("Input root: %s\nWork root: %s\nGit data: %s" % tuple(visible(str(p)) for p in (
        repo, work or "none, nothing is written", used or "not used, " + reason)), file=sys.stderr, flush=True)


def survey(args, work):
    """Count files and lines and cut them into areas. No pattern is searched for."""
    repo, no_git, scope, mode, base, head = open_target(args)
    is_git = no_git is None
    warnings, dirty, revision, tracked = [], None, head, None
    if is_git:
        tracked = (git(repo, "ls-tree", "-r", "--name-only", "-z", head) if head else
                   git(repo, "ls-files", "-z", "--cached", files=repo)).count(b"\0")
        if mode == "tree":
            revision = git(repo, "rev-parse", "--verify", "--quiet", "HEAD", ok=(0, 1)).decode().strip() or None
            status = git(repo, "status", "--porcelain", "-z", "--untracked-files=normal", "--ignore-submodules=all", files=repo).split(b"\0")
            ignored = work.relative_to(repo).as_posix().encode() if work and repo in work.parents else None
            dirty = any(r and not (ignored and r[3:].startswith(ignored + b"/")) for r in status)
            if dirty:
                warnings.append("The working tree has uncommitted changes. The review covers the files on disk.")
        if private_git(repo)["values"].get("core.sparsecheckout") == "true":
            warnings.append("Sparse checkout: files outside it were not available.")
    else:
        warnings.append("Read as a plain folder, without a revision to pin the result to: %s." % no_git)
    excluded = []
    for item in args.exclude:
        path, _, why = item.partition("=")
        require((safe_path(path.rstrip("/")) or path == ".") and why.strip(), "Write exclusions as PATH=REASON.")
        excluded.append((path, why.strip()[:200]))
    source, old, changes, used, outside, reached = Source(repo, head), Source(repo, base), None, set(), [], {}
    astray = {}

    def inside(name):
        return not scope or any(under(name, p) for p in scope)

    def left_out(name, side, kind=""):
        """Why a file is not reviewed, or None, and its contents."""
        reason = next(("excluded: " + why for path, why in excluded if under(name, path)), None)
        if not reason and not safe_path(name):
            reason = "unsupported file name"
        data = None if reason or may_hold_secrets(name) else side.read(name)
        reason = reason or skip_reason(name, data, kind, used)
        if data is None and name in side.large and not may_hold_secrets(name):
            reason = "larger than 1 MB"
        return reason, data

    if mode == "tree":
        # Documents come last, because the other files say which of them a program uses.
        names = sorted(list_files(repo, None, is_git, work), key=lambda n: bool(DOCS.search(n)) and not is_obeyed(n))
        lines_of = None
    else:
        changes = []
        everything = read_diff(repo, base, head)
        found = [c for c in everything if inside(c["old"]) or inside(c["new"])]
        outside = sorted({c["new"] for c in everything if not inside(c["old"]) and not inside(c["new"])})
        used, reached, astray = used_documents(repo, head, [c[k] for c in found for k in ("old", "new")])
        for index, change in enumerate(found):
            if index % 64 == 0:
                source.prefetch(c["new"] for c in found[index:index + 64] if c["status"] not in "AD")
                old.prefetch(c["old"] for c in found[index:index + 64] if c["status"] not in "AD")
            if change["status"] in "AD":
                changes.append(change)
                continue
            # A file that enters the reviewed files, or leaves them, under another name is a new file and a deleted one. A
            # file that enters them under its own name is new to the reviewer as a whole.
            (gone, before), (here, after) = left_out(change["old"], old, change["modes"][0]), left_out(change["new"], source, change["modes"][1])
            if change["status"] in "RC":
                gone, here = gone or not inside(change["old"]), here or not inside(change["new"])
                if bool(gone) != bool(here):
                    for status, name, data, modes in (("D", change["old"], before, [change["modes"][0], "000000"]), ("A", change["new"], after, ["000000", change["modes"][1]])):
                        entry = {"status": status, "modes": modes, "old": name, "new": name, "added": [], "removed": [], "hunks": []}
                        size = text_lines(name, data)
                        add_hunk(entry, *((size, 0) if status == "D" else (0, size)))
                        if inside(name) and not (status == "D" and change["status"] == "C"):
                            changes.append(entry)
                    continue
            elif gone and not here and change["status"] == "M":
                change.update(entered=True, hunks=[], added=[], removed=[])
                add_hunk(change, 0, text_lines(change["new"], after))
            changes.append(change)
        source.cache.clear()
        old.cache.clear()
        full = sum(in_full(c) for c in changes)
        if full:
            warnings.append("%s another name or mode. diff prints them in full, also the lines that did not change, and the line count leaves those out." % (
                "1 file has" if full == 1 else "%d files have" % full))
        lines_of = {c["new"]: sum(b - a + 1 for a, b in c["added"] + c["removed"]) for c in changes}
        names = sorted(lines_of)
    roots, pages, patterns = {}, {}, []  # of a whole tree, see follow
    deleted = {c["new"] for c in changes or () if c["status"] == "D"}
    fresh = {c["new"]: c["status"] == "A" and c["modes"][1] != "120000" for c in changes or ()}
    kinds = {c["new"]: c["modes"][c["status"] != "D"] for c in changes or ()}
    files, hashes, skipped = {}, {}, {}
    known = Names(base_key(n) for n in names if PAGE.search(n) or IMAGE_NAME.search(n)) if mode == "tree" else None
    if mode == "tree":
        where = Links(names, links_at(repo, None, names, source))
        views, astray = linked_pages(where, source)
        source.cache.clear()
        add_views(views, where, known, known, used, roots, patterns)
    for index, name in enumerate(names):
        if head and index % 64 == 0:
            batch = [n for n in names[index:index + 64] if not any(under(n, path) for path, _ in excluded)]
            source.prefetch(n for n in batch if n not in deleted)
            old.prefetch(n for n in batch if n in deleted)
        if mode == "tree" and scope and not any(under(name, p) for p in scope):
            continue
        if mode == "tree" and where.ends and DOCS.search(name) and name not in where.links and any(base_key(n) in used for n in where.others(name) or ()):
            used.add("/" + name)
        reason, data = left_out(name, old if name in deleted else source, kinds.get(name, ""))
        if mode == "tree" and data and not reason:
            fresh_words = where.handed(name, data, known)
            used |= fresh_words | {"/" + path for word in fresh_words if word[:1] == "\0" for path in where.leads(word[1:])}
            if gives_orders(name, data):
                roots[visible(name)] = where.said(data, known)
            patterns.append((name, name_patterns(name, data)))
        if mode == "tree" and data and PAGE.search(name):
            pages.setdefault(base_key(name), set()).update(where.said(data, known))
        if changes is not None and not reason and name not in deleted and not data.strip(b" \t\r\n") and fresh.get(name):
            reason = "empty"  # a new file without any text
        source.cache.pop(name, None)
        old.cache.pop(name, None)
        if reason:
            skipped.setdefault(reason, []).append(name)  # exactly as listed, to compare with a later list
            continue
        hashes[name] = hashlib.sha256(data).hexdigest()
        files[name] = lines_of[name] if lines_of else data.count(b"\n") + bool(data and not data.endswith(b"\n"))
    for path in scope:
        require(any(under(n, path) for n in names) or any(under(c["old"], path) for c in changes or ()),
                "A --path matches no files in this target.")
    skipped = {reason: sorted(rows) for reason, rows in sorted(skipped.items())}
    if mode == "tree":
        where.settle(source, used, roots, pages, known, astray)
        reached = where.reached(skipped.get("documentation", []), follow(roots, pages), patterns)
    reached = {n: reached[n] for n in skipped.get("documentation", []) if n in reached}
    policy = EFFORT[args.effort]
    areas = make_areas(files, policy["slice"])
    total = sum(files.values())
    if any(a["oversize"] for a in areas):
        warnings.append("A single file exceeds the area line budget. Use the windows in run.json.")
        for area in areas:
            if area["oversize"]:
                width = policy["slice"]
                area["windows"] = [[i, min(i + width - 1, area["lines"])] for i in range(1, area["lines"] + 1, width)]
    if args.max_lines is not None:
        require(args.max_lines >= 0, "--max-lines cannot be negative.")
    if args.max_lines is not None and total > args.max_lines:
        raise Invalid("The target has %d lines in scope, over the --max-lines limit of %d. Split it or raise the limit."
                      % (total, args.max_lines))
    options = {"effort": args.effort, "threshold": args.threshold, "include_existing": args.include_existing,
               "public": args.public, "max_lines": args.max_lines, "private_cwes": sorted(set(args.private_cwe) | PRIVATE_CWES)}
    require(all(re.fullmatch(r"CWE-[1-9][0-9]{0,4}", c) for c in options["private_cwes"]), "Write classes as CWE-123.")
    flags = {"effort": "--effort", "threshold": "--threshold", "include_existing": "--include-existing", "public": "--public"}
    defaults = ["%s %s" % (flag, str(options[key]).lower()) for key, flag in flags.items()
                if not any(a == flag or a.startswith(flag + "=") for a in sys.argv)]
    prior = load_prior(args.prior, args.prior_private) if args.prior else []
    require(args.prior or not args.prior_private, "--prior-private goes with --prior.")
    blind = sum(p["private"] and p["file"] is None for p in prior)
    if blind:
        warnings.append("%s withheld without a place. Pass --prior-private to re-check at the place." % (
            "1 earlier finding is" if blind == 1 else "%d earlier findings are" % blind))
    run = {"schema": SCHEMA, "mode": mode, "revision": revision, "base": base, "dirty": dirty, "git": is_git,
           "tracked_files": tracked, "changed_files": len(changes) if changes is not None else None,
           "changed_lines": sum(lines_of.values()) if lines_of is not None else None,
           "scope": scope or ["."], "options": options, "defaults_used": defaults, "warnings": warnings,
           "files": len(files), "lines": total, "areas": areas, "hashes": hashes, "skipped": skipped,
           "changes": changes, "outside": outside, "reached": reached, "prior": prior,
           "astray": {n: t for n, t in sorted(astray.items()) if inside(n) and not any(under(n, path) for path, _ in excluded)}}
    if args.compare_work:
        before = read_json(Path(args.compare_work) / "run.json")
        require(before.get("schema") == SCHEMA and before.get("repo") == str(repo) and
                before.get("mode") == mode == "tree" and before.get("scope") == run["scope"],
                "--compare-work needs a previous tree run on this repository and scope.")
        previous = before["hashes"]
        run["comparison"] = {
            "added": sorted(hashes.keys() - previous.keys()), "removed": sorted(previous.keys() - hashes.keys()),
            "changed": sorted(n for n in hashes.keys() & previous.keys() if hashes[n] != previous[n]),
            "unchanged": sum(previous.get(n) == value for n, value in hashes.items())}
    return repo, run


def summarize_size(run):
    policy, areas = EFFORT[run["options"]["effort"]], run["areas"]
    tokens = run["lines"] * 12 * policy["passes"]
    if run["mode"] != "tree":
        advice = "Review the whole change."
    elif run["lines"] <= 12000:
        advice = "Review the whole target."
    elif run["lines"] <= 60000:
        advice = "Review the whole target with several reviewers in parallel, or start with the most exposed areas."
    else:
        advice = "Start with a named area (--path). A whole review of this size is long."
    return {"mode": run["mode"], "revision": run["revision"], "base": run["base"], "dirty": run["dirty"],
            **{k: run[k] for k in ("tracked_files", "changed_files", "changed_lines", "comparison") if k in run},
            "files": run["files"], "lines": run["lines"],
            "areas": [{"id": a["id"], "path": a["path"], "files": len(a["files"]), "lines": a["lines"]} for a in areas],
            "skipped": {k: len(v) for k, v in run["skipped"].items()},
            "reading_passes": len(areas) * policy["passes"],
            "reading_windows": sum(len(a.get("windows", [None])) for a in areas) * policy["passes"],
            "rough_tokens_to_read": tokens, "estimate_basis": "12 tokens per line in scope, before context files and challenges",
            "recommendation": advice, "warnings": run["warnings"], "defaults_used": run["defaults_used"]}


def publish(path, body):
    """Replace a single file without writing through a link or exposing a partial result."""
    require(not is_link(path), "An output path is a link. Use a private work folder.")
    temp = path.with_name("." + path.name + "." + os.urandom(12).hex())
    try:
        with open(temp, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
            stream.write(body)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def dump(path, value):
    publish(path, (json.dumps(value, indent=2, ensure_ascii=True) + "\n").encode())


def input_root(args):
    require(Path(args.repo).is_dir(), "--repo is not an existing folder.")
    return Path(args.repo).resolve()


def measure(args):
    print_roots(input_root(args), None, args.folder_only)
    print(json.dumps(summarize_size(survey(args, None)[1]), indent=2))
    return 0


def start(args):
    root, work = input_root(args), Path(args.work)
    require(not is_link(work), "The work folder must not be a link.")
    named = Path(os.path.abspath(work))
    work = work.resolve()
    require(root in work.parents or not {root, Path(os.path.abspath(args.repo))} & set(named.parents),
            "A link inside the reviewed folder leads the work folder elsewhere. Name another folder.")
    require(work != root, "Use a separate work folder.")
    require(".git" not in (p.lower() for p in work.parts), "Keep the work folder outside git metadata.")
    require(not work.exists() or (work.is_dir() and not any(work.iterdir())),
            "The work folder is not empty. Use check to resume it, or name a new folder.")
    print_roots(root, work, args.folder_only)
    repo, run = survey(args, work)
    summary = summarize_size(run)
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in ("findings", "verdicts", "coverage", "rechecks", "fixes"):
        (work / name).mkdir(parents=True, exist_ok=True)
    (work / ".gitignore").write_text("*\n", encoding="utf-8")
    run["repo"] = str(repo)
    run["nonce"] = os.urandom(16).hex()  # two identical measurements must have distinct private records
    dump(work / "run.json", run)
    summary["run_id"] = hashlib.sha256((work / "run.json").read_bytes()).hexdigest()
    print(json.dumps(summary, indent=2))
    return 0


def leads(args):
    """Search the measured files for the patterns in LEADS."""
    review = Review(args.work, args.run_id)
    run, rows, found = review.run, review.run["areas"], []
    owner = {name: area["id"] for area in rows for name in area["files"]}
    changes = {c["new"]: c for c in run["changes"] or ()}
    for name in [*owner, *run["skipped"].get("documentation", [])]:
        if changes.get(name, {}).get("status") == "D":
            continue
        data = review.source.read(name)
        hits = find_leads(name, data) if data is not None else []
        if changes.get(name, {}).get("modes", [""])[-1] == "120000":
            hits.append({"file": name, "line": 1, "family": "file_handling", "label": "symbolic link"})
        for lead in hits:
            lead["area"] = owner.get(name)
            if not lead["area"] and lead["label"] == MIXED:
                continue  # prose mixes scripts
            if review.diff:
                lead["changed"] = any(a - 10 <= lead["line"] <= b + 3 for a, b in changes[name]["added"])  # on or near a change
            found.append(lead)
    found.sort(key=lambda l: (l["file"], l["line"]))
    dump(review.work / "leads.json", found)
    print(json.dumps({"leads": len(found), "by_family": {f: n for f in FAMILIES for n in [sum(l["family"] == f for l in found)] if n},
                      "by_area": {a["id"]: sum(l["area"] == a["id"] for l in found) for a in rows}, "file": "leads.json"}, indent=2))
    return 0


# --------------------------------------------------------------------------- records

def cvss(vector):
    """CVSS 3.1 base score and rating from a full base vector in the standard order."""
    match = re.fullmatch(r"CVSS:3\.1/AV:([NALP])/AC:([LH])/PR:([NLH])/UI:([NR])/S:([UC])/C:([NLH])/I:([NLH])/A:([NLH])",
                         vector if type(vector) is str else "")
    require(match, "cvss must be a full CVSS:3.1 base vector (AV, AC, PR, UI, S, C, I, A)")
    av, ac, pr, ui, scope, c, i, a = match.groups()
    d = Decimal
    residual = {"N": d(1), "L": d(".78"), "H": d(".44")}
    loss = 1 - residual[c] * residual[i] * residual[a]
    impact = (d("6.42") * loss if scope == "U" else
              d("7.52") * (loss - d(".029")) - d("3.25") * (loss - d(".02")) ** 15)
    if impact <= 0:
        return 0.0, "none"
    access = {"N": ".85", "A": ".62", "L": ".55", "P": ".20"}[av]
    privilege = {"U": {"N": ".85", "L": ".62", "H": ".27"}, "C": {"N": ".85", "L": ".68", "H": ".50"}}[scope][pr]
    ease = d("8.22") * d(access) * d({"L": ".77", "H": ".44"}[ac]) * d(privilege) * d({"N": ".85", "R": ".62"}[ui])
    raw = min(d(10), (impact + ease) * (1 if scope == "U" else d("1.08")))
    score = raw.quantize(d(".00001"), rounding=ROUND_HALF_UP).quantize(d(".1"), rounding=ROUND_CEILING)
    return float(score), next(name for name, floor in (("critical", 9), ("high", 7), ("medium", 4), ("low", 0)) if score >= floor)


def no_repeats(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "repeated key")
    return result


class Review:
    """Load every record once, collect all problems, and derive statuses."""

    def __init__(self, work, run_id=None):
        require(not is_link(work), "The work folder must not be a link.")
        self.work = Path(work).resolve()
        require(self.work.is_dir(), "--work is not an existing folder.")
        path = self.work / "run.json"
        require(plain_file(path), "No run.json here. Run start first. If no run could be opened, use report --stopped.")
        raw = path.read_bytes()
        self.run_id = hashlib.sha256(raw).hexdigest()
        require(run_id is None or run_id == self.run_id, "run.json changed since start. The run cannot be trusted.")
        self.run = json.loads(raw.decode("utf-8"), object_pairs_hook=no_repeats)
        require(self.run.get("schema") == SCHEMA, "This run was made by another version.")
        self.repo = Path(self.run["repo"])
        self.options = self.run["options"]
        self.policy = EFFORT[self.options["effort"]]
        self.diff = self.run["mode"] != "tree"
        self.source = Source(self.repo, self.run["revision"] if self.diff else None)
        self.old = Source(self.repo, self.run["base"]) if self.diff else None
        self.roots = [self.repo, self.work, Path.home()]
        for directory in ("coverage", "findings", "verdicts", "rechecks", "fixes"):
            record_dir = self.work / directory
            require(not is_link(record_dir) and record_dir.is_dir(), directory + " must be a plain record folder.")
        self.errors, self.notes, self.secrets, self.invalid_findings = [], [], set(), []
        self.source.redactions = self.secrets
        if self.diff:
            self.old.redactions = self.secrets
        self.finding_hashes = {}
        self.findings = self._load("findings", self._finding)
        self.verdicts = self._load("verdicts", self._verdict)
        self.coverage = self._load("coverage", self._coverage)
        self.rechecks = self._load("rechecks", self._recheck)
        self.fixes = self._load("fixes", self._fix)
        self.surface = self._surface()
        self.skip_accounts = self._skip_accounts()
        self._judge()

    # -- loading

    def _read(self, path, label):
        try:
            require(plain_file(path) and path.stat().st_size <= 1_000_000, "not a plain file under 1 MB")
            data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=no_repeats)
            require(type(data) is dict, "expected one JSON object")
            return data
        except Invalid as error:
            self.errors.append(label + ": " + str(error))
        except (OSError, ValueError, RecursionError):
            self.errors.append(label + ": not readable as UTF-8 JSON")

    def _load(self, folder, parse):
        rows = []
        for path in sorted((self.work / folder).glob("*.json")):
            label = folder + "/" + path.name
            data = self._read(path, label)
            if data is None:
                if folder == "findings":
                    self.invalid_findings.append(label)
                continue
            try:
                if folder == "findings" and type(data.get("id")) is str:
                    self.finding_hashes[data["id"]] = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
                rows.append(parse(data))
            except Invalid as error:
                self.errors.append(label + ": " + str(error))
                if folder == "findings":
                    self.invalid_findings.append(label)
        return sorted(rows, key=lambda r: int(r["id"][2:])) if folder == "findings" else rows

    def _shape(self, data, needed, optional=""):
        needed, optional = set(needed.split()), set(optional.split())
        missing, extra = needed - data.keys(), data.keys() - needed - optional
        problems = []
        if missing:
            problems.append("missing " + ", ".join(sorted(missing)))
        if extra:
            problems.append("unknown field " + ", ".join(sorted(scrub(str(k))[:40] for k in extra)))
        require(not problems, ". ".join(problems))

    def _text(self, data, *names, limit=1500):
        problems = []
        for name in names:
            value = data[name]
            if type(value) is not str or not value.strip() or len(value) > limit:
                problems.append("%s must be text of 1 to %d characters" % (name, limit))
            elif has_secret(value):
                problems.append(name + " seems to contain a credential value. Describe it by location only")
        require(not problems, ". ".join(problems))

    def _choice(self, data, name, allowed):
        require(type(data[name]) is str and data[name] in allowed, name + " must be one of " + ", ".join(allowed))

    def _id(self, value, prefix, name):
        require(type(value) is str and re.fullmatch(prefix + r"-[1-9][0-9]{0,5}", value), name + " must look like " + prefix + "-1")
        return value

    def _place(self, item, label):
        """A location must exist at the reviewed revision, or on the base side of a diff."""
        side = item.get("side", "head")
        require(side == "head" or (side == "base" and self.diff), label + ": side base is only for diff reviews")
        require(safe_path(item["file"]), label + ": use a path relative to the repository root")
        text = (self.old if side == "base" else self.source).line(item["file"], item["line"])
        if text is None:
            body = (self.old if side == "base" else self.source).read(item["file"])
            raise Invalid(label + (": no such file at the reviewed revision" if body is None else
                                   ": the file has only %d lines" % (body.count(b"\n") + bool(body and not body.endswith(b"\n")))
                                   if type(item["line"]) is int and item["line"] > 0 else ": line must be a positive number"))
        require(visible(text).strip() or may_hold_secrets(item["file"]), label + ": that line is blank. Cite the line that shows the point")
        return text

    def _places(self, rows, name, least=1):
        require(type(rows) is list and len(rows) >= least, "%s needs at least %d location" % (name, least))
        problems = []
        for index, row in enumerate(rows, 1):
            try:
                require(type(row) is dict, name + " entries must be objects")
                self._shape(row, "file line note", "side last" if name == "dismissed" else "side")
                self._text(row, "note", limit=500)
                self._place(row, "location")
                if "last" in row:
                    require(type(row["last"]) is int and row["last"] >= row["line"] and self._place({**row, "line": row["last"]}, "last") is not None, "last must be a line at or after line")
            except Invalid as error:
                problems.append("%s %d: %s" % (name, index, error))
        require(not problems, ". ".join(problems))

    def _finding(self, data):
        self._shape(data, "id title claim family cwe file line symbol evidence attacker route preconditions impact cvss remedy proposer",
                    "kind origin side summary")
        self._id(data["id"], "F", "id")
        require(data["id"] not in {f["id"] for f in getattr(self, "_seen", [])}, "repeated finding id")
        data = {"kind": "weakness", "origin": "unknown" if self.diff else "existing", "side": "head", **data}
        self._text(data, "title", limit=120)
        self._text(data, "claim", "route", "impact", "remedy")
        self._text(data, "symbol", "proposer", limit=200)
        if "summary" in data:
            self._text(data, "summary", limit=600)
        self._choice(data, "family", FAMILIES)
        self._choice(data, "attacker", tuple(ATTACKERS))
        self._choice(data, "kind", ("weakness", "hardening"))
        self._choice(data, "origin", ("introduced", "existing", "unknown"))
        require(type(data["cwe"]) is str and re.fullmatch(r"CWE-[1-9][0-9]{0,4}", data["cwe"]), "cwe must look like CWE-89")
        text = self._place(data, "location")
        self._places(data["evidence"], "evidence", 2 if data["kind"] == "hardening" else 1)
        require(type(data["preconditions"]) is list, "preconditions must be a list, empty when there are none")
        for item in data["preconditions"]:
            self._text({"preconditions": item}, "preconditions", limit=300)
        data["score"], data["severity"] = cvss(data["cvss"])
        data["private"] = data["family"] == "secrets" or data["cwe"] in self.options["private_cwes"]
        if data["private"]:
            found = line_secrets(text)
            for row in data["evidence"]:  # context lines: only literals given to a credential name
                found |= {m[2] for p in (URL_LOGIN, ASSIGNED) for m in p.finditer(self._place(row, "evidence"))}
            prose = json.dumps({k: v for k, v in data.items() if k not in FIXED | {"file", "symbol"}})
            require(not has_secret(prose, found - {data["symbol"]}), "a credential value from the cited line appears in the text. Remove it")
            self.secrets |= found
        places = [data, *data["evidence"]]
        data["on_added_line"] = data["side"] == "head" and self._changed(data["file"], data["line"], "head")
        touched = any(self._changed(p["file"], p["line"], p.get("side", "head")) for p in places)
        require(data["origin"] != "introduced" or touched,
                "origin introduced needs the location or an evidence entry on a changed line")
        level = ATTACKERS[data["attacker"]]
        if level and "/PR:%s/" % level not in data["cvss"]:
            self.notes.append("%s: attacker is %s but the vector uses another PR value. Check the rating." % (data["id"], data["attacker"]))
        blind = {"finding": data["id"], "claim": data["claim"], "weakness_class": data["cwe"], "file": data["file"],
                 "line": data["line"], "side": data["side"], "symbol": data["symbol"], "revision": self.run["revision"]}
        body = (self.old if data["side"] == "base" else self.source).read(data["file"])
        if data["symbol"].split(".")[-1].strip("()").encode() not in body and not may_hold_secrets(data["file"]):
            self.notes.append("%s: the symbol does not occur in the cited file. Check the location." % data["id"])
        seal = json.dumps(blind, sort_keys=True).encode() + hashlib.sha256(body).digest()
        data["blind"], data["claim_sha256"] = blind, hashlib.sha256(seal).hexdigest()
        self._seen = getattr(self, "_seen", []) + [data]
        return data

    def _changed(self, name, line, side):
        for change in self.run["changes"] or ():
            path, ranges = (change["old"], change["removed"]) if side == "base" else (change["new"], change["added"])
            if path == name and any(a <= line <= b for a, b in ranges):
                return True
        return False

    def _verdict(self, data):
        self._shape(data, "finding claim_sha256 reviewer method verdict checked reason", "cvss")
        self._id(data["finding"], "F", "finding")
        self._choice(data, "method", tuple(METHODS))
        self._choice(data, "verdict", ("upheld", "refuted", "unsure"))
        self._text(data, "reviewer", limit=200)
        self._text(data, "reason")
        self._places(data["checked"], "checked")
        if "cvss" in data:
            data["score"], data["severity"] = cvss(data["cvss"])
        return data

    def _coverage(self, data):
        self._shape(data, "area reviewer read families", "not_read steering dismissed notes")
        area = next((a for a in self.run["areas"] if a["id"] == data["area"]), None)
        require(area, "unknown area")
        self._text(data, "reviewer", limit=200)
        if "notes" in data:
            self._text(data, "notes")
        unread = data.setdefault("not_read", [])
        require(type(unread) is list, "not_read must be a list")
        for row in unread:
            require(type(row) is dict, "not_read entries must be objects")
            self._shape(row, "file reason", "lines side")
            require(safe_path(row["file"]), "not_read needs a relative file name")
            self._text(row, "reason", limit=300)
            require("lines" in row or "side" not in row, "not_read: side goes with lines")
        data["hidden"] = [self._hidden_lines(row, area) for row in unread if "lines" in row]
        unread = data["not_read"] = [row for row in unread if "lines" not in row]
        names = {row["file"] for row in unread}
        require(len(names) == len(unread), "duplicate not_read file")
        require(not names & {row["file"] for row in data["hidden"]}, "not_read: name a file whole or by lines, not both")
        if data["read"] == "all":
            done = set(area["files"]) - names
        else:
            require(type(data["read"]) is list and all(type(n) is str for n in data["read"]), "read must be \"all\" or a list of files")
            done = set(data["read"])
            require(len(done) == len(data["read"]), "duplicate read file")
        require(done | names <= set(area["files"]) and not done & names, "read and not_read must name files of this area, once each")
        data["done"] = sorted(done)
        require(type(data["families"]) is dict and set(data["families"]) == set(FAMILIES),
                "families must have exactly these keys: " + ", ".join(FAMILIES))
        for name, value in data["families"].items():
            require(type(value) is str and (value in ("checked", "not_applicable") or re.match(r"not_checked: \S", value)),
                    name + " must be checked, not_applicable, or \"not_checked: reason\"")
            require(len(value) <= 300 and not has_secret(value), name + ": shorten the reason and leave out values")
        self._places(data.setdefault("steering", []), "steering", 0)
        self._places(data.setdefault("dismissed", []), "dismissed", 0)
        return data

    def _hidden_lines(self, row, area):
        """An account for text that show and diff hide, by lines. The rest of the file still has to be read."""
        side, span = row.get("side", "head"), line_range(row["lines"])
        require(side == "head" or (side == "base" and self.diff), "not_read: side base is only for diff reviews")
        files = area["files"] if side == "head" else [c["old"] for c in self.run["changes"] if c["new"] in area["files"]]
        shown = (self.old if side == "base" else self.source).shown(row["file"]) if row["file"] in files else None
        require(shown, "not_read: lines needs a text file of this area")
        require(span and span[1] <= len(shown.rows), "not_read: write lines as FIRST:LAST, inside the file")
        plain_line = next((n for n in range(span[0], span[1] + 1) if n not in shown.spans and not flagged(shown.odd.get(n, ())) and shown.rows[n - 1].strip()), None)
        require(plain_line is None, "not_read: line %s of the range is shown in full, so read it. lines is only for masked text and for lines that the first line of the report names" % plain_line)
        return {"file": row["file"], "side": side, "first": span[0], "last": span[1], "reason": row["reason"]}

    def _recheck(self, data):
        self._shape(data, "prior state reviewer checked", "finding")
        require(data["prior"] in {p["id"] for p in self.run["prior"]}, "unknown earlier finding")
        self._choice(data, "state", ("present", "fixed", "false_alarm", "not_reassessed"))
        self._text(data, "reviewer", limit=200)
        self._places(data["checked"], "checked", 0 if data["state"] == "not_reassessed" else 1)
        require(data["state"] != "present" or "finding" in data, "present needs the id of the new finding record")
        if "finding" in data:
            self._id(data["finding"], "F", "finding")
        if data["state"] in ("fixed", "false_alarm"):
            require(any(row.get("side", "head") == "head" for row in data["checked"]),
                    "cite the current revision for this state")
        return data

    def _fix(self, data):
        self._shape(data, "finding patch_sha256 author summary verifier challenger")
        self._id(data["finding"], "F", "finding")
        self._text(data, "summary")
        self._text(data, "author", limit=200)
        for role in ("verifier", "challenger"):
            row = data[role]
            require(type(row) is dict, role + " must be an object")
            self._shape(row, "reviewer method verdict note" + (" tests" if role == "verifier" else ""))
            self._text(row, "reviewer", "note")
            self._choice(row, "method", tuple(METHODS))
            self._choice(row, "verdict", ("approve", "object"))
        self._choice(data["verifier"], "tests", ("passed", "failed", "not_run", "none_exist"))
        return data

    def _surface(self):
        path = self.work / "surface.json"
        if not path.exists():
            return None
        data = self._read(path, "surface.json")
        if data is None:
            return None
        try:
            self._shape(data, "entries hardening_pass", "none_because")
            require(type(data["hardening_pass"]) is bool, "hardening_pass must be true or false")
            require(type(data["entries"]) is list, "entries must be a list")
            require(data["entries"] or "none_because" in data, "an empty map needs none_because, a sentence that says why there is nothing to map")
            if "none_because" in data:
                self._text(data, "none_because", limit=300)
            for index, row in enumerate(data["entries"], 1):
                require(type(row) is dict, "entries must be objects")
                self._shape(row, "kind name file line exposure note")
                self._choice(row, "kind", SURFACE_KINDS)
                self._choice(row, "exposure", EXPOSURES)
                self._text(row, "name", "note", limit=300)
                self._place(row, "entry %d" % index)
            return data
        except Invalid as error:
            self.errors.append("surface.json: " + str(error))

    def _skip_accounts(self):
        """Reasons given in skipped.json for skipped files."""
        path = self.work / "skipped.json"
        if not os.path.lexists(path):
            return []
        data = self._read(path, "skipped.json")
        if data is None:
            return []
        try:
            self._shape(data, "reviewer files")
            self._text(data, "reviewer", limit=200)
            require(type(data["files"]) is list, "files must be a list")
            names, rows = {n: n for paths in [*self.run["skipped"].values(), self.run["astray"]] for n in paths}, []
            names.update({visible(n): n for n in names})  # check prints odd names in this form
            for row in data["files"]:
                require(type(row) is dict, "files entries must be objects")
                self._shape(row, "file reason")
                self._text(row, "reason", limit=300)
                require(type(row["file"]) is str and row["file"] in names, "name a file that this run skipped, exactly as check prints it")
                rows.append({"file": names[row["file"]], "reason": row["reason"], "reviewer": data["reviewer"]})
            require(len({r["file"] for r in rows}) == len(rows), "duplicate file")
            return rows
        except Invalid as error:
            self.errors.append("skipped.json: " + str(error))
            return []

    # -- judging

    def _need(self, text, fact=None):
        """Open work. text tells a reviewer who goes on what to do. fact is the wording for a run that was stopped on purpose."""
        self.todo.append(text)
        self.facts[text] = fact or text

    def _judge(self):
        known = {f["id"]: f for f in self.findings}
        self.todo, self.facts = [], {}
        for verdict in self.verdicts:
            if verdict["finding"] not in known and not any(e.startswith("findings/") for e in self.errors):
                self.errors.append("A verdict names %s, which has no valid finding record" % verdict["finding"])
        for finding in self.findings:
            if not finding["private"] and any(v in finding[k] for v in self.secrets for k in ("title", "claim", "route", "impact", "remedy")):
                self.notes.append("%s: some words are masked in the report, because they equal a value on a cited credential line." % finding["id"])
            votes, notes = {}, []
            for verdict in self.verdicts:
                if verdict["finding"] != finding["id"]:
                    continue
                if verdict["claim_sha256"] != finding["claim_sha256"]:
                    notes.append("a verdict answers an older claim or file")
                elif verdict["reviewer"] == finding["proposer"]:
                    notes.append("the proposer cannot judge their own finding")
                else:
                    votes[verdict["reviewer"]] = verdict
            answers = {v["verdict"] for v in votes.values()}
            if len(votes) < self.policy["votes"]:
                finding["status"] = "pending"
                self._need("%s needs %d more challenger verdict%s%s" % (
                    finding["id"], self.policy["votes"] - len(votes), "s" if self.policy["votes"] - len(votes) > 1 else "",
                    " (" + "; ".join(notes) + ")" if notes else ""), finding["id"] + " was not fully challenged")
            else:
                finding["status"] = {frozenset({"upheld"}): "confirmed", frozenset({"refuted"}): "refuted"}.get(
                    frozenset(answers), "suspected")
            finding["votes"] = [{k: v[k] for k in ("reviewer", "method", "verdict", "reason") if k in v} |
                                {"checked": v["checked"], "severity": v.get("severity")} for v in votes.values()]
        by_area = {}
        for entry in self.coverage:
            rows = by_area.setdefault(entry["area"], {})
            if entry["reviewer"] in rows:
                self.errors.append(entry["area"] + ": duplicate coverage from one reviewer. Update the original record.")
            rows[entry["reviewer"]] = entry
        for area in self.run["areas"]:
            rows = by_area.get(area["id"], {})
            area["reviewers"] = sorted(rows)
            area["not_read"] = [r for c in rows.values() for r in c["not_read"]]
            area["hidden"] = [r for c in rows.values() for r in c["hidden"]]
            area["files_read"] = len({n for c in rows.values() for n in c["done"]})
            # Two reviewers reading disjoint halves is not two passes.
            all_files = set(area["files"])
            area["remaining"] = {person: sorted(all_files - set(c["done"]) - {r["file"] for r in c["not_read"]})
                                 for person, c in rows.items()}
            area["unaccounted"] = sorted({n for files in area["remaining"].values() for n in files}) if rows else area["files"]
            area["passes_missing"] = max(0, self.policy["passes"] - len(rows))
            area["unassessed"] = (None if len(rows) >= self.policy["passes"] and not area["unaccounted"] else "no coverage record" if not rows else
                                  "%d of %d files unaccounted for" % (len(area["unaccounted"]), len(area["files"])) if area["unaccounted"] else
                                  "%d of %d passes" % (len(rows), self.policy["passes"]))
            if len(rows) < self.policy["passes"]:
                self._need("%s (%s) needs %d more coverage record%s" % (
                    area["id"], area["path"], self.policy["passes"] - len(rows), "s" if self.policy["passes"] - len(rows) > 1 else ""),
                    "%s (%s) was not reviewed" % (area["id"], area["path"]) if not rows else
                    "%s (%s) was read in %d of %d passes" % (area["id"], area["path"], len(rows), self.policy["passes"]))
            elif area["unaccounted"]:
                self._need("%s has %d file(s) neither read nor listed as not read" % (area["id"], len(area["unaccounted"])))
            else:
                # Complete paperwork about nothing is not a review: each pass must have read a file and checked a family.
                for person, record in sorted(rows.items()):
                    values = record["families"].values()
                    empty = ("none of its files was read" if not record["done"] else "no weakness family was checked"
                             if "checked" not in values and any(v.startswith("not_checked") for v in values) else None)
                    if empty and not area["unassessed"]:
                        area["unassessed"] = empty
                        self._need("%s: %s, so nothing was assessed there. Read part of it, or open a run that leaves it out with --exclude and a reason"
                                   % (area["id"], empty), "%s: %s" % (area["id"], empty))
        self.pattern_record, self.lead_places = False, set()
        artifact = self.work / "leads.json"
        if os.path.lexists(artifact):
            try:
                records = read_json(artifact)
                self.pattern_record = isinstance(records, list) and all(
                    isinstance(item, dict) and safe_path(item.get("file")) and type(item.get("line")) is int
                    and item["line"] > 0 for item in records)
                if self.pattern_record:
                    self.lead_places = {(r["file"], r["family"]) for r in records if type(r.get("family")) is str and r.get("changed", True)}
            except Invalid:
                pass
            if not self.pattern_record:
                self.errors.append("leads.json: invalid or incomplete JSON record")
        if self.run["areas"] and not self.pattern_record:
            self._need("the pattern pass has not been run. Use leads", "no pattern search was done")
        if not self.diff and self.policy["surface"] and self.run["areas"]:
            if not self.surface and not any(e.startswith("surface.json") for e in self.errors):
                self._need("surface.json, the attack surface map, is missing", "no attack surface was mapped")
            elif self.surface and self.policy["hardening"] and not self.surface["hardening_pass"]:
                self._need("the hardening pass has not been done")
        if not self.run["areas"] and not self.diff:
            self._need("no reviewable file is in scope")
        self.drift = []
        self.prior = []
        states = {f["id"]: f["status"] for f in self.findings}
        for old in self.run["prior"]:
            row = {**old, "state": "not_reassessed", "reviewer": None, "evidence": []}
            answers = [c for c in self.rechecks if c["prior"] == old["id"]]
            if not answers:
                self._need("%s, an earlier finding, has no recheck record. Read the code, or record not_reassessed" % old["id"],
                           "%s, an earlier finding, was not re-checked" % old["id"])
            for check in answers:
                state = check["state"] if len({c["state"] for c in answers}) == 1 else "not_reassessed"
                if state == "present" and states.get(check["finding"]) not in ("confirmed", "suspected"):
                    state = "not_reassessed"
                row.update(state=state, reviewer=check["reviewer"], finding=check.get("finding"), evidence=[
                    {"file": c["file"], "line": c["line"], "note": c["note"], "side": c.get("side", "head"),
                     "sha256": hashlib.sha256((self.old if c.get("side") == "base" else self.source).read(c["file"])).hexdigest()}
                    for c in check["checked"]])
            # A fix can sit in another file, but such evidence alone does not show that the reported place is safe.
            own = {old["file"]} | {c["new"] for c in self.run["changes"] or () if c["old"] == old["file"]}
            row["evidence_elsewhere"] = bool(row["state"] in ("fixed", "false_alarm") and old["file"] and any(self.source.read(n) for n in own) and
                                             not any(e["side"] == "head" and e["file"] in own for e in row["evidence"]))
            self.prior.append(row)
        self.patches = {}
        for fix in self.fixes:
            finding = known.get(fix["finding"])
            path = self.work / "fixes" / (fix["finding"] + ".patch")
            people = [fix["author"], fix["verifier"]["reviewer"], fix["challenger"]["reviewer"]]
            problem = None
            if not finding or finding["status"] != "confirmed":
                problem = "the finding is not confirmed"
            elif finding["private"]:
                problem = "credential findings get no patch, because it would repeat the value"
            elif not plain_file(path) or hashlib.sha256(path.read_bytes()).hexdigest() != fix["patch_sha256"]:
                problem = "the patch is missing or changed after review"
            elif patch_secret(path.read_bytes(), self.secrets):
                problem = "the patch text contains a credential value or key text"
            elif len(set(people)) < 3:
                problem = "author, verifier and challenger must differ"
            elif fix["verifier"]["tests"] == "failed" or "object" in (fix["verifier"]["verdict"], fix["challenger"]["verdict"]):
                problem = "a reviewer objected or tests failed"
            elif not self.run["git"] or not applies_cleanly(self.repo, path.read_bytes()):
                problem = "the patch cannot be applied cleanly to the current files"
            self.patches[fix["finding"]] = {"released": problem is None, "reason": problem, "file": "fixes/%s.patch" % fix["finding"],
                                            "summary": fix["summary"], "tests": fix["verifier"]["tests"],
                                            "methods": [fix["verifier"]["method"], fix["challenger"]["method"]]}

    private_documents = frozenset()  # documents with a credential, known once the skipped files are settled

    def settle_skips(self, public=False):
        """Say of every skipped file why nobody needs to read it, or ask for an account. This does not depend on what else
        changed. Only four kinds need no word: a document without a lead, a lockfile whose sources and checksums did not
        change, a real image and a file without text."""
        self.skips, self.locks, self.private_documents = [], [], set()
        explained = {r["file"] for r in self.skip_accounts}
        cited = {p["file"] for f in self.findings if f["status"] != "refuted" for p in (f, *f["evidence"])}
        changes = {c["new"]: c for c in self.run["changes"] or ()}
        for reason, names in self.run["skipped"].items():
            for name in names:
                change, why = changes.get(name), None
                if reason == "documentation":
                    why = self._document_leads(name, change)
                elif reason.startswith("lockfile"):
                    why = self._lock_changes(name, change) if change else None
                elif reason not in INERT and self.diff:
                    why = "deleted, " + reason if change and change["status"] == "D" else reason
                state = "inert" if not why else "explained" if name in explained else "cited" if name in cited else "open"
                if name not in self.run["astray"]:
                    self.skips.append({"file": name, "reason": reason, "why": why, "state": state})
        for name, target in self.run["astray"].items():
            self.skips.append({"file": name, "reason": "link", "why": "a link or an instruction file that leads to %s, which is not among the files here" % visible(target),
                               "state": "explained" if name in explained else "cited" if name in cited else "open"})
        self.open_skips = [r for r in self.skips if r["state"] == "open"]
        for row in self.open_skips:
            name = visible(row["file"]) if not public or row["file"] not in self.protected() else "a skipped file"
            self._need("%s: not reviewed (%s). Say in skipped.json what it is and why it needs no review here, or cite it in a finding" % (name, row["why"]),
                       "%s: not reviewed (%s), and nobody said why that is right" % (name, row["why"]))

    def _document_leads(self, name, change):
        """Leads in a document that is not reviewed. In a change only those on lines that it adds."""
        if change and change["status"] == "D":
            return None
        data = self.source.read(name)
        hits = [l for l in find_leads(name, data) if l["label"] != MIXED and (not change or any(a <= l["line"] <= b for a, b in change["added"]))] if data else []
        if any(l["family"] == "secrets" for l in hits):
            self.private_documents.add(name)
        places = {}
        for hit in hits:
            places.setdefault(hit["label"], []).append(hit["line"])
        if name in self.run["reached"]:
            return "; ".join([self.run["reached"][name]] + ["%s in line %s" % (label, as_ranges(lines)) for label, lines in places.items()])
        return "; ".join("%s in line %s" % (label, as_ranges(lines)) for label, lines in places.items()) or None

    own_registry = None

    def _own_registry(self):
        """What served_scopes says about the settings of the project, before and after the change."""
        if self.own_registry is not None:
            return self.own_registry
        self.own_registry = set()
        for side in (self.source, self.old):
            everything = list_files(self.repo, side.commit, True, None)
            names = [n for n in everything if re.search(r"(?i)(?:^|/)(?:\.npmrc|\.yarnrc[^/]*|package\.json|pnpm-workspace\.yaml)$", n) and not set(n.split("/")[:-1]) & VENDORED]
            links = links_at(self.repo, side.commit, everything, side)
            places = {n: linked_place(n, links[n], links, everything) if n in links else ("file", n) for n in names}
            for index, name in enumerate(names):
                if index % 64 == 0:
                    side.prefetch(places[n][1] for n in names[index:index + 64] if places[n][0] == "file")
                kind, path = places[name]
                # What a link that leads outside or nowhere says is not known, so it can be a registry for any package.
                self.own_registry |= served_scopes(name, side.read(path)) if kind == "file" else {"*"}
        return self.own_registry

    def _lock_changes(self, name, change):
        if change["status"] == "D":
            return "lockfile deleted, so versions and checksums are no longer fixed"
        old = Lock() if change["status"] == "A" else read_lock(change["old"], self.old.read(change["old"]))
        new = read_lock(name, self.source.read(name))
        if not old or not new:
            return "lockfile in a form that the script cannot compare"
        overrides = read_overrides(self.source.read(name.rpartition("/")[0] + "/package.json" if "/" in name else "package.json"))
        found = compare_locks(old, new, (), overrides)
        if any(what in ("filled", "added") for what, _, _ in found) and self._own_registry():
            found = compare_locks(old, new, self._own_registry(), overrides)
        rows = [{"file": name, "what": what, "package": package, "detail": detail} for what, package, detail in found]
        self.locks += rows
        found = [what for what in LOCK_ALERTS if any(r["what"] == what for r in rows)]
        return "lockfile with " + ", ".join(LOCK_TEXT[w] for w in found) if found else None

    def protected(self):
        """Files that a public report must not name, because a credential was found or masked in them."""
        private = {p["file"] for p in self.prior if p["file"] and (p.get("private") or p["cwe"] in self.options["private_cwes"])}
        return private | {f["file"] for f in self.findings if f["private"]} | {m["file"] for m in self.masked} | self.private_documents

    def find_masked(self, name_places=True):
        """List what show and diff hide, and ask for an account of every block that nobody could read.

        A block is accounted for by listing its lines, or its whole file, under not_read. When all of it looks like a
        key, a finding or a dismissed entry on one of its lines will do as well. So will a finding when only its own
        credential class hides the line it cites. In a change this is asked for the lines that diff prints.
        """
        self.masked, self.values, self.escaped, self.hidden_leads = [], [], [], []
        changes = {c["new"]: c for c in self.run["changes"] or ()}
        cited = {}
        for rows, label in [([f, *f["evidence"]], "finding") for f in self.findings] + [(c["dismissed"], "dismissed") for c in self.coverage]:
            for row in rows:
                cited.setdefault((row.get("side", "head"), row["file"]), {}).setdefault(row["line"], label)
        noted = {(d.get("side", "head"), d["file"], n) for c in self.coverage for d in c["dismissed"] for n in range(d["line"], d.get("last", d["line"]) + 1)}
        if not self.diff:
            expected = set(self.run["hashes"]) | {n for paths in self.run["skipped"].values() for n in paths}
            try:
                current = {n for n in list_files(self.repo, None, self.run["git"], self.work)
                           if any(under(n, p) for p in self.run["scope"])}
                self.drift.extend(sorted(current - expected))
            except (Invalid, OSError):
                self._need("Could not verify the current file list against the run.")
        for area in self.run["areas"]:
            unread = {r["file"] for r in area["not_read"]}
            blank, empty = set(), set()  # files of which no line can be read, and files without text
            excused = {(r["side"], r["file"], n) for r in area["hidden"] for n in range(r["first"], r["last"] + 1)}
            for index, name in enumerate(area["files"]):
                if self.diff and index % 64 == 0:
                    batch = [changes[n] for n in area["files"][index:index + 64]]
                    self.source.prefetch(c["new"] for c in batch if c["status"] != "D")
                    self.old.prefetch(c["old"] for c in batch if c["status"] != "A")
                change = changes.get(name)
                if not self.diff:
                    data = self.source.read(name)
                    if data is None or hashlib.sha256(data).hexdigest() != self.run["hashes"][name]:
                        self.drift.append(name)
                        area["unassessed"] = "content changed since start"
                sides = [("head", self.source, name, None)] if not self.diff else [
                    (side, source, path, None if in_full(change) else [(start - 3, start + number + 2 + (not number)) for start, number in spans])
                    for side, source, path, used, spans in (
                        ("head", self.source, name, change["status"] != "D", [h[2:] for h in change["hunks"]]),
                        ("base", self.old, change["old"], change["status"] != "A" and not change.get("entered"), [h[:2] for h in change["hunks"]])) if used]
                new, visible_lines = None, {}  # what is hidden in the new version, and per version whether a line of its text can be read
                for side, source, path, ranges in sides:
                    if self.diff and change["removed" if side == "base" else "added"] and source.read(path) is None:
                        self._need("%s: a pinned file is unavailable. Restore the original history." % area["id"])
                        area["unassessed"] = "pinned file unavailable"
                    shown = source.shown(path)
                    if not shown:
                        continue
                    if side == "head":
                        new = shown

                    def printed(first, last):
                        return ranges is None or any(a <= last and first <= b for a, b in ranges)

                    def repeated(first, last, odd=None):
                        """Whether lines of the old version are all still there and hidden alike, so that the new version speaks for them."""
                        if side == "head" or not new or any(a <= last and first <= b for a, b in change["removed"]):
                            return False
                        for n in range(first, last + 1):
                            at = line_at_head(change, n)
                            if joined(new.spans.get(at, [])) != joined(new.spans.get(at, []) + shown.spans.get(n, [])):
                                return False
                            if odd is not None and not any(b["first"] <= at <= b["last"] and b["odd"] >= odd for b in new.blocks):
                                return False
                        return True

                    numbers = range(1, len(shown.lines) + 1) if ranges is None else sorted({n for a, b in ranges for n in range(max(a, 1), min(b, len(shown.lines)) + 1)})
                    for n in numbers:
                        if shown.lines[n - 1].strip():
                            visible_lines[side] = n not in shown.hidden
                            if visible_lines[side]:
                                break
                    if shown.hidden:
                        # What the pattern search finds in the text itself, but no longer in the printed form, is behind a mask.
                        before, after = ({(l["line"], l["label"]) for l in find_leads(path, "\n".join(rows).encode("utf-8", "surrogateescape"))
                                          if l["family"] != "secrets" and l["label"] not in ODD_LABELS.values()} for rows in (shown.lines, shown.rows))
                        self.hidden_leads += [{"file": path, "side": side, "line": n, "label": label} for n, label in sorted(before - after)
                                              if n in shown.hidden and printed(n, n) and not repeated(n, n)]
                    self.values += [{"file": path, "side": side, "line": n} for n in shown.values if printed(n, n) and not repeated(n, n)]
                    # A file that is read in another way concerns every line of it, so this counts wherever it stands.
                    ask = {}
                    for n, kinds in shown.odd.items():
                        if not (printed(n, n) or side == "head" and "encoding" in kinds) or repeated(n, n) and new.odd.get(line_at_head(change, n)) == kinds:
                            continue
                        # A flagged line needs a word about it. In a change this holds for the lines that it adds, and for an encoding always.
                        needed = side == "head" and flagged(kinds) and n not in shown.hidden and (
                            ranges is None or "encoding" in kinds or any(a <= n <= b for a, b in change["added"]))
                        account = (None if not needed else "not_read" if name in unread else "lines" if (side, path, n) in excused else
                                   cited.get((side, path), {}).get(n) or ("dismissed" if (side, path, n) in noted else None))
                        self.escaped.append({"file": path, "side": side, "line": n, "kinds": kinds, "needed": needed, "accounted": account})
                        if needed and not account:
                            ask[n] = kinds
                    if ask:  # one entry can cover them all
                        first, last = min(ask), max(ask)
                        place, entry = "%s line%s %s" % (path, "s" if len(ask) > 1 else "", as_ranges(ask)), 'under dismissed: file "%s", line %d%s and a note' % (
                            path, first, "" if first == last else ", last %d" % last)
                        if not name_places:
                            place, entry = "a line in " + area["id"], "under dismissed. check prints the place"
                        what = "; ".join(ODD_TEXT[k] for k in KINDS_OF_ODD if any(k in kinds for kinds in ask.values()) and flagged([k]))
                        self._need("%s: %s. Look at what is written out there, then cite it in a finding, or say why it is harmless %s" % (place, what, entry),
                                   "%s: %s, and nobody said why that is right" % (place, what))
                    for block in shown.blocks:
                        near = printed(block["first"], block["last"])
                        if side == "base" and (not near or repeated(block["first"], block["last"], block["odd"])):
                            continue
                        by = next((label for line, label in sorted(cited.get((side, path), {}).items())
                                   if block["first"] <= line <= block["last"]), None)
                        lines = all((side, path, n) in excused for n in range(block["first"], block["last"] + 1))
                        account = "not_read" if name in unread else "lines" if lines else by if by and (not block["odd"] or by == "finding" and block.get("recorded")) else None if near else "outside the change"
                        self.masked.append({"file": path, "side": side, **block, "accounted": account})
                        if account:
                            continue
                        place = "%s lines %d to %d%s" % (path, block["first"], block["last"], " (old version)" if side == "base" else "")
                        entry = 'under not_read: file "%s", lines "%d:%d"%s and a reason. The rest of the file still counts as read' % (
                            path, block["first"], block["last"], ', side "base"' if side == "base" else "")
                        if not name_places:
                            place, entry = "a block in " + area["id"], "under not_read. check prints the place"
                        name_it = "masked as a key" if block["kind"] == "key" else "masked as a credential value"
                        if block["odd"]:
                            self._need("%s: %s, but it may be something else, so nobody could review it. Account for these lines %s" % (place, name_it, entry),
                                       place + ": masked, and it may not be a secret. Nobody could review it")
                        else:
                            self._need("%s: %s, so nobody reviewed it. Cite one of its lines in a finding or under dismissed, "
                                       "or list the lines %s" % (place, name_it, entry), place + ": masked as a key, not reviewed")
                state = visible_lines.get("head", visible_lines.get("base"))
                if not state:
                    (empty if state is None else blank).add(name)
            # Read is what could be read. A file whose every line is hidden does not count, whatever the record says.
            rows = [c for c in self.coverage if c["area"] == area["id"]]
            done = {n for c in rows for n in c["done"]}
            area["unreadable"] = sorted(blank & done)
            unread_text = blank | empty
            area["empty"] = sorted(empty & done)
            area["files_read"] = len(done - unread_text)
            area["blank"] = not area["unassessed"] and bool(done) and not area["files_read"]
            if not area["unassessed"] and set(area["files"]) - unread_text and any(c["done"] and not set(c["done"]) - unread_text for c in rows):
                area["unassessed"], area["blank"] = "none of its readable files was read", False
                self._need("%s: every file that counts as read is hidden, and none of the others was read. Read part of it" % area["id"],
                           "%s: none of its readable files was read" % area["id"])
        self.settle_skips(not name_places)
        if self.drift:
            self._need("%d file(s) changed since start. Start a new run" % len(self.drift), "%d file(s) changed since start" % len(self.drift))
        if self.errors or self.todo:
            self.hold_patches()

    def hold_patches(self):
        for patch in self.patches.values():
            if patch["released"]:
                patch.update(released=False, reason="the review is not complete")

    def amount(self, rows):
        """How many lines the rows name. A line that is hidden in both versions counts once."""
        now, sizes = {c["old"]: c["new"] for c in self.run["changes"] or ()}, {}
        for row in rows:
            base = row["side"] == "base"
            sizes.setdefault(now.get(row["file"], row["file"]) if base else row["file"], ([], []))[base].extend(range(row.get("first", row.get("line")), row.get("last", row.get("line")) + 1))
        return sum(max(len(set(a)), len(set(b))) for a, b in sizes.values())

    def stage(self, finished):
        """How far the review really got, taken from the records on disk."""
        if finished:
            return "reviewed" if self.run["areas"] else "nothing_in_scope"
        if self.coverage:
            return "partly_reviewed"
        return "stopped_after_pattern_search" if self.pattern_record else "stopped_after_measurement"


# --------------------------------------------------------------------------- report

LIMITS = ("What this tool cannot check: whether a reason given for a skipped file or a flagged line is true, whether a reviewer understood what was printed, "
          "whether a new version from the usual registry is malicious, and whether an ordinary sentence in a document is a harmful instruction. "
          "Letters and signs that look like others, ways to declare an encoding, documents that can run and files of instructions are recognised by lists, "
          "and what is not on a list is not marked. A flagged line that a change does not add is not asked about, except for a declared encoding. "
          "Right-to-left letters can change the order of a line on a screen, so read such lines in the order of the file.")
INCOMPLETE_NOTE = "The review is not complete. Do not read it as a pass. An empty list of findings says nothing about the code."


def worst(finding):
    """The higher of the proposer's rating and those of challengers who upheld the finding. This one meets the threshold."""
    return max([finding["severity"], *(v["severity"] for v in finding["votes"] if v["verdict"] == "upheld" and v["severity"])], key=LEVELS.index)


ODD_TEXT = {"control": "a character that a screen hides or misplaces, or a line end inside a line", "encoding": "text that a program reads in another way than it is shown",
            "far": "text far to the right", "mixed": "a letter or sign that can be taken for another"}


def list_alerts(review):
    """Gaps that can hide code. They come first in the first line, and SARIF carries them as a warning. Places are never cut
    short. A public report leaves out the files that hold a credential."""
    areas, alerts = review.run["areas"], []
    protected = review.protected() if review.options["public"] else set()

    def places(rows):
        files = {}
        for name, side, line in rows:
            files.setdefault((name, side), []).append(line)
        shown = ["%s%s%s" % (visible(name), "" if None in lines else ":" + as_ranges(lines), " (old version)" if side == "base" else "")
                 for (name, side), lines in files.items() if name not in protected]
        return " (%s)" % "; ".join(shown) if shown else ""

    blank = sorted({n for a in areas for n in a["unreadable"]})
    if blank:
        alerts.append("no line of %s could be read%s" % (count(len(blank), "file"), places([(n, "head", None) for n in blank])))
    if review.hidden_leads:
        rows = review.hidden_leads
        alerts.append("the pattern search found something in hidden text on %s: %s%s" % (
            count(review.amount(rows), "line"), ", ".join(sorted({r["label"] for r in rows})), places([(r["file"], r["side"], r["line"]) for r in rows])))
    for kind in KINDS_OF_ODD[:3]:
        rows = [r for r in review.escaped if kind in r["kinds"]]
        if rows:
            alerts.append("%s with %s%s" % (count(len(rows), "line"), ODD_TEXT[kind], places([(r["file"], r["side"], r["line"]) for r in rows])))
    odd = review.amount([m for m in review.masked if m["odd"] and m["accounted"] != "outside the change"])
    if odd:
        alerts.append("%s masked that may be code" % count(odd, "line"))
    rows = [r for r in review.escaped if "mixed" in r["kinds"]]
    if rows:
        alerts.append("%s with %s%s" % (count(len(rows), "line"), ODD_TEXT["mixed"], places([(r["file"], r["side"], r["line"]) for r in rows])))
    for what in LOCK_ALERTS:
        files = {}
        for row in review.locks:
            if row["what"] == what:
                files.setdefault(row["file"], {}).setdefault(row["detail"] if what == "source" else "", []).append(
                    visible(scrub(row["package"] or row["detail"])) + (" (%s)" % visible(scrub(row["detail"])) if what in ("address", "unlocked", "misfit", "unread", "elsewhere") else ""))
        for name, groups in files.items():
            alerts.append("%s, %s: %s" % (visible(name), LOCK_TEXT[what], "; ".join(", ".join(found) + (" (now %s)" % visible(scrub(detail)) if detail else "") for detail, found in groups.items())))
    names = {n for a in areas for n in a["files"]} | {n for v in review.run["skipped"].values() for n in v} | {c["old"] for c in review.run["changes"] or ()}
    strange = sum(visible(n) != n for n in names)
    if strange:
        alerts.append("%s with such characters or letters" % count(strange, "file name"))
    return alerts


def list_gaps(review, masked):
    """What a finished review still did not cover. Printed next to the decision, so that a pass never stands alone above it."""
    areas, gaps = review.run["areas"], list_alerts(review)
    unread = {n["file"] for a in areas for n in a["not_read"]}
    if unread:
        gaps.append("%d of %s not read%s" % (len(unread), count(sum(len(a["files"]) for a in areas), "file"),
                                             " in every pass" if review.policy["passes"] > 1 else ""))
    now = {c["old"]: c["new"] for c in review.run["changes"] or ()}
    partly = {now.get(r["file"], r["file"]) if r["side"] == "base" else r["file"] for a in areas for r in a["hidden"]} - {n for a in areas for n in a["unreadable"]}
    if partly:
        gaps.append(count(len(partly), "file") + " read only in part")
    odd, plain_keys = [review.amount([m for m in masked if (m["odd"] and m["accounted"] != "outside the change") == kind]) for kind in (True, False)]
    if plain_keys:
        gaps.append("%s masked" % count(plain_keys, "other line" if odd else "line"))
    if review.values:
        gaps.append("values masked on " + count(review.amount(review.values), "line"))
    joined_up = {r["file"] for r in review.escaped if "joiner" in r["kinds"]}
    if joined_up:
        gaps.append("joiners of other scripts or emoji written out in " + count(len(joined_up), "file"))
    beside = {r["file"] for r in review.escaped if "joined" in r["kinds"]}
    if beside:
        gaps.append("Chinese, Japanese or Korean signs right beside Latin letters in " + count(len(beside), "file"))
    open_families = [f for f in FAMILIES if any(c["families"][f].startswith("not_checked") for c in review.coverage)]
    if open_families:
        gaps.append("not checked everywhere: " + ", ".join(f.replace("_", " ") for f in open_families))
    files, answers = {a["id"]: set(a["files"]) for a in areas}, {}
    for entry in review.coverage:
        for family, value in entry["families"].items():
            answers.setdefault(entry["area"], {}).setdefault(family, set()).add(value)
    idle = [a for a in sorted(answers) if all(v == {"not_applicable"} for v in answers[a].values())]
    if idle:
        gaps.append("no weakness family checked in " + ", ".join(idle))
    denied = [f for f in FAMILIES if any(rows[f] == {"not_applicable"} and any(family == f and name in files[a] for name, family in review.lead_places)
                                         for a, rows in answers.items())]
    if denied:
        gaps.append("called not applicable although the pattern search has places: " + ", ".join(f.replace("_", " ") for f in denied))
    if review.diff and not review.options["include_existing"]:
        fresh = [f["id"] for f in review.findings if f["origin"] == "existing" and f["on_added_line"] and f["status"] != "refuted"]
        if fresh:
            gaps.append("recorded as older although this change added the line, so not counted: " + ", ".join(fresh))
    late = sum(p["state"] == "not_reassessed" for p in review.prior)
    if late:
        gaps.append(count(late, "earlier finding") + " not re-checked")
    elsewhere = [p["id"] for p in review.prior if p["evidence_elsewhere"]]
    if elsewhere:
        gaps.append("closed with evidence from other files only: " + ", ".join(elsewhere))
    skipped = {}
    for reason, names in review.run["skipped"].items():
        short = re.split("[,:]", reason)[0]
        skipped[short] = skipped.get(short, 0) + len(names)
    if skipped:
        hidden = review.protected() if review.options["public"] else set()
        pages = [visible(n) for n in review.run["skipped"].get("documentation", []) if n not in hidden]
        if pages:
            skipped["documentation"] = "%d: %s" % (skipped["documentation"], ", ".join(pages[:5]) + (" and %d more" % (len(pages) - 5) if len(pages) > 5 else ""))
        gaps.append("%s skipped and not read (%s)" % (count(sum(map(len, review.run["skipped"].values())), "file"), ", ".join("%s %s" % row for row in sorted(skipped.items()))))
    for what in ("filled", "back", "overridden", "loose", "unsure", "inside", "gone", "open", "version", "added", "removed"):  # all of them are in the report
        for name in dict.fromkeys(r["file"] for r in review.locks):
            groups, texts = {}, []
            for row in review.locks:
                if (row["file"], row["what"]) == (name, what):
                    groups.setdefault(row["detail"] if what == "added" else "", []).append(row["package"] + (" (%s)" % row["detail"] if what not in ("added", "removed") else ""))
            for place, found in groups.items():  # the place of a new package is never left out
                texts.append(", ".join(visible(scrub(f)) for f in found[:20]) + (" and %d more" % (len(found) - 20) if len(found) > 20 else "") + (" (from %s)" % visible(scrub(place)) if place else ""))
            if texts:
                gaps.append("%s, %s: %s" % (visible(name), LOCK_TEXT[what], "; ".join(texts)))
    outside = review.run.get("outside") or []
    if outside:
        gaps.append("%s outside --path not looked at (%s)" % (count(len(outside), "changed file"), ", ".join(map(visible, outside[:10])) + (" and %d more" % (len(outside) - 10) if len(outside) > 10 else "")))
    return gaps


def contradictions(report):
    """What in a report speaks against its own decision. A finished report has none. build and verify both ask."""
    patches = [r["fix"] for r in report["findings"] + report["suspected"] if r["fix"] and r["fix"]["released"]]
    if report["decision"] in UNFINISHED:
        nothing = report["decision"] == "nothing_readable"
        good = (report["complete"] is False and report["exit_code"] == 2 and report["outstanding"] and not patches and
                (report["stage"] == "nothing_readable") == nothing and report["stage"] not in ("reviewed", "nothing_in_scope") and
                not (nothing and (report["assessed_areas"] or not report["coverage"]["areas"])))
        return [] if good else ["an unfinished run carries a finished status"]
    areas, coverage, floor = report["coverage"]["areas"], report["coverage"], LEVELS.index(report["threshold"])
    counted = {r["id"] for r in report["findings"] + report["withheld"] if r["status"] == "confirmed" and LEVELS.index(r["highest_severity"]) >= floor}
    return [text for wrong, text in (
        (report["complete"] is not True or report["outstanding"], "work is outstanding"),
        (report["decision"] == "pass" and not report["assessed_areas"], "nothing was assessed"),
        (report["exit_code"] != EXIT_CODES.get(report["decision"]), "the exit code does not fit the decision"),
        (report["stage"] != ("reviewed" if areas else "nothing_in_scope"), "the stage does not fit the areas"),
        ((report["decision"] == "nothing_in_scope") != (not areas and not counted), "nothing in scope does not fit the areas"),
        (coverage["skips_open"], "a skipped file needs an explanation"),
        (report["unassessed_areas"] or sorted(report["assessed_areas"] + report["unreadable_areas"]) != sorted(a["id"] for a in areas) or
         any(a["assessed"] == (a["id"] in report["unreadable_areas"]) or a["unaccounted"] or not a["reviewers"] for a in areas), "an area is not assessed"),
        (any(bool(a["files_read"]) != a["assessed"] or not a["files_read"] and not a["unreadable"] and not a["empty"] for a in areas), "an area counts as assessed although no file of it was read"),
        (areas and not report["leads_searched"], "the pattern search is missing"),
        (any(not m["accounted"] for m in coverage["masked_not_reviewed"]), "masked lines are not accounted for"),
        (any(m["needed"] and not m["accounted"] for m in coverage["escaped_lines"]), "a flagged line is not accounted for"),
        (any(r["status"] == "pending" for r in report["findings"] + report["suspected"] + report["withheld"] + report["set_aside_as_existing"]),
         "a finding was not challenged"),
        (set(report["blocking"]) != counted or bool(counted) != (report["decision"] == "block"), "the blocking list does not fit the findings"),
        (any(p["tests"] == "failed" for p in patches), "a patch with failed tests is released")) if wrong]


def build(review, stopped=None):
    options, run = review.options, review.run
    public = options["public"]
    review.find_masked(not public)
    if stopped:
        review.hold_patches()
    shown, suspected, refuted, set_aside, withheld = [], [], [], [], []
    for finding in sorted(review.findings, key=lambda f: (-f["score"], int(f["id"][2:]))):
        row = {k: finding[k] for k in ("id", "kind", "title", "claim", "family", "cwe", "file", "line", "side", "symbol", "evidence",
                                       "attacker", "route", "preconditions", "impact", "remedy", "origin", "cvss", "score", "severity",
                                       "proposer", "status", "votes")}
        row["highest_severity"] = worst(finding)
        row["cwe_name"] = CWE_NAMES.get(int(finding["cwe"][4:]), "")
        row["comment"] = finding.get("summary") or "%s. %s Fix: %s" % (finding["title"].rstrip("."), finding["claim"], finding["remedy"])
        row["fix"] = review.patches.get(finding["id"])
        body = (review.old if finding["side"] == "base" else review.source).line(finding["file"], finding["line"])
        row["fingerprint"] = hashlib.sha256("|".join((finding["cwe"], finding["file"], finding["symbol"], body.strip())).encode("utf-8", "surrogateescape")).hexdigest()[:32]
        if finding["status"] == "refuted":
            refuted.append({"id": finding["id"], "title": finding["title"] if not (public and finding["private"]) else "credential-class claim",
                            "reason": finding["votes"][0]["reason"] if not (public and finding["private"]) else "withheld"})
        elif review.diff and finding["origin"] == "existing" and not options["include_existing"]:
            hide = public and finding["private"]
            set_aside.append({"id": finding["id"], "status": finding["status"], "kind": finding["kind"], "cwe": finding["cwe"],
                              "severity": finding["severity"], "score": finding["score"],
                              "private": finding["private"], "on_added_line": finding["on_added_line"],
                              "title": "credential-class finding" if hide else finding["title"],
                              "file": None if hide else finding["file"], "line": None if hide else finding["line"], "side": finding["side"]})
        elif public and finding["private"]:
            withheld.append({"id": finding["id"], "cwe": finding["cwe"], "severity": finding["severity"], "highest_severity": worst(finding), "score": finding["score"],
                             "status": finding["status"]})
        elif finding["status"] == "confirmed":
            shown.append(row)
        else:
            suspected.append(row)
    floor = LEVELS.index(options["threshold"])
    blocking = [r["id"] for r in shown + withheld if r.get("status") == "confirmed" and LEVELS.index(r["highest_severity"]) >= floor]
    families, off = {}, {a["id"]: a["unassessed"] or "no line could be read" for a in run["areas"] if a["unassessed"] or a["blank"]}
    for name in FAMILIES:
        values = [(c["area"], c["families"][name]) for c in review.coverage]
        checked = {a for a, v in values if v == "checked"} - set(off)
        families[name] = {"checked": sorted(checked),
                          "not_applicable": sorted({a for a, v in values if v == "not_applicable"} - {a for a, v in values if v == "checked"}
                                                   - set(off)),
                          "not_checked": [{"area": a, "reason": v.split(": ", 1)[1]} for a, v in values if v.startswith("not_checked")],
                          "unassessed": [{"area": a, "reason": reason} for a, reason in off.items()]}
    # A run that someone ended on purpose lists what was not done as facts. It gives nobody a next step.
    outstanding = (["Stopped: " + stopped] + review.errors + ["Not done: " + review.facts[t] for t in review.todo] if stopped else
                   review.errors + review.todo)
    decision = ("incomplete" if outstanding else "block" if blocking else "nothing_in_scope" if not run["areas"] else
                "pass" if any(a["id"] not in off for a in run["areas"]) else "nothing_readable")
    if decision == "nothing_readable":
        review.hold_patches()
        outstanding = ["No line of the target could be read, so nothing was assessed. A person has to look at the files. That person can then open a new run with --exclude FILE=REASON and explain the file in skipped.json"]
    methods = {}
    for finding in review.findings:
        for vote in finding["votes"]:
            methods[vote["method"]] = methods.get(vote["method"], 0) + 1
    finished = decision not in UNFINISHED
    masked = [{"file": m["file"], "side": m["side"], "first": m["first"], "last": m["last"], "lines": m["last"] - m["first"] + 1,
               "may_be_code": m["odd"], "accounted": m["accounted"]} for m in review.masked]
    values, escaped, behind = [[dict(v) for v in rows] for rows in (review.values, review.escaped, review.hidden_leads)]
    if public:  # the place of a key is a credential-class detail
        masked = [{**m, "file": None, "first": None, "last": None} for m in masked]
        values, behind = [[{**v, "file": None, "line": None} for v in rows] for rows in (values, behind)]
    earlier = []
    for row in review.prior:
        hidden = row.get("private") or row["cwe"] in options["private_cwes"]
        earlier.append({**row, "private": bool(hidden)})
        if public and hidden:
            earlier[-1].update(title="credential-class finding", evidence=[], file=None, line=None)
            earlier[-1].update(source_id="", reviewer=None)
        elif public and row["file"] in {f["file"] for f in review.findings if f["private"]}:
            earlier[-1]["evidence"] = []
    report = {
        "schema": SCHEMA, "decision": decision, "complete": finished, "exit_code": EXIT_CODES[decision], "stage": "nothing_readable" if decision == "nothing_readable" else review.stage(finished),
        **({} if finished else {"warning": INCOMPLETE_NOTE}), "gaps": list_gaps(review, review.masked), "alerts": list_alerts(review),
        "assessed_areas": [a["id"] for a in run["areas"] if a["id"] not in off],
        "unreadable_areas": [a["id"] for a in run["areas"] if a["blank"]],
        "unassessed_areas": [a["id"] for a in run["areas"] if a["unassessed"]], "outstanding": outstanding, "blocking": blocking, "threshold": options["threshold"],
        "run": {k: run[k] for k in ("mode", "revision", "base", "dirty", "scope", "files", "lines", "defaults_used", "warnings")} |
               {k: run.get(k) for k in ("tracked_files", "changed_files", "changed_lines")} |
               {"effort": options["effort"], "include_existing": options["include_existing"], "public": public,
                "max_lines": options.get("max_lines"), "run_id": review.run_id},
        "findings": shown, "suspected": suspected, "withheld": withheld, "refuted": refuted, "set_aside_as_existing": set_aside,
        "verification": methods, "notes": review.notes,
        "coverage": {"areas": [{"id": a["id"], "path": a["path"], "files": len(a["files"]), "lines": a["lines"], "reviewers": a["reviewers"], "files_read": a["files_read"], "unreadable": a["unreadable"], "empty": a["empty"],
                                "not_read": a["not_read"], "not_read_lines": a["hidden"], "unaccounted": a["unaccounted"], "assessed": a["id"] not in off} for a in run["areas"]],
                     "families": families, "masked_not_reviewed": masked, "masked_values": values, "hidden_leads": behind, "escaped_lines": escaped,
                     "skipped": run["skipped"], "skipped_accounts": review.skip_accounts, "skips_open": [r["file"] for r in review.open_skips],
                     "skips": [r for r in review.skips if r["state"] != "inert"], "lockfile_changes": review.locks, "outside_path": run.get("outside") or [],
                     "documents": sorted(n for a in run["areas"] for n in a["files"] if DOCS.search(n) and not (public and n in review.protected()))},
        "leads_searched": review.pattern_record, "surface": review.surface, "earlier_findings": earlier,
        "reviewer_notes": [{"area": c["area"], "note": c["notes"]} for c in review.coverage if "notes" in c],
        "dismissed": [{"file": d["file"], "line": d["line"], "note": d["note"]} for c in review.coverage for d in c["dismissed"]
                      if not public or not any(m["file"] == d["file"] and m["first"] <= d["line"] <= m["last"] for m in review.masked)],
        "steering_attempts": [{"file": s["file"], "line": s["line"], "note": s["note"]} for c in review.coverage for s in c["steering"]]}
    if public:
        # Even an unfinished run lists filenames under unaccounted and skipped.
        protected = review.protected()
        coverage = report["coverage"]
        coverage["skipped"] = {reason: ["[withheld]" if n in protected else n for n in names]
                               for reason, names in coverage["skipped"].items()}
        coverage["escaped_lines"] = [{**r, "file": None, "line": None} if r["file"] in protected else r for r in escaped]
        for key in ("skips", "skipped_accounts"):
            coverage[key] = [{**r, "file": "[withheld]"} if r["file"] in protected else r for r in coverage[key]]
        coverage["skips_open"] = ["[withheld]" if n in protected else n for n in coverage["skips_open"]]
        for area in coverage["areas"]:
            area["empty"] = ["[withheld]" if n in protected else n for n in area["empty"]]
            area["not_read_lines"] = [{**r, "file": None, "first": None, "last": None, "reason": "details withheld"} if r["file"] in protected else r
                                      for r in area["not_read_lines"]]
            area["unreadable"] = ["[withheld]" if n in protected else n for n in area["unreadable"]]
            area["unaccounted"] = ["[withheld]" if n in protected else n for n in area["unaccounted"]]
            area["not_read"] = [{"file": "[withheld]", "reason": "details withheld"} if r["file"] in protected else r
                                for r in area["not_read"]]
    report = scrub_all(report, review.secrets, review.roots)
    wrong = contradictions(report)
    require(not wrong, "The report contradicts its own decision: %s. Nothing was written." % "; ".join(wrong))
    return report


def plain(text):
    """One line of prose that cannot inject markup, links or mentions."""
    text = visible(" ".join(str(text).split()), False)
    return text.replace("<", "&lt;").replace("](", "]\\(").replace("|", "\\|").replace("@", "@&#8203;")


def code(text):
    return "`" + visible(str(text), False).replace("`", "'") + "`"


def count(number, word):
    return "%d %s%s" % (number, word, "" if number == 1 else "s")


def headline(report):
    n = len(report["findings"]) + sum(w["status"] == "confirmed" for w in report["withheld"])
    text = "%s, %d of them at or above %s. %d suspected, %d refuted." % (
        count(n, "confirmed finding"), len(report["blocking"]), report["threshold"],
        len(report["suspected"]) + sum(w["status"] != "confirmed" for w in report["withheld"]), len(report["refuted"]))
    old = report["set_aside_as_existing"]
    if old:
        text += " Set aside because older than this change: %d, of which %d confirmed." % (len(old), sum(r["status"] == "confirmed" for r in old))
    unexplained = ""
    for state, words in (("open", "Not reviewed, and nobody said why"), ("explained", "Not reviewed, explained by a reviewer"), ("cited", "Not reviewed, but cited in a finding")):
        rows = [r for r in report["coverage"]["skips"] if r["state"] == state]
        if rows:
            named = "%s: %s. " % (words, ", ".join("%s (%s)" % (code(r["file"]), plain(r["why"])) for r in rows))
            unexplained, text = (named, text) if state == "open" else (unexplained, text + " " + named.rstrip())
    if report["gaps"]:
        text += " Not covered: %s." % "; ".join(report["gaps"])
    if report["complete"]:
        if report["stage"] == "reviewed":
            return text
        names = [(n, reason) for reason, rows in report["coverage"]["skipped"].items() for n in rows]
        listed = ", ".join("%s (%s)" % (code(n), plain(reason)) for n, reason in names[:10]) + (" and %d more" % (len(names) - 10) if len(names) > 10 else "")
        return "Nothing in scope, so no code was reviewed. This is not a pass. %s. %s" % ("Skipped: " + listed if names else "The change holds no file", text)
    if report["decision"] == "nothing_readable":
        return "No line of the target could be read, so nothing was assessed. This is not a pass. A person has to look. " + text
    total = len(report["assessed_areas"]) + len(report["unassessed_areas"])
    return "The review is not complete. Do not read it as a pass. %s%s Recorded so far: %s" % (unexplained,
        "No area was assessed." if not report["assessed_areas"] else "%d of %d areas were assessed." % (len(report["assessed_areas"]), total), text)


def run_line(report):
    """Tells one run from another, also when it stopped."""
    run = report["run"]
    return "- Run %s: %s, stage %s, effort %s, threshold %s, public output %s, size limit %s." % (
        code(run["run_id"]), "whole tree" if run["mode"] == "tree" else "change (%s)" % run["mode"], report["stage"].replace("_", " "),
        run["effort"], report["threshold"], "on" if run["public"] else "off",
        "none" if run["max_lines"] is None else count(run["max_lines"], "line"))


def masked_lines(report):
    return ["- Masked and not reviewed: %s%s" % (
        "%s to %d, " % (code("%s:%d" % (m["file"], m["first"])), m["last"]) if m["file"] else "place withheld, ",
        count(m["lines"], "line") + (" (old version)" if m["side"] == "base" else "")) for m in report["coverage"]["masked_not_reviewed"]]


def value_lines(report):
    out = []
    for key, text in (("hidden_leads", "Hidden text in which the pattern search found something"), ("masked_values", "Value masked, rest of the line shown"),
                      *((k, "Look first, " + ODD_TEXT[k]) for k in KINDS_OF_ODD[:3]), ("mixed", "Look closely, " + ODD_TEXT["mixed"]),
                      ("joiner", "Joiners of other scripts or emoji, written out")):
        places = {}
        for row in report["coverage"][key] if key not in KINDS_OF_ODD else [r for r in report["coverage"]["escaped_lines"] if key in r["kinds"]]:
            places.setdefault((row["file"], row["side"]), []).append(row["line"])
        out += ["- %s: %s%s" % (
            text, code(name) + " line%s " % ("s" if len(lines) > 1 else "") + as_ranges(lines)
            if name else "places withheld, " + count(len(lines), "line"), " (old version)" if side == "base" else "") for (name, side), lines in places.items()]
    return out


def lock_lines(report):
    """All that changed in lockfiles, one line per file and kind."""
    rows = {}
    for row in report["coverage"]["lockfile_changes"]:
        rows.setdefault((row["file"], row["what"]), []).append(row["detail"] if not row["package"] else row["package"] + (" (%s)" % row["detail"] if row["detail"] else ""))
    return ["- Lockfile %s, %s (%d): %s" % (code(name), LOCK_TEXT[what], len(found), plain(", ".join(found))) for (name, what), found in rows.items()]


def rating(row):
    return row["severity"] + ("" if row["highest_severity"] == row["severity"] else " (a challenger rated it %s, which counts)" % row["highest_severity"])


def where(row):
    return code("%s:%d" % (row["file"], row["line"])) + (" (removed line, old version)" if row.get("side") == "base" else "")


# The report and the summary both print these lines, so they cannot disagree.

def existing_lines(report):
    return ["- %s %s, %s, %s%s%s: %s. %s, so it does not count toward the exit code" % (
        r["id"], r["severity"], r["status"], r["cwe"], " (hardening)" if r["kind"] == "hardening" else "",
        " " + where(r) if r["file"] else ", details withheld", plain(r["title"]).rstrip("."),
        "Recorded as older than this change, although the change added this line" if r["on_added_line"] else "Older than this change")
            for r in report["set_aside_as_existing"]]


def withheld_lines(report):
    return ["- %s %s, %s, %s: credential-class finding, details withheld" % (w["id"], rating(w), w["status"], w["cwe"]) for w in report["withheld"]]


def earlier_line(row):
    read = ", ".join(where(e) for e in row["evidence"])
    return "- %s %s: %s%s%s" % (row["id"], plain(row["title"]), row["state"].replace("_", " "), " (read " + read + ")" if read else "",
                                ". Nobody cited the file it was found in" if row["evidence_elsewhere"] else "")


def capped(lines, limit=20):
    return lines[:limit] + (["- %d more in the report" % (len(lines) - limit)] if len(lines) > limit else [])


def finding_lines(row):
    lines = ["### %s · %s (%s) · %s" % (row["id"], row["severity"], row["score"], plain(row["title"])), "",
             "- Where: %s in %s" % (where(row), code(row["symbol"])),
             "- Class: %s %s" % (row["cwe"], row["cwe_name"]), "- Claim: " + plain(row["claim"]),
             "- Attacker and route: %s. %s" % (row["attacker"].replace("_", " "), plain(row["route"])),
             "- Needs: " + (plain("; ".join(row["preconditions"])) or "nothing further"), "- Impact: " + plain(row["impact"]),
             "- Rating: " + code(row["cvss"])]
    lines += ["- Evidence: %s%s %s" % (code("%s:%d" % (e["file"], e["line"])), " (old version)" if e.get("side") == "base" else "",
                                      plain(e["note"])) for e in row["evidence"]]
    for vote in row["votes"]:
        differs = vote["severity"] and vote["severity"] != row["severity"]
        lines.append("- Challenge: %s (%s). %s%s" % (vote["verdict"], METHODS[vote["method"]], plain(vote["reason"]),
                                                    " Rated it %s." % vote["severity"] if differs else ""))
    lines.append("- Smallest fix: " + plain(row["remedy"]))
    if row["fix"]:
        fix = row["fix"]
        lines.append("- Patch: " + ("%s. %s Tests: %s. Not applied." % (code(fix["file"]), plain(fix["summary"]), fix["tests"].replace("_", " "))
                                    if fix["released"] else "withheld, " + fix["reason"] + "."))
    return lines + [""]


def markdown(report):
    run = report["run"]
    out = ["# Security review: " + report["decision"].replace("_", " "), "", headline(report), "",
           "- Reviewed: %s, %s%s" % (run["mode"], "revision " + code(run["revision"]) if run["revision"] else "files on disk without a revision", ", base " + code(run["base"]) if run["base"] else ""),
           "- Scope: %s, %s, %s" % (", ".join(code(s) for s in run["scope"]), count(run["files"], "file"), count(run["lines"], "changed line" if run["base"] else "line")),
           run_line(report),
           "- Challenged by: %s" % (", ".join("%s ×%d" % (METHODS[k], v) for k, v in report["verification"].items()) or ("nothing to challenge" if report["complete"] else "nobody")),
           "- Defaults taken: " + (", ".join(run["defaults_used"]) or "none")]
    if run["tracked_files"] is not None:
        out.append("- Tracked files before scoping: %d" % run["tracked_files"])
    if run["changed_files"] is not None:
        out.append("- Scoped change before skips: %s, %s" % (count(run["changed_files"], "file"), count(run["changed_lines"], "line")))
    out += ["- Warning: " + plain(w) for w in run["warnings"]] + [""]
    if report["outstanding"]:
        out += ["## Not finished", ""] + ["- " + plain(t) for t in report["outstanding"]] + [""]
    for title, kind in (("Confirmed", "weakness"), ("Confirmed hardening", "hardening")):
        rows = [r for r in report["findings"] if r["kind"] == kind]
        if rows or kind == "weakness":
            out += ["## " + title, ""]
            out += [line for row in rows for line in finding_lines(row)] or [
                "See withheld findings below." if report["complete"] and any(w["status"] == "confirmed" for w in report["withheld"]) else
                "None. An empty list is a valid result for the scope below." if report["complete"] else
                "None recorded. %s, so this says nothing about the code." % ("Nothing could be read" if report["decision"] == "nothing_readable" else "The review stopped early"), ""]
    if report["withheld"]:
        out += ["## Withheld", "", "Credential-class findings are kept out of shared output. See the private file in the work folder.", ""]
        out += withheld_lines(report) + [""]
    if report["suspected"]:
        out += ["## Suspected, not confirmed", ""] + [line for row in report["suspected"] for line in finding_lines(row)]
    if report["set_aside_as_existing"]:
        out += ["## Older than this change", ""] + existing_lines(report) + [""]
    if report["earlier_findings"]:
        out += ["## Earlier findings", ""]
        out += [earlier_line(row) for row in report["earlier_findings"]]
        out.append("")
    coverage = report["coverage"]
    out += ["## Coverage", "", "| Area | Path | Files | Lines | Reviewers | Not read |", "|---|---|---|---|---|---|"]
    for area in coverage["areas"]:
        out.append("| %s%s | %s | %d | %d | %s | %d |" % (area["id"], "" if area["assessed"] else " (not assessed)", code(area["path"]), area["files"], area["lines"],
                                                       plain(", ".join(area["reviewers"])) or "none", len(area["not_read"]) + len(area["unaccounted"])))
    out += ["", "| Weakness family | Checked in | Does not apply | Not checked |", "|---|---|---|---|"]
    for name, row in coverage["families"].items():
        out.append("| %s | %s | %s | %s |" % (name.replace("_", " "), ", ".join(row["checked"]) or "none", ", ".join(row["not_applicable"]) or "none",
                                              plain("; ".join("%s: %s" % (r["area"], r["reason"]) for r in row["not_checked"] + [
                                                  {**r, "reason": "not assessed, " + r["reason"]} for r in row["unassessed"]])) or "none"))
    out.append("")
    for area in coverage["areas"]:
        out += ["- Not read: %s, no line of it could be shown" % code(n) for n in area["unreadable"]]
        out += ["- Not read: %s, %s" % (code(r["file"]), plain(r["reason"])) for r in area["not_read"]]
        out += ["- Not read: %s, %s" % (code("%s:%d" % (r["file"], r["first"])) + " to %d" % r["last"] + (" (old version)" if r["side"] == "base" else "")
                                        if r["file"] else "masked lines, place withheld", plain(r["reason"])) for r in area["not_read_lines"]]
        out += ["- Unaccounted: " + code(n) for n in area["unaccounted"]]
    if coverage["documents"]:
        out.append("- Documents under review like code, because something obeys them, hands them on or can run them: " + ", ".join(map(code, coverage["documents"])))
    out += masked_lines(report) + value_lines(report) + lock_lines(report)
    for reason, names in coverage["skipped"].items():
        out.append("- Skipped, %s (%d): %s%s" % (plain(reason), len(names), ", ".join(code(n) for n in names[:8]), " and more" if len(names) > 8 else ""))
    out += ["- Skipped file %s explained by %s: %s" % (code(r["file"]), plain(r["reviewer"]), plain(r["reason"])) for r in coverage["skipped_accounts"]]
    out += ["- Reviewer note, %s: %s" % (n["area"], plain(n["note"])) for n in report["reviewer_notes"]]
    if report["dismissed"]:
        out += ["", "## Looked at and found harmless", ""]
        out += ["- %s %s" % (code("%s:%d" % (d["file"], d["line"])), plain(d["note"])) for d in report["dismissed"]]
    if report["surface"]:
        out += ["", "## Attack surface", ""]
        if "none_because" in report["surface"]:
            out += ["Nothing mapped: " + plain(report["surface"]["none_because"]), ""]
        out += [ "| Kind | Name | Where | Exposure | Note |", "|---|---|---|---|---|"]
        out += ["| %s | %s | %s | %s | %s |" % (r["kind"].replace("_", " "), plain(r["name"]), code("%s:%d" % (r["file"], r["line"])), r["exposure"], plain(r["note"]))
                for r in report["surface"]["entries"]]
    if report["steering_attempts"]:
        out += ["", "## Text that tried to direct the review", "", "Ignored and listed for the owner.", ""]
        out += ["- %s %s" % (code("%s:%d" % (s["file"], s["line"])), plain(s["note"])) for s in report["steering_attempts"]]
    if report["refuted"]:
        out += ["", "## Dropped", ""] + ["- %s %s: %s" % (r["id"], plain(r["title"]), plain(r["reason"])) for r in report["refuted"]]
    if report["notes"]:
        out += ["", "## Rating notes", ""] + ["- " + plain(n) for n in report["notes"]]
    out += ["", "This review covers only the files and families listed above. It does not show that the software is secure." if report["assessed_areas"]
            else "Nothing was assessed. This record says nothing about the security of the software.", "", LIMITS, ""]
    return page("\n".join(out))


def short_summary(report):
    out = ["**Security review: %s.** %s" % (report["decision"].replace("_", " "), headline(report)), run_line(report)]
    out += capped(["- " + plain(t) for t in report["outstanding"]], 10)
    out += capped(["- %s %s%s %s: %s" % (r["id"], rating(r), " (hardening)" if r["kind"] == "hardening" else "", where(r), plain(r["comment"])[:500]) for r in report["findings"]])
    out += withheld_lines(report)
    out += capped(["- %s %s, %s, not confirmed: %s %s" % (r["id"], r["severity"], r["status"], where(r), plain(r["title"])) for r in report["suspected"]])
    out += capped(existing_lines(report))
    out += capped(masked_lines(report), 5)
    out += capped(["- Skipped file %s explained by %s: %s" % (code(r["file"]), plain(r["reviewer"]), plain(r["reason"])) for r in report["coverage"]["skipped_accounts"]])
    out += capped([earlier_line(r) for r in report["earlier_findings"] if r["state"] in ("present", "not_reassessed") or r["evidence_elsewhere"]])
    if report["steering_attempts"]:
        out.append("- Text aimed at the reviewer was ignored at " + ", ".join(code("%s:%d" % (s["file"], s["line"])) for s in report["steering_attempts"][:5]))
    return page("\n".join(out)) + "\n"


def uri(path):
    keep = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/"
    return "".join(chr(b) if chr(b) in keep else "%%%02X" % b for b in path.encode("utf-8"))


def sarif(report, changes=()):
    """Every confirmed finding becomes a result. What is left out is listed with the reason."""
    changes = {c["old"]: c for c in changes or ()}

    def place(row):
        """Location in the reviewed revision. A removed line maps to the nearest line that is left, if the file still exists."""
        name, line, basis = row["file"], row["line"], "reviewed_revision"
        if row.get("side") == "base":
            change = changes.get(name)
            if change and change["status"] != "D":
                name, line, basis = change["new"], line_at_head(change, line), "nearest_line_to_removed_code"
            else:
                basis = "old_revision" if change else "unchanged_file"
        return {"physicalLocation": {"artifactLocation": {"uri": uri(name)}, "region": {"startLine": line}}}, basis

    rules, results = {}, []
    for row in report["findings"]:
        rule = rules.setdefault(row["cwe"], {"id": row["cwe"], "shortDescription": {"text": row["cwe_name"] or row["cwe"]},
                                             "helpUri": "https://cwe.mitre.org/data/definitions/%s.html" % row["cwe"][4:],
                                             "properties": {"tags": ["security"], "security-severity": "0.0"}})
        rule["properties"]["security-severity"] = str(max(float(rule["properties"]["security-severity"]), row["score"]))
        location, basis = place(row)
        text = "%s: %s" % (row["id"], row["comment"])
        if row["side"] == "base":
            anchor = next((e for e in row["evidence"] if e.get("side", "head") == "head"), None)
            if anchor:
                location, basis = place(anchor)[0], "evidence"
            text += " The weakness is on a removed line: %s line %d of the old version." % (row["file"], row["line"])
        results.append({"ruleId": row["cwe"], "level": {"critical": "error", "high": "error", "medium": "warning"}.get(row["highest_severity"], "note"),
                        "message": {"text": text}, "locations": [location],
                        "relatedLocations": [dict(place(e)[0], message={"text": e["note"] + (" (removed line %d)" % e["line"] if e.get("side") == "base" else "")})
                                             for e in row["evidence"]],
                        "partialFingerprints": {"agenttaskFinding/v1": row["fingerprint"]},
                        "properties": {"cvss": row["cvss"], "score": row["score"], "origin": row["origin"], "kind": row["kind"], "locationBasis": basis}})
    if any(row["id"] in report["blocking"] for row in report["withheld"]):
        text = "A withheld finding reached the blocking threshold. Contact the repository owner."
        rules[WITHHELD_RULE] = {"id": WITHHELD_RULE, "shortDescription": {"text": text}}
        results.append({"ruleId": WITHHELD_RULE, "level": "error", "message": {"text": text}})
    invocation = {"executionSuccessful": report["complete"], "exitCode": report["exit_code"]}
    if not report["complete"]:
        # An unfinished run is never an empty result list: readers that only count results see an error.
        text = "%s Stage: %s. %s" % (INCOMPLETE_NOTE, report["stage"].replace("_", " "), "; ".join(report["outstanding"][:5]))
        rules[INCOMPLETE_RULE] = {"id": INCOMPLETE_RULE, "shortDescription": {"text": "The security review did not finish"}}
        results.insert(0, {"ruleId": INCOMPLETE_RULE, "level": "error", "message": {"text": text}})
        invocation["toolExecutionNotifications"] = [{"level": "error", "message": {"text": text}}]
    elif report["decision"] == "nothing_in_scope":
        invocation["toolExecutionNotifications"] = [{"level": "note", "message": {"text": "Nothing in scope, so no code was reviewed. " + "; ".join(report["gaps"])}}]
    if report["alerts"]:
        invocation.setdefault("toolExecutionNotifications", []).append(
            {"level": "warning", "message": {"text": "Not fully readable: %s. A person should look." % "; ".join(report["alerts"])}})
    omitted = [{"id": r["id"], "status": r["status"], "cwe": r["cwe"], "private": key == "withheld" or r.get("file") is None, "reason": reason} for key, reason in (
        ("withheld", "credential class, kept out of shared output"), ("suspected", "not confirmed"),
        ("set_aside_as_existing", "older than this change")) for r in report[key]]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "AgentTask security review", "informationUri": "https://agenttask.io", "rules": list(rules.values())}},
        "invocations": [invocation],
        "properties": {"decision": report["decision"], "complete": report["complete"], "stage": report["stage"], "runId": report["run"]["run_id"],
                       "unassessedAreas": report["unassessed_areas"], "unreadableAreas": report["unreadable_areas"], "gaps": report["gaps"], "revision": report["run"]["revision"], "withheld": len(report["withheld"]), "omitted": omitted},
        "results": results}]}


def check(args):
    review = Review(args.work, args.run_id)
    review.find_masked()
    states = {}
    for finding in review.findings:
        states.setdefault(finding["status"], []).append(finding["id"])
    ready = not (review.errors or review.todo)
    areas = [a for a in review.run["areas"] if args.area in (None, a["id"])]
    require(not args.area or areas, "Unknown --area. Use an id from run.json.")
    progress = [{"id": a["id"], "passes_missing": a["passes_missing"], "reason": a["unassessed"],
                 "remaining_by_reviewer": a["remaining"], "unaccounted": a["unaccounted"],
                 **({"files": a["files"], "windows": a.get("windows", [])} if args.area else {})} for a in areas]
    output = {
        "record_type": "progress", "run_id": review.run_id, "progress": progress, "drift": review.drift,
        "ready": ready, "stage": review.stage(ready), "errors": review.errors, "to_do": review.todo,
        "findings": states, "notes": review.notes,
        "unassessed_areas": [a["id"] for a in review.run["areas"] if a["unassessed"]],
        "masked_not_reviewed": ["%s:%d-%d%s" % (m["file"], m["first"], m["last"],
                                " (base)" if m["side"] == "base" else "") for m in review.masked],
        "unreadable_files": [n for a in review.run["areas"] for n in a["unreadable"]],
        "escaped_lines": len(review.escaped), "nothing_readable": bool(review.run["areas"]) and all(a["blank"] for a in review.run["areas"]), "warnings": list_alerts(review),
        "masked_not_accounted": sum(not m["accounted"] for m in review.masked),
        "earlier_findings": {p["id"]: p["state"] for p in review.prior},
        "patches": {k: v["reason"] or "released" for k, v in review.patches.items()}}
    print(json.dumps(scrub_all(output, review.secrets, review.roots), indent=2))
    return 2 if review.errors or review.todo else 0


def chosen_findings(review, args):
    chosen = [f for f in review.findings if args.finding in (None, f["id"])]
    left = review.invalid_findings
    note = " Invalid and left out: %s." % ", ".join(label(n) for n in left[:10]) + (" And %d more." % (len(left) - 10) if len(left) > 10 else "") if left else ""
    require(chosen, "No valid finding record%s. Run check.%s" % (" with that id" if args.finding else " yet", note))
    if note:
        print("Warning: this list is not complete.%s Run check for the reasons." % note, file=sys.stderr, flush=True)
    return chosen, 2 if note and not args.finding else 0


def brief(args):
    chosen, result = chosen_findings(Review(args.work), args)
    print(json.dumps([{**f["blind"], "claim_sha256": f["claim_sha256"]} for f in chosen], indent=2))
    return result


def cite(args):
    review = Review(args.work)
    chosen, result = chosen_findings(review, args)
    for finding in chosen:
        for place, note in [(finding, finding["title"])] + [(e, e["note"]) for e in finding["evidence"]]:
            base = place.get("side", "head") == "base"
            shown = None if may_hold_secrets(place["file"]) else (review.old if base else review.source).shown(place["file"])
            text = shown.rows[place["line"] - 1].strip() if shown else "[not shown]"
            if len(text) > 200:
                part = re.sub(r"<[U0][^>]*$", "", text[:200])  # never cut a written-out character in two
                text = part + " [cut here, %d more characters]" % (len(text) - len(part))
            note = visible(scrub(note, review.secrets, review.roots))
            print("%s %s:%d%s\n    line: %s\n    note: %s" % (finding["id"], label(place["file"]), place["line"], " (base)" if base else "", text, note))
    return result


def label(name):
    """A file name as it may be printed."""
    return visible(scrub(name))


def given(name, *sources):
    """The file somebody asks for. An odd name can be given in the form in which it was printed."""
    return next((n for n in (name, original(name)) if any(safe_path(n) and not may_hold_secrets(n) and s.read(n) is not None for s in sources)), original(name))


def mask_note(name, shown, printed, old=""):
    """Say which of the printed lines differ from the file and why, so that nobody takes hidden text for reviewed."""
    for blocks, text in (([b for b in shown.blocks if not b["odd"]], ""), ([b for b in shown.blocks if b["odd"]],
                         " Part of it does not look like a secret and may hide code. Account for the lines under not_read.")):
        numbers = sorted(n for b in blocks for n in range(b["first"], b["last"] + 1) if n in printed)
        if numbers:
            print("[note] %s of %s hold masked %stext and are not reviewed: %s.%s" % (
                count(len(numbers), "line"), label(name) + old, "key " * all(b["kind"] == "key" for b in blocks), as_ranges(numbers), text))
    lines = [n for n in shown.values if n in printed]
    if lines:
        print("[note] A value is masked on line%s %s of %s. The rest of the line is shown." % ("s" if len(lines) > 1 else "", as_ranges(lines), label(name) + old))
    for kind, text in (("control", "Look first at line%s %s of %s. Characters that a screen would hide or misplace are written out there, like <U+202E> or <0xE9>. "
                                   "Some languages end a line at <U+000D> or <U+2028>, so code can follow a comment."),
                       ("encoding", "Look first at line%s %s of %s. A program that obeys it reads other text than the one printed here, so a comment can hold code."),
                       ("far", "Look first at line%s %s of %s. Text stands far to the right, after many blanks."),
                       ("mixed", "Look closely at line%s %s of %s. Letters or signs that can be taken for others are written out there, like <U+0430>. Two names that look alike can differ."),
                       ("joiner", "On line%s %s of %s joiners of other scripts or emoji are written out, like <U+200C>.")):
        lines = [n for n, kinds in shown.odd.items() if kind in kinds and (n in printed or kind == "encoding" and printed and not old)]
        if lines:
            print("[note] " + text % ("s" if len(lines) > 1 else "", as_ranges(lines), label(name) + old))
    if shown.recoded and printed:
        print("[note] %s is UTF-16. It is printed as text, without its byte order mark." % (label(name) + old))
    if shown.crlf and printed:
        print("[note] Every line of %s ends with CR LF. The CR is not printed." % (label(name) + old))


def line_range(text):
    """FIRST:LAST as two numbers, or None."""
    span = re.fullmatch(r"([1-9][0-9]{0,8}):([1-9][0-9]{0,8})", text) if type(text) is str else None
    return (int(span[1]), int(span[2])) if span and int(span[1]) <= int(span[2]) else None


def show(args):
    review = Review(args.work)
    name = given(args.file, review.old if args.side == "base" and review.old else review.source)
    require(safe_path(name) and not may_hold_secrets(name), "Not shown: use a path inside the repository that does not commonly hold secrets.")
    require(args.side == "head" or review.diff, "Only a diff review has a base side.")
    shown = (review.old if args.side == "base" else review.source).shown(name)
    require(shown, "No such text file at that revision, or it is larger than %d MB." % (READ_CAP // 1_000_000))
    rows = shown.rows
    first, last = 1, len(rows)
    if args.lines:
        span = line_range(args.lines)
        require(span, "Use --lines FIRST:LAST, both positive.")
        first, last = span
        require(first <= len(rows), "Requested line range is outside this file.")
    for number, line in enumerate(rows[first - 1:last], first):
        print("%6d  %s" % (number, line))
    mask_note(name, shown, range(first, last + 1))
    if shown.cut and last >= len(rows):
        print("[note] The last line of %s does not end with a line feed." % label(name))
    return 0


KINDS = {"120000": "symbolic link", "160000": "submodule", "100755": "executable file"}


def print_change(row, old, new):
    """Print one file of a change from its two versions. Masking is decided on the whole files, so it does not depend on the excerpt."""
    names, modes = [label(row[k]) for k in ("old", "new")], row["modes"]
    kinds = [KINDS.get(mode, "file") for mode in modes]
    print("diff a/%s b/%s" % tuple(names))
    if row["status"] in "AD":
        print("new " + kinds[1] if row["status"] == "A" else "deleted " + kinds[0])
    elif modes[0] != modes[1]:
        print("mode %s, before %s" % (modes[1], modes[0]) + (": now a %s, before a %s" % (kinds[1], kinds[0]) if kinds[0] != kinds[1] else ""))
    if "symbolic link" in kinds:
        print("[note] The contents of a symbolic link are the path it points to, printed as one line. Nobody followed it.")
    whole = in_full(row)
    before, after = [source.shown(name) if used and mode != "160000" else None for source, name, used, mode in (
        (old, row["old"], row["status"] != "A", modes[0]), (new, row["new"], row["status"] != "D", modes[1]))]
    if row.get("entered"):
        before = None
        print("[note] The old version is not text, or was not among the reviewed files, and is not shown. All of the new version follows.")
    elif row["status"] != "A" and before is None:
        print("[note] The old version is not text or larger than %d MB, and is not shown.%s" % (READ_CAP // 1_000_000, " All of the new version follows." if after else ""))
    if row["status"] != "D" and after is None:
        print("[note] The new version is not shown and not reviewed: a submodule, not text, an unsupported name, or larger than %d MB." % (READ_CAP // 1_000_000))
    # A version that is not shown has no lines here, and then there are no unchanged lines to print either.
    hunks = [h for h in ([a, n if before else 0, c, m if after else 0] for a, n, c, m in row["hunks"]) if h[1] or h[3]]
    near = 0 if before is None or after is None else len(after.lines) + len(before.lines) if whole else 3
    if not hunks and not (whole and before and after and after.lines):
        print("No text to print." if before is None and after is None else "No text to print. The file is empty.")
        return
    if whole and before and after:
        print("[note] The file has another name or mode, so all of it is printed. Lines without a sign did not change.")
    print("--- a/%s\n+++ b/%s" % tuple(names))
    ends = [not shown.cut if shown else True for shown in (before, after)]
    before, after = before or Shown(), after or Shown()
    printed = (set(), set())
    if row["status"] == "T":  # one file goes and another comes, they have no line in common
        print_hunks([h for h in hunks if h[1]], before, Shown(), ends, printed, 0)
        print_hunks([h for h in hunks if h[3]], Shown(), after, ends, printed, 0)
    else:
        print_hunks(hunks, before, after, ends, printed, near)
    mask_note(row["old"], before, printed[0], " (old version)")
    mask_note(row["new"], after, printed[1])


def print_hunks(hunks, before, after, ends, printed, near):
    """Print changed lines with at most near unchanged ones around them, and note the numbers in printed."""
    spans = [(a if n == 0 else a - 1, n, c if m == 0 else c - 1, m) for a, n, c, m in hunks] or [(0, 0, 0, 0)]  # zero-based starts
    groups = []
    for span in spans:
        if groups and span[0] - (groups[-1][-1][0] + groups[-1][-1][1]) <= 2 * near:
            groups[-1].append(span)
        else:
            groups.append([span])

    def put(sign, at_old=None, at_new=None):
        # A line that both versions have is hidden wherever either version hides it, and both notes name it then.
        spans_old = before.spans.get(at_old + 1, []) if at_old is not None else []
        spans_new = after.spans.get(at_new + 1, []) if at_new is not None else []
        if at_new is None or spans_old:
            printed[0].add(at_old + 1)
        if at_new is not None:
            printed[1].add(at_new + 1)
        text = after.lines[at_new] if at_new is not None else before.lines[at_old]
        print(sign + render(text, spans_old + spans_new))
        if (at_old == len(before.rows) - 1 and not ends[0] and sign != "+") or (at_new == len(after.rows) - 1 and not ends[1] and sign != "-"):
            print("\\ No newline at end of file")

    for group in groups:
        lead = min(near, group[0][0])
        tail = min(near, len(before.rows) - (group[-1][0] + group[-1][1]))
        a, c = group[0][0] - lead, group[0][2] - lead
        size_old = group[-1][0] + group[-1][1] + tail - a
        size_new = group[-1][2] + group[-1][3] + tail - c
        print("@@ -%d,%d +%d,%d @@" % (a + bool(size_old), size_old, c + bool(size_new), size_new))
        for start, gone, begin, added in group:
            while a < start:
                put(" ", a, c)
                a, c = a + 1, c + 1
            for a in range(start, start + gone):
                put("-", a)
            for c in range(begin, begin + added):
                put("+", None, c)
            a, c = start + gone, begin + added
        for _ in range(tail):
            put(" ", a, c)
            a, c = a + 1, c + 1


def diff(args):
    review = Review(args.work)
    require(review.diff, "This run reviews files, not a change.")
    rows = [c for c in review.run["changes"] if args.file is None or {args.file, original(args.file)} & {c["new"], c["old"]}]
    require(rows or args.file is None, "That file is not part of the change.")
    span = line_range(args.lines) if args.lines else None
    require(span or not args.lines, "Use --lines FIRST:LAST, both positive.")
    body = io.StringIO()
    screen, sys.stdout = sys.stdout, body
    try:
        if not rows:
            print("The change holds no file.")
        for row in rows:
            if may_hold_secrets(row["new"]) or may_hold_secrets(row["old"]):
                print("Not shown and not reviewed, may hold secrets: " + label(row["new"]))
            else:
                print_change(row, review.old, review.source)
    finally:
        sys.stdout = screen
    lines = body.getvalue().split("\n")[:-1]
    first, last = span or (1, len(lines))
    require(first <= len(lines), "The output has only %d lines." % len(lines))
    print("[note] Lines %d to %d of %d follow, and then a line that says end. If you see fewer, your tool cut the output: ask for the rest with --lines FIRST:LAST." % (
        first, min(last, len(lines)), len(lines)))
    print("\n".join(lines[first - 1:last]))
    print("[note] end")
    return 0


OUTPUTS = ("COMPLETE", "report.md", "summary.md", "report.json", "report.sarif")


def fresh_folder(folder):
    require(not is_link(folder), "The report folder must not be a link.")
    folder.mkdir(parents=True, exist_ok=True)
    for name in OUTPUTS:
        if (folder / name).exists() or (folder / name).is_symlink():
            (folder / name).unlink()
    return folder


def report_before_start(args):
    """Record that no run was opened. Nothing was measured or read, so there is no coverage, no SARIF and no pass."""
    work = Path(args.work)
    require(not is_link(work), "The work folder must not be a link.")
    work = work.resolve()
    require(not work.exists() or (work.is_dir() and {p.name for p in work.iterdir()} <= {"report", ".gitignore"}),
            "This folder has no run.json but holds other files. Name a new folder for the record.")
    old = work / "report"
    if os.path.lexists(old):
        require(not is_link(old) and plain_file(old / "report.json"), "Expected an earlier stopped record here.")
        try:
            earlier = json.loads((old / "report.json").read_text(encoding="utf-8")).get("stage") == "before_start"
        except (OSError, ValueError, AttributeError):
            earlier = False
        require(earlier, "The report folder is not an earlier record of this kind. Name a new folder.")
    print("Work root: %s" % work, file=sys.stderr, flush=True)
    reason = scrub(" ".join(args.stopped.split()), roots=[work, Path.home()])[:300]
    folder = fresh_folder(old)
    if not os.path.lexists(work / ".gitignore"):
        (work / ".gitignore").write_text("*\n", encoding="utf-8")
    text = "Stopped before the review started. No file was measured or read, there is no coverage, and this is not a pass. There is no run id. Stage: before start. Reason: " + plain(reason)
    dump(folder / "report.json", {"schema": SCHEMA, "decision": "incomplete", "complete": False, "exit_code": 2, "stage": "before_start",
                                  "warning": INCOMPLETE_NOTE, "outstanding": ["Stopped before start: " + reason],
                                  "blocking": [], "run": None, "findings": [], "suspected": [], "coverage": None})
    (folder / "report.md").write_text("# Security review: not started\n\n" + text + "\n", encoding="utf-8")
    (folder / "summary.md").write_text("**Security review: not started.** " + text + "\n", encoding="utf-8")
    print((folder / "summary.md").read_text(encoding="utf-8"), end="")
    return 2


def report(args):
    require(not is_link(args.work), "The work folder must not be a link.")
    earlier = Path(args.work) / "report"
    if not is_link(earlier) and earlier.is_dir() and plain_file(Path(args.work) / "run.json"):
        fresh_folder(earlier)
    require(args.stopped is None or args.stopped.strip(), "Give a reason with --stopped.")
    if args.stopped and not args.run_id and not os.path.lexists(Path(args.work) / "run.json"):
        return report_before_start(args)
    review = Review(args.work, args.run_id)
    private_file = review.work / "private.json"
    if os.path.lexists(private_file):
        require(plain_file(private_file), "private.json must be a plain file.")
        private_file.unlink()
    result = build(review, args.stopped and scrub(" ".join(args.stopped.split()), review.secrets, review.roots)[:300])
    folder = fresh_folder(review.work / "report")
    require(not any(folder.iterdir()), "Unexpected file in report. Keep only script outputs in that folder.")
    publish(folder / "report.md", markdown(result).encode())
    publish(folder / "summary.md", short_summary(result).encode())
    dump(folder / "report.sarif", sarif(result, review.run["changes"]))
    if result["run"]["public"]:
        rows = [{k: f[k] for k in ("id", "title", "cwe", "severity", "file", "line", "symbol", "status", "remedy")} for f in review.findings if f["private"]]
        rows += [{"id": p["id"], "title": p["title"], "cwe": p["cwe"], "file": p["file"], "line": p["line"], "status": p["state"]}
                 for p, shown in zip(review.prior, result["earlier_findings"]) if shown["private"]]
        if rows or review.masked or review.values or review.hidden_leads:
            dump(review.work / "private.json", scrub_all(
                {"schema": SCHEMA, "private": True, "run_id": review.run_id, "findings": rows, "masked": review.masked,
                 "masked_values": review.values, "hidden_leads": review.hidden_leads, "not_read_lines": [r for a in review.run["areas"] for r in a["hidden"]]}, review.secrets, review.roots))
    dump(folder / "report.json", result)
    if result["complete"]:
        publish(folder / "COMPLETE", ("%s\n%s\n" % (result["decision"], review.run_id)).encode())
    print(short_summary(result), end="")
    return result["exit_code"]


def verify(args):
    """Cross-check a trusted report invocation. This never reissues a decision. A stopped run is checked too, and still gives 2."""
    work = Path(args.work)
    folder = work / "report"
    require(args.exit_code in EXIT_CODES.values(), "The report command crashed or was not run. Its exit code is 0, 1 or 2.")
    names = set(OUTPUTS) - ({"COMPLETE"} if args.exit_code == EXIT_CODES["incomplete"] else set())
    require(not is_link(work) and not is_link(folder) and folder.is_dir(), "There is no report folder.")
    found = {p.name for p in folder.iterdir()}
    require(found == names and all(plain_file(folder / n) for n in names), "Expected exactly these files in the report folder: %s." % ", ".join(sorted(names)))
    require(plain_file(work / "run.json") and hashlib.sha256((work / "run.json").read_bytes()).hexdigest() == args.run_id,
            "The run id does not match the opened run.")
    result = read_json(folder / "report.json")
    decision = result["decision"]  # two decisions share the exit code 0
    require(type(decision) is str and EXIT_CODES.get(decision) == args.exit_code, "The JSON result disagrees with the command.")
    if decision not in UNFINISHED:
        require((folder / "COMPLETE").read_text(encoding="utf8").splitlines() == [decision, args.run_id],
                "The completion marker does not match this invocation.")
    require(result["schema"] == SCHEMA and result["run"]["run_id"] == args.run_id and
            type(result["exit_code"]) is int and result["exit_code"] == args.exit_code and type(result["complete"]) is bool,
            "The JSON result disagrees with the command.")
    wrong = contradictions(result)
    require(not wrong, "The JSON result contradicts its own decision: %s." % "; ".join(wrong))
    require(read_json(folder / "report.sarif") == sarif(result, read_json(work / "run.json")["changes"]),
            "SARIF does not match the report.")
    require((folder / "summary.md").read_text(encoding="utf8") == short_summary(result) and
            (folder / "report.md").read_text(encoding="utf8") == markdown(result),
            "Markdown does not match the report.")
    print(decision)
    if decision in UNFINISHED:
        print("The files are consistent: %s. They record an unfinished review, stage %s. This is not a pass." % (
            ", ".join(sorted(names)), result["stage"].replace("_", " ")), file=sys.stderr)
    return args.exit_code


# --------------------------------------------------------------------------- fixes

def fix_paths(args):
    review = Review(args.work)
    require(re.fullmatch(r"F-[1-9][0-9]{0,5}", args.finding), "Name the finding, for example F-1.")
    return review, review.work / "fixes" / (args.finding + ".tree"), review.work / "fixes" / (args.finding + ".patch")


def eligible_patch(review, args):
    finding = next((f for f in review.findings if f["id"] == args.finding), None)
    require(finding and finding["status"] == "confirmed" and not review.errors, "Only a confirmed finding gets a fix.")
    require(not finding["private"], "Credential findings get no patch, because it would repeat the value. Describe rotation and removal.")
    require(review.run["git"] and review.run["revision"], "Fix workspaces need a git commit. Propose the diff in the reply.")


def patch_secret(body, values=(), names=()):
    """Whether a patch holds something that looks like a secret, in changed lines, context or headings."""
    text = body.decode("utf-8", "replace")
    if has_secret(text, values):
        return True
    sections = re.split(r"(?m)^diff --git ", text)[1:]
    for index, section in enumerate(sections):
        head = re.search(r"(?m)^\+\+\+ (?:b/)?([^\t\n]+)", section)
        gone = re.search(r"(?m)^--- (?:a/)?([^\t\n]+)", section)
        name = next((m[1].strip('"') for m in (head, gone) if m and m[1] != "/dev/null"), "")
        rows = [row.split("@@ ", 2)[-1] if row.startswith("@@") else row[1:] for row in section.split("\n") if row[:1] in "+- @"]
        versions = [[row[1:] for row in section.split("\n") if row[:1] in signs and row] for signs in ("- ", "+ ")]
        if any(unquoted(name, row) for row in rows) or any(key_cuts(part)[1] for part in versions):
            return True
    return False


def applies_cleanly(repo, body):
    try:
        git(repo, "apply", "--check", "-", data=body, files=repo)
        return True
    except Invalid:
        return False


def fix_open(args):
    review, tree, _ = fix_paths(args)
    eligible_patch(review, args)
    require(not tree.exists(), "The workspace exists already. Close it first.")
    shared = private_git(review.repo)
    store = tree / ".git"
    tree.mkdir()
    form = shared["values"].get("extensions.objectformat")
    git(review.repo, "init", "--quiet", "--template=", *(["--object-format=" + form] if form else []), store=store)
    (store / "objects/info").mkdir(parents=True, exist_ok=True)
    shutil.copy2(str(shared["store"] / "objects/info/alternates"), str(store / "objects/info/alternates"))
    if (shared["store"] / "shallow").exists():
        shutil.copy2(str(shared["store"] / "shallow"), str(store / "shallow"))
    git(review.repo, "checkout", "--quiet", "--detach", review.run["revision"], "--", store=store, files=tree)
    dump(tree.with_suffix(".opened"), {"run_id": review.run_id, "record": review.finding_hashes[args.finding]})
    print("fixes/%s.tree is a separate copy at %s. Edit there, then run fix-save." % (args.finding, review.run["revision"][:12]))
    if review.run["dirty"]:
        print("Your working tree has uncommitted changes that this copy does not have.")
    return 0


def fix_save(args):
    review, tree, patch = fix_paths(args)
    # An edit on disk can remove the cited line entirely. Use the exact record
    # approved at open for drafting. Release still requires a current verdict.
    require(not is_link(tree) and tree.is_dir() and plain_file(tree.with_suffix(".opened")), "Open the workspace first.")
    require(review.run["git"] and args.finding in review.finding_hashes and
            read_json(tree.with_suffix(".opened"), 4096) ==
            {"run_id": review.run_id, "record": review.finding_hashes[args.finding]},
            "The run or finding changed. Close the workspace and reopen it after confirmation.")
    private = private_git(review.repo)
    index = private["home"] / "fix-index"  # the copy's own git settings are not used either
    git(review.repo, "read-tree", review.run["revision"], files=tree, index=index)
    # Git freshens existing blobs (including those of an alternate) on add.
    # The index is populated. Detach the private store while writing objects.
    alternate = private["store"] / "objects/info/alternates"
    saved = private["home"] / "borrowed"
    alternate.rename(saved)
    try:
        git(review.repo, "add", "--all", files=tree, index=index)
    finally:
        saved.rename(alternate)
    # An excerpt might include only a key's middle. Patches cannot safely be
    # redacted. Check both complete versions before even creating a patch file.
    names = git(review.repo, "diff", "--cached", "--no-renames", "--name-only", "-z",
                review.run["revision"], "--", files=tree, index=index)
    pinned, edited = Source(review.repo, review.run["revision"]), Source(tree, None)
    for raw in names.split(b"\0")[:-1]:
        name = os.fsdecode(raw)
        require(safe_path(name) and not may_hold_secrets(name), "The patch touches a sensitive or unsupported file.")
        require(not any(source.key_blocks(name) or name in source.large for source in (pinned, edited)),
                "The patch touches key material or an oversized file. Nothing was saved.")
    body = git(review.repo, "diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--binary",
               "--src-prefix=a/", "--dst-prefix=b/", review.run["revision"], "--", files=tree, index=index)
    require(body, "The workspace has no changes.")
    require(b"GIT binary patch" not in body, "Cannot check binary patch contents. Nothing was saved.")
    require(not patch_secret(body, review.secrets), "The patch contains a credential value or key text. Nothing was saved.")
    publish(patch, body)
    applies = applies_cleanly(review.repo, body)
    print(json.dumps({"patch": "fixes/" + patch.name, "patch_sha256": hashlib.sha256(body).hexdigest(),
                      "applies_to_your_files": applies, "applied": False}, indent=2))
    return 0 if applies else 1


def fix_close(args):
    _, tree, _ = fix_paths(args)
    require(not is_link(tree) and tree.is_dir(), "There is no open workspace.")
    shutil.rmtree(tree)
    tree.with_suffix(".opened").unlink(missing_ok=True)
    print("Removed fixes/%s.tree" % args.finding)
    return 0


# --------------------------------------------------------------------------- command line

class Arguments(argparse.ArgumentParser):
    def error(self, message):
        # Never echo an arbitrary value supplied on the command line.
        flags = [flag for flag in re.findall(r"--[a-z-]+", message) if flag in self._option_string_actions]
        detail = " Check " + ", ".join(flags) + "." if flags else ""
        self.exit(2, "Invalid arguments." + detail + " See --help for usage.\n")


def target_options(sub):
    sub.add_argument("--repo", required=True, help="Top folder of the repository, or any plain folder. Parent folders are never looked at")
    sub.add_argument("--folder-only", action="store_true", help="Read the files as a plain folder and do not start git at all")
    sub.add_argument("--event", choices=("pull_request", "schedule"), help="Enforce CI inputs for the named event")
    sub.add_argument("--compare-work", metavar="FOLDER", help="Compare file hashes with a previous tree run. Carries no verdicts.")
    sub.add_argument("--path", action="append", default=[], help="Limit to this path (repeatable)")
    sub.add_argument("--exclude", action="append", default=[], metavar="PATH=REASON", help="Leave out a path and say why (repeatable)")
    sub.add_argument("--base", help="Review the head against its merge base with this branch or commit")
    sub.add_argument("--head", help="Head for --base (default: HEAD)")
    sub.add_argument("--commit", help="Review one commit against its first parent")
    sub.add_argument("--range", help="Review OLD..NEW")
    sub.add_argument("--effort", choices=tuple(EFFORT), default="standard")
    sub.add_argument("--threshold", choices=LEVELS[1:], default="high", help="Lowest severity that gives exit code 1")
    sub.add_argument("--include-existing", action="store_true", help="In a diff review, also report weaknesses that predate the change")
    sub.add_argument("--public", action="store_true", help="Withhold credential-class findings from the shared report")
    sub.add_argument("--private-cwe", action="append", default=[], metavar="CWE-N", help="Treat this class as credential-class too (repeatable)")
    sub.add_argument("--prior", help="Earlier findings to re-check: our report.json, SARIF, or a JSON list")
    sub.add_argument("--prior-private", metavar="FILE", help="private.json of the run that wrote the --prior report, for the places of withheld findings")
    sub.add_argument("--max-lines", type=int, help="Refuse a target with more lines in scope")


def main():
    parser = Arguments(description=__doc__, allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
                       epilog="Exit codes: 0 pass, nothing in scope or done, 1 confirmed finding at the threshold (or a patch that does not apply), 2 incomplete, nothing readable or invalid.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(name, function, text):
        sub = commands.add_parser(name, help=text, description=text, allow_abbrev=False)
        sub.set_defaults(function=function)
        return sub

    targets = [add("measure", measure, "Count files, lines, areas and skips, and estimate the reading. Searches for nothing and writes nothing."),
               add("start", start, "Take the same measurement and open a run in a new work folder. Searches for nothing.")]
    targets[1].add_argument("--work", required=True, help="New folder for the run records")
    for sub in targets:
        target_options(sub)
    sub = add("leads", leads, "Search the measured files for patterns worth a look and write leads.json. This is the first weakness search.")
    sub.add_argument("--work", required=True)
    sub.add_argument("--run-id", help="The run_id that start printed. Fails when run.json was changed")
    for name, function, text in (("check", check, "Validate all records and list what is still missing. Use it to resume a run."),
                                 ("report", report, "Write report.md, summary.md, report.json and report.sarif into the run's report folder.")):
        sub = add(name, function, text)
        sub.add_argument("--work", required=True)
        sub.add_argument("--run-id", help="The run_id that start printed. Fails when run.json was changed")
        if name == "report":
            sub.add_argument("--stopped", metavar="REASON", help="Record why an unfinished run stopped. Also works before start, in a new folder")
        else:
            sub.add_argument("--area", help="Show progress and files for one area. The exit code covers the entire run.")
    sub = add("verify", verify, "Compare the report files with the trusted run id and report exit code. Return 0 pass or nothing in scope, 1 block or 2 unfinished, nothing readable or invalid.")
    sub.add_argument("--work", required=True)
    sub.add_argument("--run-id", required=True, help="Original run_id saved by the job")
    sub.add_argument("--exit-code", type=int, required=True, help="Actual exit code of report")
    for name, function, text in (("cite", cite, "Print each cited line next to its note, to catch a wrong line number."),
                                 ("brief", brief, "Print the blinded question for the challenger: claim and location only.")):
        sub = add(name, function, text)
        sub.add_argument("--work", required=True)
        sub.add_argument("--finding", help="One finding id (default: all)")
    sub = add("show", show, "Print one file of the run with line numbers, masked, at the reviewed or the old revision.")
    sub.add_argument("--work", required=True)
    sub.add_argument("--file", required=True)
    sub.add_argument("--lines", metavar="FIRST:LAST", help="Print an inclusive range with original line numbers")
    sub.add_argument("--side", choices=("head", "base"), default="head")
    sub = add("diff", diff, "Print the reviewed change, masked. For diff reviews.")
    sub.add_argument("--work", required=True)
    sub.add_argument("--file", help="One changed file (default: all)")
    sub.add_argument("--lines", metavar="FIRST:LAST", help="Print only these lines of the output, for a tool that cuts long text")
    for name, function, text in (("fix-open", fix_open, "Make a separate copy of the repository to develop one fix."),
                                 ("fix-save", fix_save, "Save the copy's changes as a patch and test whether it applies. Applies nothing."),
                                 ("fix-close", fix_close, "Delete the separate copy.")):
        sub = add(name, function, text)
        sub.add_argument("--work", required=True)
        sub.add_argument("--finding", required=True)
    args = parser.parse_args()
    getcontext().prec = 64
    for stream in (sys.stdout, sys.stderr):  # the output is UTF-8 in every locale
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    return args.function(args)


if __name__ == "__main__":
    for number in STOPS:
        if signal.getsignal(number) != signal.SIG_IGN:  # stays ignored under nohup
            signal.signal(number, halt)
    try:
        sys.exit(main())
    except Halted:
        print("Stopped: a signal ended this command. What it was doing is not finished.", file=sys.stderr)
        sys.exit(2)
    except Invalid as problem:
        print("Stopped: " + visible(str(problem), False), file=sys.stderr)
        sys.exit(2)
    except (OSError, ValueError, LookupError, TypeError, ArithmeticError, AttributeError, RecursionError):
        print("Stopped: cannot read an input or write an output. Check paths, permissions and JSON format.", file=sys.stderr)
        sys.exit(2)
