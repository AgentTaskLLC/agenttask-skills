"""Shared helpers for the advertising scripts: files, numbers, exports, evidence rules, output.

This module is imported by the other scripts and has no command of its own. The same file ships in
google-ads-strategy and meta-ads-strategy so that each skill works when copied alone. Change both.
"""
import argparse
import csv
import difflib
import functools
import io
import json
import re
import stat
import sys
import unicodedata
from decimal import Decimal, DecimalException, ROUND_HALF_UP, localcontext
from pathlib import Path

ZERO = Decimal(0)
CHANCE = Decimal("0.05")  # evidence rule: at most a 1 in 20 chance of a result this poor
BLANKS = {"", "-", "--", "\u2013", "\u2014", "n/a", "na", "null"}
SEPARATORS = {"comma": ",", "semicolon": ";", "tab": "\t"}
CODE = r"(?:[A-Z]{3}|kr|z\u0142|Fr\.?)"


class Invalid(ValueError):
    """The input cannot be used. The message is written for the person who supplied it."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def run(main):
    """Exit codes used by every script: 0 done, 1 done but read the flags, 2 input not usable."""
    try:
        sys.exit(main())
    except Invalid as error:
        print("Cannot continue: " + mask(str(error)), file=sys.stderr)
    except (OSError, UnicodeError, csv.Error, json.JSONDecodeError) as error:
        print("Cannot read the input: " + mask(str(error)), file=sys.stderr)
    except (DecimalException, OverflowError, RecursionError, ValueError):
        print("Cannot continue: check for numbers or nested fields outside the supported range.", file=sys.stderr)
    sys.exit(2)


# ---------------------------------------------------------------- files

def read_bytes(name, limit=16_000_000):
    path = Path(name)
    info = path.stat()
    require(stat.S_ISREG(info.st_mode), f"{path.name} is not a regular file.")
    require(info.st_size <= limit, f"{path.name} is larger than {limit // 1_000_000} MB. Export a smaller range.")
    return path.read_bytes()


def unique_keys(pairs):
    found = dict(pairs)
    require(len(found) == len(pairs), "The JSON file repeats a field name inside one object.")
    return found


def read_json(name):
    return json.loads(read_bytes(name, 2_000_000).decode("utf-8-sig"), object_pairs_hook=unique_keys)


def read_limits(default, path):
    """An override must preserve the structure and units of the bundled limits."""
    original, custom = read_json(default), read_json(path)

    def compare(base, entry, place):
        require(type(base) is type(entry), f"Invalid limits file at {place}. Follow {default.name}.")
        if isinstance(base, dict):
            for field, value in base.items():
                require(field in entry, f"Limits file is missing {place}.{field}. Follow {default.name}.")
                compare(value, entry[field], f"{place}.{field}")
        elif isinstance(base, list):
            require(len(entry) == len(base), f"Check limits at {place} against {default.name}.")
            for item in entry:
                compare(base[0], item, place)
        elif isinstance(base, int):
            require(entry > 0, f"Limits at {place} must be positive.")
    compare(original, custom, "limits")
    if "shapes" in custom:
        for ratio, shape in custom["shapes"].items():
            require(re.fullmatch("[1-9][0-9]*:[1-9][0-9]*", ratio), "Use width:height for shapes in the limits file.")
            if ratio not in original["shapes"]:
                compare(original["shapes"]["4:5"], shape, ratio)
    return custom


# ---------------------------------------------------------------- formatting

def rounded(value, places=2):
    if value is None:
        return None
    with localcontext() as context:
        context.prec = max(context.prec, value.adjusted() + places + 2)
        return value.quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP)


def money(value, currency):
    if value is None:
        return "n/a"
    sign, value = ("-" if value < 0 else ""), rounded(abs(value))
    symbol = not re.fullmatch(r"[A-Z]{3}", currency or "")
    return f"{sign}{currency if symbol else ''}{value:,}" + ("" if symbol else " " + currency)


def percent(value, places=1):
    if value is None:
        return "n/a"
    least = Decimal(1).scaleb(-places)
    return f"under {least}%" if 0 < value * 100 < least else f"{rounded(value * 100, places)}%"


def plain(value, places=2):
    if value is None:
        return "n/a"
    text = f"{rounded(value, places):,f}"
    return text.rstrip("0").rstrip(".") if "." in text else text


def times(value):
    """A return on ad spend such as 2.7x."""
    return "n/a" if value is None else plain(value) + "x"


EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")
BETWEEN = r"[\s()\[\]._/|\u00b7\u2022\u2010-\u2015\u2212-]{0,4}"  # what may stand between two digits of one number
LONG_NUMBER = re.compile(rf"[(\[]?\+?\d(?:{BETWEEN}\d){{8,}}")
DATE = re.compile(r"(?<!\d)(?:(?:19|20)\d\d([-/._])[01]?\d\1[0-3]?\d|[0-3]?\d([-/._])[0-3]?\d\2(?:19|20)\d\d|"
                  r"(?:19|20)\d\d[01]\d[0-3]\d)(?!\d)")
HIDDEN = re.compile(rf"\\?\[(?:number|email) removed #\d{{1,6}}\\?\]|{EMAIL.pattern}")  # a piece hidden before, or an email address
FOR_MARKDOWN = False  # each script sets this once with output_for(), before it cleans any label


def output_for(fmt):
    """Labels are escaped for a Markdown report and stay as they are in JSON. Both are masked."""
    global FOR_MARKDOWN
    FOR_MARKDOWN = fmt == "markdown"


NUMBERED = {"number": {}, "email": {}}  # what was removed, in the order it was first seen: the same text always gets the same number
SHORTENED = {}


def mask(text, by=None):
    """Hide email addresses and any run of nine or more digits, however it is split. A run made only of dates stays.

    Each hidden piece leaves a short number behind, so that two names that differ only there stay two names. `by` replaces all that."""
    def tag(kind, found):
        if by is not None:
            return by
        seen = NUMBERED[kind]
        return f"[{kind} removed #{seen.setdefault(norm(found), len(seen) + 1)}]"

    def hide(found):
        return tag("number", found.group()) if re.search(r"\d", DATE.sub(" ", found.group())) else found.group()
    out, at = "", 0
    for found in HIDDEN.finditer(text):  # numbers are looked for between these only, so a counter never joins the digits beside it
        kept = found.group() if "@" not in found.group() else tag("email", found.group())
        out, at = out + LONG_NUMBER.sub(hide, text[at:found.start()]) + kept, found.end()
    return out + LONG_NUMBER.sub(hide, text[at:])


def shorten(label, limit):
    """Cut a long label. A second label that looks the same after the cut gets a number."""
    if len(label) <= limit:
        return label
    seen = SHORTENED.setdefault((label[:limit - 3], limit), {})
    number = seen.setdefault(label, len(seen) + 1)
    end = "..." + (f" #{number}" if number > 1 else "")
    return re.sub(r"\[(?:number|email)[^\]]*$", "", label[:limit - len(end)]) + end


def escape(text):
    """Make text from a file harmless in Markdown: no links, images, HTML, emphasis, headings or lists."""
    text = re.sub(r"([\\`*\[\]~])", r"\\\1", text)
    text = re.sub(r"(?<![^\W_])_|_(?![^\W_])", r"\\_", text)  # Bristol_Broad needs no help, _this_ does
    text = re.sub(r"&(?=#?\w+;)", "&amp;", text).replace("<", "&lt;")
    text = re.sub(r"\b(https?|ftp|mailto|xmpp):", r"\1\\:", re.sub(r"\b(www)\.", r"\1\\.", text, flags=re.I), flags=re.I)
    return re.sub(r"^(?:([#+=>-])|(\d+)([.)])(?=\s|$))", lambda m: "\\" + m[1] if m[1] else f"{m[2]}\\{m[3]}", text)


def clean(label, limit=80):
    """Make a label from a file safe to print: one line, table-safe, contact details masked, Markdown escaped."""
    label = "".join(c if unicodedata.category(c)[0] != "C" else " " for c in str(label))
    label = " ".join(mask(label).split()).replace("|", "/").replace("`", "'")
    label = shorten(label, limit)
    return escape(label) if FOR_MARKDOWN else label


def masked(value):
    """The same masking for every text inside a result that is printed as JSON."""
    if isinstance(value, dict):
        return {key: masked(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [masked(item) for item in value]
    return mask(value) if isinstance(value, str) else value


def nearest(name, known):
    """' Did you mean ...?' for a misspelt name, or nothing."""
    close = difflib.get_close_matches(str(name).casefold(), list(known), 1, 0.6)
    return f" Did you mean '{close[0]}'?" if close else ""


REMARKS = ("notes",)  # allowed in every object of a brief or plan and never read


def unknown_fields(holder, known):
    """A misspelt field would be ignored in silence, and so would the limit it holds."""
    return [(key, nearest(key, known)) for key in holder if key not in known and key not in REMARKS] if isinstance(holder, dict) else []


def table(titles, rows):
    lines = ["| " + " | ".join(titles) + " |", "|" + "---|" * len(titles)]
    return lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]


def to_json(value):
    """Report decimals as strings rounded to four places, retaining tiny nonzero values."""
    def convert(item):
        if isinstance(item, Decimal):
            text = format(rounded(item, 4) or item, "f")
            return (text.rstrip("0").rstrip(".") if "." in text else text) or "0"
        raise TypeError(type(item).__name__)
    return json.dumps(value, indent=2, ensure_ascii=False, default=convert)


# ---------------------------------------------------------------- numbers

def bare(raw):
    """Strip currency marks, spaces and apostrophe grouping. Return the digits part and the mark."""
    text = unicodedata.normalize("NFKC", raw).strip()
    mark = ""
    for pattern in (rf"^({CODE}\s*|[A-Z]{{0,3}}[$\u20ac\u00a3\u00a5\u20b9\u20a9\u20ba\u20aa\u20bd\u20b4\u20ab\u0e3f]\s*)",
                    rf"(\s*{CODE}|\s*[$\u20ac\u00a3\u00a5\u20b9\u20a9\u20ba\u20aa\u20bd\u20b4\u20ab\u0e3f])$"):
        found = re.search(pattern, text)
        if found:
            mark = mark or found.group().strip()
            text = text[:found.start()] + text[found.end():]
    return re.sub(r"[\s'\u2019]", "", text), mark


def style_votes(raw, whole):
    """Which decimal mark does this one cell prove? Returns '.', ',' or None."""
    text = bare(raw)[0].rstrip("%")
    if not re.fullmatch(r"[0-9.,]+", text):
        return None
    if "." in text and "," in text:
        return "." if text.rfind(".") > text.rfind(",") else ","
    for mark, other in ((".", ","), (",", ".")):
        if mark in text:
            if text.count(mark) > 1 or (whole and re.fullmatch(rf"[0-9]{{1,3}}\{mark}[0-9]{{3}}", text)):
                return other  # used for grouping, so the other mark is the decimal
            if not re.fullmatch(rf"[1-9][0-9]{{0,2}}\{mark}[0-9]{{3}}", text):
                return mark
    return None


def find_style(cells):
    votes, unclear = set(), False
    for raw, whole in cells:
        vote = style_votes(raw, whole)
        if vote:
            votes.add(vote)
        elif re.fullmatch(r"[0-9]+[.,][0-9]{3}", bare(raw)[0]):
            unclear = True
    require(len(votes) < 2, "Some numbers use a decimal point and others a decimal comma. "
                            "Set --decimal point or --decimal comma after checking the file.")
    require(votes or not unclear, "Numbers such as 1,234 could mean two things here. "
                                  "Set --decimal point or --decimal comma.")
    return votes.pop() if votes else "."


def number(raw, style=".", whole=False):
    """Read one cell. None means blank. Anything unreadable raises Invalid."""
    if raw.strip().casefold() in BLANKS:
        return None
    text = bare(raw)[0]
    group = "," if style == "." else "."
    require(re.fullmatch(rf"(?:[0-9]+|[0-9]{{1,3}}(?:\{group}[0-9]{{3}})+)?(?:\{style}[0-9]+)?", text) and
            re.search("[0-9]", text), "unreadable number")
    value = Decimal(text.replace(group, "").replace(style, "."))
    require(not whole or value == value.to_integral_value(), "expected a whole number")
    return value


def share(raw, style="."):
    """Read a percentage as a fraction. Exports write bounds such as '< 10%': keep the sign."""
    text = raw.strip()
    sign = text[0] if text[:1] in ("<", ">") else ""
    text = text.lstrip("<> ")
    value = number(text.rstrip("% "), style)
    if value is None:
        return None
    fraction = value / 100 if text.endswith("%") else value
    require(fraction <= 1, "expected a fraction or a percentage")
    return sign, fraction


# ---------------------------------------------------------------- exports

def norm(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def split_code(title):
    """'Amount spent (USD)' -> ('amount spent', 'USD')."""
    found = re.fullmatch(r"(.+?)\s*\(([A-Z]{3})\)", " ".join(title.split()))
    return (norm(found.group(1)), found.group(2)) if found else (norm(title), None)


def match_columns(header, aliases, mapping):
    titles = [split_code(cell) for cell in header]
    names = [name for name, _ in titles]
    found = {}
    for field, choices in aliases.items():
        choices = [mapping[field]] if field in mapping else choices
        for choice in choices:
            wanted = norm(choice)
            places = [i for i, name in enumerate(names) if wanted in (name, norm(header[i]))]
            require(len(places) < 2, f"The column '{clean(choice)}' appears twice. Remove one copy.")
            if places:
                found[field] = places[0]
                break
    require(len(set(found.values())) == len(found), "One column is mapped to two fields. Check --map.")
    return found, {titles[i][1] for i in found.values() if titles[i][1]}


def parse_map(pairs, aliases):
    mapping = {}
    for pair in pairs:
        field, sep, title = pair.partition("=")
        require(sep and field in aliases and title.strip(), "--map needs FIELD=Column title." +
                (nearest(field, aliases) if sep and field not in aliases else "") + " Fields: " + ", ".join(aliases))
        mapping[field] = title.strip()
    return mapping


TOTAL = re.compile(r"^(grand |sub)?(total|totals|totale|gesamt|summe|insgesamt)( ?[:\u2013-].*)?$|"
                   r"^total (account|campaigns?|search|ad groups?|keywords?|results?)$")
# What an export itself writes after the word. Anything else may be the real name of a campaign.
TOTAL_OF = re.compile(r"^(?:grand )?\w+\W*(?:(?:all|filtered|other|enabled) )?(?:account|campaigns?|search(?: terms| campaigns?)?|ad ?groups?|"
                      r"ad ?sets?|ads?|keywords?|results?|assets?|display|shopping|video)?$")


class Export:
    """One CSV file, cleaned: usable rows plus a record of everything left out and why."""

    def __init__(self, name, aliases, numeric, whole, needed, args, blank_zero=()):
        self.name = clean(Path(name).name)
        self.notes, self.problems, self.preamble, self.totals, self.total_rows = [], [], [], [], []
        self.left_out, self.summary_lines, self.hide = [], [], getattr(args, "hide_labels", False)
        raw = read_bytes(name)
        encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            raise Invalid(f"{self.name} is not UTF-8 or UTF-16 text. Export it again as CSV.")
        mapping = parse_map(args.map, aliases)
        best = None
        wanted = [SEPARATORS[args.separator]] if args.separator else SEPARATORS.values()
        for mark in wanted:
            rows = self.parse(text, mark)
            for index, (_, row) in enumerate(rows[:30]):
                columns, codes = match_columns(row, aliases, mapping)
                if len(columns) >= 2 and set(needed) & set(columns) and (best is None or len(columns) > len(best[2])):
                    best = (rows, index, columns, codes)
                    if set(needed).issubset(columns):
                        break  # detail labels may themselves look like column titles
        require(best, f"No header row found in {self.name}. Expected columns such as " +
                ", ".join(aliases[field][0] for field in needed) + ". Use --map for other titles.")
        rows, index, self.columns, codes = best
        missing = [aliases[field][0] for field in needed if field not in self.columns]
        require(not missing, f"{self.name} has no column for: {', '.join(missing)}. Add it to the export, or "
                             "name it with --map if it has another title.")
        absent = [field for field in mapping if field not in self.columns]
        require(not absent, "--map names a column that is not in the file: " + ", ".join(absent))
        self.preamble = [clean(" ".join(row)) for _, row in rows[:index] if any(c.strip() for c in row)]
        width, body = len(rows[index][1]), [r for r in rows[index + 1:] if any(c.strip() for c in r[1])]
        require(len(body) <= 100_000, "More than 100,000 rows. Export a shorter period or a higher level.")
        numeric = [field for field in numeric if field in self.columns]
        cells = [(row[self.columns[f]], f in whole) for _, row in body if len(row) == width for f in numeric]
        self.style = {"point": ".", "comma": ","}.get(args.decimal) or find_style(cells)
        self.currency = self.find_currency(body, width, codes, args.currency)
        self.rows, idle, zeros, seen, repeats = [], 0, 0, set(), 0
        text_fields = [field for field in self.columns if field not in numeric]
        for line, row in body:
            if len(row) != width:
                self.problems.append(f"line {line}: {len(row)} columns instead of {width}, left out")
                continue
            item = {field: row[self.columns[field]].strip() for field in text_fields}
            for text in item.values():
                mask(text)  # numbers what will be hidden in the order of the file, whatever is printed first later
            item["line"] = line
            try:
                for field in numeric:
                    item[field] = number(row[self.columns[field]], self.style, field in whole)
            except Invalid as error:
                self.problems.append(f"line {line}: {error} in '{aliases[field][0]}', left out")
                for other in numeric:  # a broken cost cell must not hide that the row converted
                    try:
                        item[other] = number(row[self.columns[other]], self.style, other in whole)
                    except Invalid:
                        item[other] = None
                self.left_out.append(item)
                continue
            labels = [norm(item[field]) for field in args.labels if field in self.columns]
            named = next((text for text in [item[f] for f in args.labels if f in self.columns] + row[:1] * bool(labels)
                          if TOTAL.match(norm(text))), None)
            if named is not None:
                self.keep_total(item, named)
                continue
            if labels and labels[-1] in BLANKS:
                item["unnamed"] = True
            if "spend" in self.columns and "spend" in numeric and all(item[field] is None for field in numeric):
                idle += 1
                continue
            for field in blank_zero:
                if field in numeric and item[field] is None:
                    item[field] = ZERO
                    zeros += 1
            gaps = [aliases[f][0] for f in numeric if item[f] is None and f in needed + args.must]
            if gaps:
                self.problems.append(f"line {line}: no value for {', '.join(gaps)}, left out")
                self.left_out.append(item)
                continue
            repeats += tuple(row) in seen
            seen.add(tuple(row))
            self.rows.append(item)
        self.unnamed()
        self.explain_totals()
        if idle:
            self.notes.append(f"{idle} rows had no figures at all (no delivery) and were ignored.")
        if zeros:
            self.notes.append(f"{zeros} blank result cells were read as zero, because the export leaves them empty "
                              "when nothing was recorded. If tracking was off, zero is wrong.")
        if repeats:
            self.problems.append(f"{repeats} rows are exact copies of another row. They are still counted; check "
                                 "whether the export was pasted together twice")
        require(self.rows, f"{self.name} has no usable detail rows.")

    @staticmethod
    def parse(text, mark):
        rows, reader = [], csv.reader(io.StringIO(text, newline=""), delimiter=mark)
        for row in reader:
            rows.append((reader.line_num, row))
        return rows

    def find_currency(self, body, width, codes, stated):
        found = set(codes)
        require(not stated or re.fullmatch("[A-Z]{3}", stated), "--currency needs a three-letter code such as USD.")
        if "currency" in self.columns:
            place = self.columns["currency"]
            found |= {row[place].strip().upper() for _, row in body
                      if len(row) == width and norm(row[place]) not in BLANKS}
        marks = {bare(row[self.columns[field]])[1] for _, row in body for field in ("spend", "value")
                 if len(row) == width and field in self.columns} - {""}
        for mark in marks.copy():
            if re.fullmatch("[A-Z]{3}", mark):
                found.add(mark)
                marks.remove(mark)
        require(len(found) < 2 and len(marks) < 2, "The file mixes currencies (" +
                ", ".join(sorted(clean(c) for c in found | marks)) + "). Export one currency at a time.")
        code = found.pop() if found else None
        require(not (stated and code and stated != code), f"--currency says {stated} but the file says {code}.")
        for mark in marks:
            expected = {"£": "GBP", "€": "EUR", "₹": "INR", "US$": "USD", "CA$": "CAD", "AU$": "AUD"}.get(mark)
            require(not (expected and (stated or code) and (stated or code) != expected),
                    f"The file mixes currencies ({mark} and {stated or code}). Check the currency and value columns.")
        if not (stated or code or marks) and "spend" in self.columns:
            self.notes.append("The file does not name its currency. Amounts are in the account currency.")
        found = stated or code or (marks.pop() if marks else "")
        return found if re.fullmatch("[A-Z]{3}", found) else clean(found, 12)

    def keep_total(self, item, name=""):
        self.summary_lines.append((item, name))
        if item.get("spend") is not None:
            self.totals.append(item["spend"])
            self.total_rows.append(item)

    def explain_totals(self):
        """Name every row that was read as a total. One that adds up to nothing may be a real campaign."""
        if not self.summary_lines:
            return

        def shown(item, name):
            return f"line {item['line']}" + ("" if self.hide else f" '{clean(name)}'" if name else " (no name)")
        first = sorted(self.summary_lines, key=lambda entry: entry[0]["line"])
        self.notes.append(f"{len(first)} row(s) were read as the export's own totals and are not counted as results: " +
                          ", ".join(shown(*entry) for entry in first[:10]) + (f" and {len(first) - 10} more" if len(first) > 10 else "") + ".")
        listed = sum(((row.get("spend") or ZERO) for row in self.rows), ZERO)
        for item, name in first:
            gap = (item.get("spend") or ZERO) - listed
            close = abs(gap) <= max(Decimal("0.05"), listed / 1000)
            alone = " " not in norm(name) and not norm(name).startswith("sub")  # a bare "Total" cannot be a part of the file
            if name and not close and "spend" in self.columns and (gap < 0 and alone or not TOTAL_OF.match(norm(name))):
                self.problems.append(f"{shown(item, name)} was read as a total, but it does not match the sum of the other rows. If it is a "
                                     "real name, rename it in the export and run this again")

    def unnamed(self):
        """A row with no names is usually the export's own summary line. Prove it before dropping it."""
        named = [row for row in self.rows if not row.get("unnamed")]
        for row in [row for row in self.rows if row.get("unnamed")]:
            others = sum(((r.get("spend") or ZERO) for r in named), ZERO)
            if named and row.get("spend") is not None and abs(row["spend"] - others) <= max(Decimal("0.05"), others / 100):
                self.keep_total(row)
            else:
                self.problems.append(f"line {row['line']}: no name in any label column, left out")
        self.rows = named

    def reconcile(self, partial=False):
        """Compare the rows with the export's own total lines. `partial`: this report never lists everything."""
        if not self.totals:
            return
        listed = sum((row["spend"] for row in self.rows), ZERO)
        largest = max(self.totals)
        if any(abs(stated - listed) <= max(Decimal("0.05"), stated / 1000) for stated in self.totals):
            self.notes.append("The rows add up to the export's own total line.")
            partial = True
        if abs(largest - listed) > max(Decimal("0.05"), largest / 1000):
            text = (f"The rows add up to {money(listed, self.currency)} but the export also states a total of "
                    f"{money(largest, self.currency)}. The difference is not in this review")
            (self.notes if partial else self.problems).append(text + ("." if partial else ""))

    def single(self, field, label):
        """Warn when rows that should share one definition do not."""
        values = {norm(row[field]) for row in self.rows if norm(row.get(field, "")) not in BLANKS}
        if len(values) > 1:
            self.problems.append(f"the rows use {len(values)} different {label}; compare them separately")


def export_options(parser, fields):
    parser.add_argument("--currency", help="Three-letter code, if the file does not state it")
    parser.add_argument("--decimal", choices=("point", "comma"), help="Decimal mark. Detected if not given")
    parser.add_argument("--separator", choices=SEPARATORS, help="Column separator. Detected if not given")
    parser.add_argument("--map", action="append", default=[], metavar="FIELD=TITLE",
                        help="Use this column title for a field. Repeat as needed. Fields: " + ", ".join(fields))
    goal = parser.add_mutually_exclusive_group()
    goal.add_argument("--target-cpa", type=positive, help="Most you want to pay per conversion, from the calculator")
    goal.add_argument("--target-roas", type=positive, help="Lowest acceptable revenue / spend, for example 3.2")
    parser.add_argument("--min-conversions", type=positive, default=Decimal(10),
                        help="Conversions needed before calling a winner (default 10)")
    parser.add_argument("--top", type=int, default=15, help="Rows to show per table (default 15)")
    parser.add_argument("--hide-labels", action="store_true", help="Print line numbers instead of names (words found in several searches still appear)")
    parser.add_argument("--practice", action="store_true", help="Label the review as practice: the export is made up")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")


def positive(text):
    if not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,6})?", text) or not Decimal(text):
        raise argparse.ArgumentTypeError("use a plain positive number such as 31.50")
    return Decimal(text)


# ---------------------------------------------------------------- arithmetic and evidence

def over(top, bottom):
    return top / bottom if top is not None and bottom else None


SUMS = ("spend", "impressions", "clicks", "conversions", "value", "reach", "landing_views", "checkouts",
        "plays_3s", "plays_50", "plays_100", "thruplays")


def measure(rows, total_spend=None):
    """Add up rows, then divide. Never average rates that were already divided."""
    out = {field: sum((row[field] for row in rows), ZERO) for field in SUMS
           if rows and all(row.get(field) is not None for row in rows)}
    if "value" in out and "conversions" in out:
        out["valued_conversions"] = sum((row["conversions"] for row in rows if row["value"]), ZERO)
    rates(out)
    if total_spend:
        out["share"] = out["spend"] / total_spend
    return out


def rates(out):
    get = out.get
    out["ctr"] = over(get("clicks"), get("impressions"))
    out["cpc"] = over(get("spend"), get("clicks"))
    out["cpm"] = over(get("spend") * 1000 if get("spend") is not None else None, get("impressions"))
    out["cvr"] = over(get("conversions"), get("clicks"))
    out["cpa"] = over(get("spend"), get("conversions"))
    # Conversions without any recorded value: the return is unknown, not zero.
    out["roas"] = None if get("conversions") and not get("value") else over(get("value"), get("spend"))
    return out


def without(total, item):
    """The other rows: the file's sums less this segment's own."""
    return rates({field: total[field] - item[field] for field in SUMS if field in total and field in item})


def chance_at_most(count, expected):
    """Poisson chance of seeing `count` or fewer conversions when `expected` were due."""
    if expected <= 0:
        return Decimal(1)
    if count > 100000:
        # A normal approximation near the mean. Beyond eight standard deviations
        # the omitted tail cannot change a 5% decision. Integrate the smaller tail.
        z = (count + Decimal("0.5") - expected) / expected.sqrt()
        if abs(z) >= 8:
            return Decimal(int(z > 0))
        step = abs(z) / 128
        area = sum((-((i + Decimal("0.5")) * step) ** 2 / 2).exp() for i in range(128))
        mass = area * step / Decimal("2.506628274631")
        return min(Decimal(1), max(ZERO, Decimal("0.5") + (mass if z > 0 else -mass)))
    term = total = (-expected).exp()
    for step in range(1, int(count) + 1):
        term = term * expected / step
        total += term
    return min(total, Decimal(1))


def differs(hits_a, tries_a, hits_b, tries_b):
    """Two-proportion test at the usual 95% level. False also means 'cannot tell'."""
    if not tries_a or not tries_b:
        return False
    pooled = (hits_a + hits_b) / (tries_a + tries_b)
    if pooled <= 0 or pooled >= 1:
        return False
    error = (pooled * (1 - pooled) * (1 / tries_a + 1 / tries_b)).sqrt()
    return abs(hits_a / tries_a - hits_b / tries_b) / error >= Decimal("1.96")


def apart(value, other):
    """Show enough decimals that a near miss never reads as equal."""
    if value is None:
        return "n/a"
    if value == other:
        return format(value.normalize(), "f")
    for places in (2, 3, 4, 6, 8):
        shown = rounded(value, places)
        if (value < other and shown < other) or (value > other and shown > other):
            return plain(value, places)
    return format(value.normalize(), "f")


class Goal:
    """The yardstick for a review: the user's target, or the file's own average as a stand-in."""

    def __init__(self, args, total, currency, left_out=""):
        """`left_out` names rows that `total` does not contain, so that every mention of the average says so."""
        self.minimum, self.currency = args.min_conversions, currency
        self.scope = f" ({left_out} left out)" if left_out else ""
        self.roas = args.target_roas
        self.stated = bool(args.target_cpa or args.target_roas)
        require(not self.roas or total.get("value") is not None,
                "--target-roas needs a conversion value column, and this file has none.")
        # With a return target, what a conversion may cost follows from what one brings in.
        # Conversions recorded without a value would drag the average down, so they are left out of it.
        self.value_each = (over(total["value"], total.get("valued_conversions")) or None) if self.roas else None
        self.cpa = over(self.value_each, self.roas) if self.roas else args.target_cpa or total["cpa"]

    def return_text(self):
        return format(self.roas.normalize(), "f") + "x"

    def text(self):
        if self.roas:
            return f"target return {self.return_text()} revenue per unit of spend"
        if self.stated:
            return f"target {money(self.cpa, self.currency)} per conversion"
        if self.cpa:
            return (f"this file's own average{self.scope}, {money(self.cpa, self.currency)} per conversion. "
                    "It is not a business goal: give --target-cpa for real decisions")
        return "none. No target was given and the file shows no conversions"

    def rule(self):
        """Describe the test that judge() really applies, for the report."""
        if not self.stated:
            return (f"Compare to the file average{self.scope} only. Require {plain(self.minimum)} conversions for a positive "
                    "reading. A low count with at most a 1 in 20 chance at the average warrants investigation.")
        if not self.roas:
            return (f"Winner rule: at least {plain(self.minimum)} conversions and within target. Miss rule: a result this "
                    "poor would happen by luck at most 1 time in 20 if the segment really met the target")
        text = (f"Winner rule: at least {plain(self.minimum)} conversions and a return of {self.return_text()} or more. Miss "
                "rule: at the segment's own average value per conversion, so few conversions would happen by luck at most "
                f"1 time in 20 if it really returned {self.return_text()}")
        if self.cpa:
            text += (f". Segments without conversions are held to this file's average value{self.scope}, "
                     f"{money(self.value_each, self.currency)} each, which allows {money(self.cpa, self.currency)} per conversion")
        return text + (f". A miss caused only by low order values also needs {plain(self.minimum)} conversions. One unusually "
                       "large or small order can still move a return: the file does not show single orders")

    def met(self, item):
        if not item.get("spend"):
            return False
        if self.roas:
            return item["roas"] is not None and item["roas"] >= self.roas
        return item["cpa"] is not None and self.cpa is not None and item["cpa"] <= self.cpa

    def rank(self, item):
        """Sort key: best segment first."""
        return -(item["roas"] or ZERO) if self.roas else item["cpa"]

    def leaders(self, segments):
        """The best segments that met the target. Results that print the same are a tie, and a tie is said out loud."""
        wins = sorted((s for s in segments if s["verdict"] == "winner"), key=self.rank)
        tied = sorted((s for s in wins if self.score(s) == self.score(wins[0])), key=lambda s: -s["conversions"])
        if not tied:
            return None
        out = {"tied": tied, "pick": tied[0], "score": self.score(tied[0]), "tie_broken_by": None}
        if len(tied) > 1:
            if tied[0]["conversions"] > tied[1]["conversions"]:
                out["tie_broken_by"] = f"more conversions ({plain(tied[0]['conversions'])} against {plain(tied[1]['conversions'])})"
            else:
                out["pick"] = None
        return out

    def unjudged(self, item):
        """Why a return cannot be compared with the target, or None if it can."""
        count, value = item.get("conversions"), item.get("value")
        if not self.roas or not count:
            return None
        if not item.get("spend"):
            return "there is no spend to divide the recorded value by"
        if not value:
            return f"none of the {plain(count)} conversions has a recorded value"
        valued = item.get("valued_conversions", count)
        if valued < count and item["roas"] < self.roas:
            return (f"{plain(count - valued)} of the {plain(count)} conversions have no recorded value, so check value tracking. "
                    f"The recorded return is {times(item['roas'])}")
        return None

    def score(self, item):
        if self.roas:
            return f"a return of {times(item['roas'])}"
        return f"{money(item['cpa'], self.currency)} per conversion"

    def at_average(self, item):
        """Without a target: does this result print the same as the average it is compared with?"""
        return bool(not self.stated and self.cpa and item.get("cpa")) and \
            money(item["cpa"], self.currency) == money(self.cpa, self.currency)

    def low_value(self, item):
        """An unproven miss that still needs a look: a normal number of orders, but far too little revenue.

        It must have cost more than one conversion may cost beyond what its revenue allows, so crumbs stay out."""
        if not self.roas or item["verdict"] != "watch" or not self.cpa:
            return False
        due = item["spend"] * self.roas / (item["value"] / item["conversions"])
        return chance_at_most(item["conversions"], due) <= CHANCE and self.excess(item) > self.cpa

    def compared_score(self, item):
        if self.roas and item["roas"] is not None:
            return f"a return of {apart(item['roas'], self.roas)}x"
        return self.score(item)

    def excess(self, item):
        """Spend beyond what the recorded results allow at the target. Never negative."""
        if not item.get("conversions"):
            return item["spend"]
        allowed = (item.get("value") or ZERO) / self.roas if self.roas else item["conversions"] * self.cpa
        return max(item["spend"] - allowed, ZERO)

    def excess_basis(self, item):
        spend = money(item["spend"], self.currency)
        if not item.get("conversions"):
            return f"Basis: the whole {spend}, because no conversion was recorded."
        allowed = money(item["spend"] - self.excess(item), self.currency)
        if self.roas:
            return (f"Basis: {spend} spent, less the {allowed} that revenue of {money(item.get('value') or ZERO, self.currency)} "
                    f"allows at {self.return_text()}.")
        return (f"Basis: {spend} spent, less the {allowed} that {plain(item['conversions'])} conversions may cost at "
                f"{money(self.cpa, self.currency)} each.")

    def judge_return(self, item):
        """The same caution as for a cost target, counted in conversions at the segment's own average value."""
        count, spend, value = item["conversions"], item["spend"], item.get("value")
        if value is None or (value and not count):
            return "unknown", "revenue and conversions do not belong together here, so check both columns"
        doubt = self.unjudged(item)
        if doubt:
            return "unknown", doubt
        if count and item.get("valued_conversions", count) < count:
            return "unknown", "only part of the revenue is recorded. Check values before ranking"
        if not count:
            if self.cpa is None:
                return "unknown", "no conversion in this file carries a value to judge by"
            due = spend / self.cpa
            chance = chance_at_most(count, due)
            text = f"{plain(due, 1)} were due for {self.return_text()} at this file's average value per conversion{self.scope}"
            if chance <= CHANCE:
                return "waste", f"no conversions where {text} ({percent(chance)} chance of that by luck)"
            return "thin", f"no conversions yet, but only {text}"
        shown = f"returns {apart(item['roas'], self.roas)}x against {self.return_text()}"
        if value >= spend * self.roas:
            if count >= self.minimum:
                return "winner", f"{shown} over {plain(count)} conversions"
            return "thin", f"{shown}, but only {plain(count)} conversions"
        due = spend * self.roas / (value / count)
        chance = chance_at_most(count, due)
        text = f"{shown}: {plain(count)} conversions where {plain(due, 1)} were due at its own average value"
        only_value = self.cpa and chance_at_most(count, spend / self.cpa) > CHANCE
        if chance <= CHANCE and only_value and count < self.minimum:
            return "watch", f"{text}. The number is normal for this file{self.scope} and only the order value is low, which few orders cannot prove"
        if chance <= CHANCE:
            return "loser", f"{text} ({percent(chance)} chance of that by luck)"
        return "watch", f"{text}, which could still be luck"

    def judge(self, item):
        """Return (verdict, reason). Verdicts: winner, loser, waste, watch, thin, unknown."""
        if not item.get("spend"):
            return "unknown", "no spend in this segment, so check dates and attribution"
        if self.roas and item.get("conversions") is not None:
            return self.judge_return(item)
        if item.get("conversions") is None or self.cpa is None:
            return "unknown", "no conversion figures to judge by"
        count, spend = item["conversions"], item["spend"]
        expected = spend / self.cpa
        chance = chance_at_most(count, expected) if count < expected else Decimal(1)
        due = f"{plain(expected, 1)} were due at {money(self.cpa, self.currency)} each"
        if not count:
            if chance <= CHANCE:
                return "waste", f"no conversions where {due} ({percent(chance)} chance of that by luck)"
            return "thin", f"no conversions yet, but only {due}"
        if item["cpa"] <= self.cpa:
            if count >= self.minimum:
                return "winner", f"{money(item['cpa'], self.currency)} per conversion over {plain(count)} conversions"
            return "thin", f"within target, but only {plain(count)} conversions"
        if chance <= CHANCE:
            return "loser", f"{plain(count)} conversions where {due} ({percent(chance)} chance of that by luck)"
        return "watch", f"above target, but {plain(count)} conversions where {due} could still be luck"


def weak_steps(item, rest, stages):
    """Every step that makes this segment dearer than the other rows, worst first.

    `rest` holds the figures of the other rows only, never this segment's own. A stage is (name, field,
    counts, advice). `counts` is (hits, tries) for a rate, which must differ by more than luck, or None for
    a price, where higher is worse. A gap under 15% is not worth naming.
    """
    found = []
    for name, field, counts, advice in stages:
        here, base = item.get(field), rest.get(field)
        if not base or here is None:
            continue
        if counts is None:
            ratio, show = here / base, "price"
        else:
            hits, tries = counts
            if not differs(item[hits], item[tries], rest[hits], rest[tries]):
                continue
            ratio, show = base / max(here, Decimal("0.5") / item[tries]), "rate"  # zero seen is not zero possible
        if ratio > Decimal("1.15"):
            found.append({"step": name, "kind": show, "here": here, "other_rows": base, "times_worse": ratio, "advice": advice})
    return sorted(found, key=lambda s: -s["times_worse"])


def weak_text(found, rest, currency, where="the other rows"):
    """Name the worst step, then every other material loss, each with both figures."""
    if not rest.get("spend"):
        return " There are no other rows to compare its steps with."
    if not found:
        return f" No single step stands out against {where}, so look at the offer and the audience."

    def figures(step):
        show = (lambda v: money(v, currency)) if step["kind"] == "price" else (lambda v: percent(v, 2))
        return f"{show(step['here'])} here, {show(step['other_rows'])} in {where}"
    text = f" The weak step is {found[0]['step']}: {figures(found[0])}."
    if found[1:]:
        text += " Also clearly worse: " + "; ".join(f"{s['step']}: {figures(s)} ({s['advice']})" for s in found[1:]) + "."
    return text


def varying(rows, fields):
    """Leave out a parent name that is the same on every row, to keep labels short."""
    return [f for i, f in enumerate(fields) if i == len(fields) - 1 or len({norm(r.get(f, "")) for r in rows}) > 1]


# ---------------------------------------------------------------- review output

def action(stake, title, evidence, effect, confidence, reconsider):
    return {"at_stake": stake, "action": title, "evidence": evidence, "expected_effect": effect,
            "confidence": confidence, "change_course_if": reconsider}


def freed(amount, total, currency):
    text = f"Frees up to {money(amount, currency)} over a period like this one"
    text += " if that cost can be avoided. This is an upper bound, not guaranteed savings"
    return text + "."


def tracking_action(total, currency, goal=None):
    """Problems with the counting come before any verdict about the ads."""
    if total.get("conversions") is None:
        return action(total["spend"], "Add a conversions column and export again",
                      "The file has no conversion figures, so nothing here can show what the spend earned.",
                      "Makes cost per conversion, waste and winners measurable.", "High", "n/a")
    if not total["conversions"] and total["spend"]:
        return action(total["spend"], "Check conversion tracking before judging any ad",
                      f"{money(total['spend'], currency)} spent and not one conversion recorded in the whole file.",
                      "Either tracking is fixed, or you know the zero is real.", "High",
                      "A test order or enquiry shows up correctly in the platform.")
    if goal and goal.roas and total["conversions"] and not total.get("value"):
        return action(total["spend"], "Record the value of each conversion before judging the return",
                      f"{plain(total['conversions'])} conversions and not one value recorded in the whole file.",
                      "Makes the return measurable. Until then use a target cost per conversion.", "High",
                      "Your orders really brought in nothing.")
    if total["cvr"] and total["cvr"] > Decimal("0.5"):
        return action(total["spend"], "Check for double counting",
                      f"{percent(total['cvr'])} of clicks are recorded as conversions, which is unusually high.",
                      "Prevents decisions based on inflated results.", "Medium",
                      "Platform conversions match your own order or enquiry list.")
    return None


def low_value_action(item, goal, name, total, currency):
    excess = goal.excess(item)
    return action(excess, f"Check the order values of the {name} {item['label']}",
                  f"{money(item['spend'], currency)} spent, {item['reason']}.", freed(excess, total, currency) + " " + goal.excess_basis(item),
                  "Low: few orders", "one larger order arrives, or the export records order values wrongly")


def counting_problem(export, total):
    """Results that cannot be trusted must also show in the problems and the exit code, not only in the first action."""
    if total.get("conversions") is not None and not total["conversions"]:
        export.problems.append("not one conversion is recorded in the whole file, so it cannot show what works")
    elif total["cvr"] and total["cvr"] > Decimal("0.5"):
        export.problems.append(f"{percent(total['cvr'])} of clicks are recorded as conversions, which suggests double counting")


VERDICTS = {"winner": "meets target", "loser": "misses target", "waste": "spent, no result", "average": "at the average",
            "watch": "above target, unproven", "thin": "too little data", "unknown": "cannot judge"}


def basis(export, total, goal, period):
    lines = [f"- File: {export.name}, {len(export.rows)} usable rows, decimal "
             f"{'comma' if export.style == ',' else 'point'}, currency {export.currency or 'not stated'}",
             f"- Period: {period or 'not stated in the file. Confirm it before acting'}",
             f"- Measured against: {goal.text()}",
             f"- {goal.rule()}"]
    lines += [f"- Note: {note}" for note in export.notes]
    shown = export.problems[:8]
    lines += [f"- **Check:** {text}." for text in shown]
    if len(export.problems) > len(shown):
        lines.append(f"- **Check:** {len(export.problems) - len(shown)} more problems of this kind.")
    return lines


def totals_table(total, currency, covers="Whole file"):
    rows = [("Spend", money(total["spend"], currency)), ("Impressions", plain(total.get("impressions"), 0)),
            ("Clicks", plain(total.get("clicks"), 0)), ("Click-through rate (CTR), clicks per impression", percent(total["ctr"], 2)),
            ("Cost per click (CPC)", money(total["cpc"], currency)),
            ("Conversions", plain(total.get("conversions"))),
            ("Conversions per click (CVR)", percent(total["cvr"], 2)),
            ("Cost per conversion (CPA)", money(total["cpa"], currency)),
            ("Revenue / spend (ROAS)", times(total["roas"]))]
    return table(("Measure", covers), rows)


def branded(item):
    """The label for a table. A row read as the owner's brand says so, because a short name can catch other searches too."""
    return item["label"] + (" (brand)" if item.get("brand") else "")


def segment_table(segments, currency, top):
    rows = [(branded(s), money(s["spend"], currency), percent(s.get("share")), percent(s["ctr"], 2),
             money(s["cpc"], currency), plain(s.get("conversions")), percent(s["cvr"], 2), money(s["cpa"], currency),
             plain(s["roas"]), s["reading"]) for s in segments[:top]]
    lines = table(("Segment", "Spend", "Share", "CTR (per impression)", "CPC", "Conv.", "CVR", "CPA", "ROAS", "Reading"), rows)
    if len(segments) > top:
        rest = segments[top:]
        lines.append(f"\n{len(rest)} smaller segments not shown, "
                     f"{money(sum((s['spend'] for s in rest), ZERO), currency)} in total.")
    return lines


def action_list(actions, top):
    if not actions:
        return ["No change is supported by these data. Respect the spending and loss limits. Review again when results mature."]
    lines = []
    for index, item in enumerate(actions[:top], 1):
        lines += [f"{index}. **{item['action']}**", f"   - Data: {item['evidence']}",
                  f"   - Expected effect: {item['expected_effect']}", f"   - Confidence: {item['confidence']}",
                  f"   - Change course if: {item['change_course_if']}"]
    if len(actions) > top:
        lines.append(f"\n{len(actions) - top} smaller items are in the JSON output.")
    return lines


def summary(total, segments, goal, currency, actions, base=None):
    """Plain sentences built only from computed figures."""
    text = [f"You spent {money(total['spend'], currency)}"]
    if total.get("conversions"):
        text[0] += (f" and recorded {plain(total['conversions'])} conversions, "
                    f"{money(total['cpa'], currency)} each.")
    elif total.get("conversions") is not None:
        text[0] += " and no conversion was recorded."
    else:
        text[0] += ". The file has no conversion figures, so it cannot show what that earned."
    doubt = goal.unjudged(total)
    if doubt:
        text.append(f"Whether that meets your {goal.text()} cannot be judged: {doubt}.")
    elif goal.stated and total.get("conversions"):
        text.append(f"Overall that {'meets' if goal.met(total) else 'misses'} your {goal.text()}" +
                    (f", with {goal.compared_score(total)}" if goal.roas else "") +
                    {"watch": ". A gap this size could still be luck.", "thin": ". That is too few conversions to rely on."}.get(
                        goal.judge(total)[0], "."))
    if base and base.get("conversions") is not None:
        lead = "Leaving out searches for your own name, "
        if not base["conversions"]:
            text.append(lead + "no conversion was recorded.")
        elif goal.unjudged(base):
            text.append(lead + f"the return cannot be judged: {goal.unjudged(base)}.")
        else:
            text.append(lead + f"the {'result is ' if goal.roas else 'cost is '}{goal.compared_score(base)}" +
                        ("" if not goal.stated else ", which meets the target" if goal.met(base) else ", which misses the target") +
                        ({"watch": ". That gap could still be luck.", "thin": ". That is too few conversions to rely on."}.get(
                            goal.judge(base)[0], ".") if goal.stated else "."))
    waste = [s for s in segments if s["verdict"] == "waste"]
    if waste:
        lost = sum((s["spend"] for s in waste), ZERO)
        text.append(f"{money(lost, currency)} ({percent(lost / total['spend'])} of spend) went to {len(waste)} "
                    "segment(s) with no conversions and enough spend to judge.")
    unproven = sum((s["spend"] for s in segments if s["verdict"] == "thin" and not s.get("conversions")), ZERO)
    if unproven:
        text.append(f"Another {money(unproven, currency)} has produced nothing yet, spread over segments too small "
                    "to judge one by one.")
    top = goal.leaders([s for s in segments if not s.get("brand")])
    if top and len(top["tied"]) == 1:
        text.append(f"The best segment with enough data is {top['pick']['label']} at {top['score']}.")
    elif top:
        text.append(f"{len(top['tied'])} segments share the best result, {top['score']}: " +
                    ", ".join(s["label"] for s in top["tied"][:4]) + (" and others" if len(top["tied"]) > 4 else "") + ". " +
                    (f"{top['pick']['label']} has {top['tie_broken_by']}, so its result is better tested, not better."
                     if top["pick"] else "Nothing in the file puts one ahead of the other."))
    text.append("First thing to do: " + actions[0]["action"] + "." if actions else "No change is supported yet.")
    return " ".join(text)


def segment(rows, key, label, total, goal):
    """Group rows by key and judge each group. Largest spend first."""
    groups = {}
    for row in rows:
        groups.setdefault(key(row), []).append(row)
    out = []
    for name, members in groups.items():
        item = measure(members, total["spend"])
        item["label"] = label(name, members)
        item["key"], item["rows"] = name, members
        item["verdict"], item["reason"] = goal.judge(item)
        if goal.at_average(item) and item["verdict"] in ("winner", "loser", "watch"):
            item["verdict"], item["reason"] = "average", f"{goal.score(item)}, the same as this file's average{goal.scope}"
        item["low_value"] = goal.low_value(item)
        item["reading"] = VERDICTS[item["verdict"]] if goal.stated else \
            VERDICTS[item["verdict"]].replace("meets target", "better than average").replace(
                "misses target", "worse than average").replace("above target", "above average")
        if goal.roas and item["verdict"] == "watch":
            item["reading"] = "below target return, " + ("check order values" if item["low_value"] else "unproven")
        out.append(item)
    top = None if goal.stated else goal.leaders(out)
    for item in top["tied"] if top and len(top["tied"]) > 1 else []:
        item["reading"] = "shares the best result"  # a tie: neither stands out on its own
    return sorted(out, key=lambda s: (-s["spend"], s["label"]))


def best_result(segments, goal):
    """For the JSON output: who leads, whether it is a tie, and what broke the tie, if anything."""
    top = goal.leaders([s for s in segments if not s.get("brand")])
    return top and {"score": top["score"], "segments": [s["label"] for s in top["tied"]], "tie": len(top["tied"]) > 1,
                    "tie_broken_by": top["tie_broken_by"]}


def value_gaps(segments, goal, export):
    """With a return target, conversions without a value cannot be judged. Say so instead of blaming the ad."""
    blank = [s for s in segments if goal.roas and s.get("conversions") and
             s.get("valued_conversions", ZERO) < s["conversions"]]
    if blank:
        export.problems.append(f"{len(blank)} segment(s) with {money(sum((s['spend'] for s in blank), ZERO), export.currency)} "
                               "of spend recorded conversions but no value for some or all of them, so their return cannot be judged. Check value tracking")


def public(item):
    """Drop internal fields before writing JSON."""
    return {key: value for key, value in item.items() if key not in ("rows", "key")}


# ---------------------------------------------------------------- plan checks

def wants(item, names, where, flags):
    """Every recommendation carries its reason and its assumption."""
    for name in names:
        if not isinstance(item.get(name), str) or not item[name].strip():
            flags.append(flag(where, "missing", f"fill in '{name}'"))


def flag(where, kind, text, level="fix"):
    return {"where": clean(where, 120), "kind": kind, "level": level, "message": text}


# Steps on the way to a sale or an enquiry. More of them is not more money.
EARLY_STEP = re.compile(r"\badd(?:s|ed|ing)?(?: \w+){0,2}? ?to ?(?:the |your )?(?:shopping ?)?(?:cart|basket|bag|trolley|wish ?list|favou?rites)|\b(?:cart|basket) add(?:s|ed|itions?)?\b|"
                        r"\b(?:begin|began|begun|start(?:ed|s)?|initiat\w*|proceed(?:ed)? to|reach(?:ed)?|view(?:ed)?) ?(?:the )?check ?outs?|\bcheck ?outs? (?:start|begin|began|begun|initiat|reach|view)\w*|"
                        r"\badd(?:ed)? ?(?:payment|shipping)(?: ?info\w*)?|\b(?:view(?:ed)?|see|saw) ?(?:item|product|content|cart|basket|price|pricing|offer)s?\b|\b(?:item|product|content|cart|basket|pricing) views?\b|"
                        r"\bform (?:start|open|view|begin)\w*|\b(?:start(?:ed)?|open(?:ed)?|begin|began) ?(?:the |a )?(?:\w+ )?form\b|\b(?:brochure|pdf|file|catalogue|catalog) downloads?\b|\bdownload(?:s|ed)?(?: \w+)? (?:brochure|pdf|file|catalogue|catalog)\b|"
                        r"\bvideo (?:view|play|watch)\w*|\b(?:in den )?warenkorb\b|\bal carrito\b|\bau panier\b|"
                        r"^(?:shopping ?)?(?:cart|basket|bag|wish ?list|check ?outs?|engagement|search|searches)$")


def early_step(event):
    """Is this named event only a step on the way, such as a filled basket? English names, and the basket in German, Spanish and French."""
    return bool(EARLY_STEP.search(" ".join(re.sub(r"[^\w]|_", " ", norm(event)).split())))


def items(holder, name):
    value = holder.get(name, []) if isinstance(holder, dict) else []
    require(isinstance(value, list) and all(isinstance(v, (dict, str)) for v in value), f"'{name}' must be a list.")
    return value


def objects(holder, name):
    value = items(holder, name)
    require(all(isinstance(v, dict) for v in value), f"Every entry in '{name}' must be an object.")
    return value


def plan_money(value, where):
    if value is None:
        return None
    require(isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,6})?", value),
            f"{where}: write amounts as text such as \"15.50\", or null if unknown.")
    return Decimal(value)


def known_only(holder, known, where):
    """For the brief: stop at a field nobody reads."""
    wrong = unknown_fields(holder, known)
    require(not wrong, f"{where}: " + "; ".join(f"'{clean(name)}' is not a field.{hint}" for name, hint in wrong) +
            " Nothing would read it. Correct the name, or move a remark to 'notes'. See references/brief.md.")


def field_flags(holder, known, where, flags):
    for name, hint in unknown_fields(holder, known):
        flags.append(flag(where, "unknown_field", f"'{clean(name)}' is not a field of this plan, so it would be ignored.{hint} "
                                                  "Correct it, or move a remark to 'notes'"))


APOSTROPHES = {ord(c): "'" for c in "\u2019\u2018\u201b\u02bc\u02bb\u02b9\u2032\u00b4\u0060\uff07\ua78c"}
UNSEEN = {**{ord(c): "'" for c in "\u200c\u200d"}, **{ord(c): None for c in "\u00ad\u200b\u2060\ufeff\u200e\u200f"}}
LETTERS = {ord(a): b for a, b in zip("\u00f8\u0142\u0111\u00f0\u00e6\u0153\u0131\u00fe", ("o", "l", "d", "d", "ae", "oe", "i", "th"))}
GERMAN = {ord("\u00e4"): "ae", ord("\u00f6"): "oe", ord("\u00fc"): "ue"}
ACCENTS = re.compile("[\u0300-\u036f\u0591-\u05c7\u064b-\u0652\u0670]")
NO_SPACES = re.compile("[\u0e00-\u0eff\u0f00-\u109f\u1780-\u17ff\u3040-\u30ff\u3400-\u9fff\uf900-\ufaff]")  # Thai, Lao, Tibetan, Burmese, Khmer, Japanese, Chinese


def words(text):
    return re.findall(r"[^\W_]+(?:'[^\W_]+)?", norm(text.translate(APOSTROPHES)))


def fold(text, german=False):
    """The same letters whatever the case, accents, apostrophe sign or Unicode form. `german`: read \u00fc as ue instead of u."""
    text = norm(text.translate(APOSTROPHES).translate(UNSEEN)).translate(GERMAN if german else {})
    return unicodedata.normalize("NFC", ACCENTS.sub("", unicodedata.normalize("NFD", text))).translate(LETTERS)


@functools.lru_cache(maxsize=200_000)
def folded(text):
    """Folded words. An apostrophe inside a word is dropped: joe's reads as joes."""
    return tuple(word.replace("'", "") for word in re.findall(r"[^\W_]+(?:'+[^\W_]+)*", fold(text)))


def plurals(word):
    """Simple English-style plurals of one word."""
    if len(word) < 3:
        return {word}
    return {word, word + "s", word + "es"} | ({word[:-1] + "ies"} if word.endswith("y") else set())


def singulars(word):
    """The words whose simple plural this is: sons, berries, boxes. Not glass."""
    if word.endswith("ss"):
        return set()
    forms = {word[:-1]} if word.endswith("s") else set()
    if re.search(r"(?:s|x|z|ch|sh|o)es$", word):
        forms.add(word[:-2])
    if word.endswith("ies"):
        forms.add(word[:-3] + "y")
    return {form for form in forms if len(form) > 2}


def close_forms(word, other):
    """Is one of the two words a simple plural of the other, or, from four letters on, the start of it?"""
    return word != other and (other in plurals(word) or word in plurals(other) or len(word) > 3 and other.startswith(word) and len(other) < len(word) + 5)


# Smith & Sons: the sign between two words, as people type it or leave it out.
JOIN_SIGN = re.compile(r"\s*(?:[&+]|'n'|(?<=\s)(?:n'|'n)(?=\s))\s*")
JOIN_IN_NAME = {"&", "and", "n", "und", "et"}
JOIN_IN_SEARCH = {"and", "n", "und", "et", "y", "e"}


def name_units(text):
    """The words of a folded name, with "&" for whatever joins two of them."""
    units = [unit for unit in JOIN_SIGN.sub(" & ", text).split() if unit == "&" or re.search(r"[^\W_]", unit)]
    middle = range(1, len(units) - 1)
    return [("&" if n in middle and unit in JOIN_IN_NAME else unit) for n, unit in enumerate(units) if unit != "&" or n in middle]


def spellings(name):
    """The name as given and, if it joins words with &, +, "and" or "n", with each of the others."""
    units = name_units(fold(name))
    return [name] + ([" ".join(sign if unit == "&" else unit for unit in units if unit != "&" or sign) for sign in ("and", "n", "")] if "&" in units else [])


class Brand:
    """Finds the owner's names in a search: any case, accent or apostrophe form, words joined or split, possessives, the simple
    plural of the last word, and &, +, "and", "n" or nothing between two words. The simple singular of the last word counts only in a
    name of two or more words: for one word alone it would turn ordinary searches into brand searches, such as "van hire" for Vans."""

    def __init__(self, names):
        self.keys, self.linked, self.blind = set(), set(), [name for name in names if NO_SPACES.search(name)]
        for name in names:
            require(folded(name), "Each --brand needs letters or digits.")
            for text in {fold(name), fold(name, german=True)}:
                units = name_units(text)
                ways, core = [""], re.sub(r"[\W_]", "", "".join(units))
                several = sum(len(re.findall(r"[^\W_]+(?:'[^\W_]+)*", unit)) for unit in units) > 1
                for unit in units:
                    if unit == "&":
                        # Written as one word: smithandsons, hnm. A short name would make ordinary words that way: S & Y is not "sandy".
                        ways = [way + sign for way in ways for sign in ("", "and", "n", "und", "et") if not sign or len(core) >= 6 or
                                sign == "n" and not re.search("[aeiouy]", core)][:2048]
                        continue
                    whole = re.sub(r"[\W_]", "", unit)
                    owner = re.fullmatch(r"(.*[^\W_])(?:'s|s')", unit)  # joe's is also searched as joe
                    forms = {whole} | ({re.sub(r"[\W_]", "", owner.group(1))} if owner else set())
                    if unit is units[-1]:
                        forms = {near for form in forms for near in plurals(form) | (singulars(form) if several else set())}
                    ways = [way + form for way in ways for form in sorted(forms)][:2048]
                self.keys |= set(ways)
                if "&" in units:
                    self.linked |= set(ways)
        self.longest = max(map(len, self.keys), default=0)
        self.seen = {}

    def named(self, text):
        if text not in self.seen:
            self.seen[text] = bool(self.keys) and any(self.has(re.findall(r"[^\W_]+", form)) for form in {fold(text), fold(text, german=True)})
        return self.seen[text]

    def has(self, parts):
        return self.find(parts, self.keys) or bool(self.linked) and self.find(parts, self.linked, JOIN_IN_SEARCH)

    def find(self, parts, keys, skip=()):
        """Do some words in a row make one of the keys? A word in `skip` may be left out between two others."""
        for start in range(len(parts)):
            ways = {parts[start]}
            for part in [None] + parts[start + 1:]:
                if part is not None:
                    ways = {way + part for way in ways if len(way) + len(part) <= self.longest} | (ways if part in skip else set())
                if not ways:
                    break
                if ways & keys:
                    return True
        return False


def text_width(text):
    """Characters as ad platforms usually count them: East Asian wide characters count double."""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in unicodedata.normalize("NFC", text))


# "only" can limit where or how something is offered, or claim that nobody else offers it. Only the second needs proof.
SOLE = re.compile(r"\b(?:the|our|your|\w+['\u2019]s) only\b|\bonly (?:(?:from |with |at )?(?:we|us|one)|(?:\w+ ){0,3}(?:does|offers?|has|gives?|makes?))\b", re.I)
SCOPE = (r"(?:pick[ -]?ups?|collect(?:ion|ed)?|deliver(?:y|s|ed|ies)?|shipping|ships?|shipped|in[ -]store|in person|open|"
         r"available|orders?|online|cash|card|weekdays?|weekends?|residents|adults|members)")
LIMITS_OFFER = re.compile(rf"\b{SCOPE}\b(?:\W+\w+){{0,4}}?\W+only\b|\bonly (?:for )?{SCOPE}\b", re.I)
CLAIMS = re.compile(r"\d+\s?%|\b\d[\d,.]*\+?\s?(?:x|times|customers|clients|reviews|stars?)\b|"
                    r"\b(?:best|cheapest|fastest|leading|no\.? ?1|number one|guaranteed?|award|proven|certified|"
                    r"only|always|never|instant(?:ly)?)\b|#1", re.I)
PRESSURE = re.compile(r"\b(?:last chance|act now|hurry|before it'?s too late|ends (?:today|tonight|soon)|"
                      r"only \d+ left|limited time|selling fast)\b", re.I)


def read_proof(plan):
    """Proof is general text, or {"claim": exact words of the ad, "proof": where it is shown} for one claim."""
    attached = []
    for entry in items(plan, "proof"):
        if isinstance(entry, str):
            # Background evidence alone cannot substantiate a specific claim.
            continue
        require(all(isinstance(entry.get(key), str) and entry[key].strip() for key in ("claim", "proof")),
                "Each proof is text, or an object with 'claim' (the exact words in the ad) and 'proof' (where it is shown).")
        attached.append(norm(entry["claim"]))
    return attached


def only_kind(clause):
    """What does 'only' do in this sentence? Returns a flag kind and its message."""
    if SOLE.search(clause):
        return "exclusivity", "says nobody else does this. Attach proof to this exact claim, or reword it"
    if LIMITS_OFFER.search(clause):
        return "restriction", ("limits the offer and is not a claim to be better, so it needs no proof. Check that it matches the "
                               "brief, then attach the source to these words")
    return "claim", "needs proof on the landing page or in the brief"


def copy_flags(text, where, proven):
    """Point at wording that needs proof. It finds candidates; a person decides."""
    flags, seen, attached, text = [], set(), proven, norm(text)
    backed = [m.span() for claim in attached for m in re.finditer(rf"(?<!\w){re.escape(claim)}(?!\w)", text)]
    for pattern, kind, message in ((CLAIMS, "claim", "needs proof on the landing page or in the brief"),
                                   (PRESSURE, "pressure", "use only if the deadline or limit is real")):
        for found in pattern.finditer(text):
            word, about = found.group(), (kind, message)
            if word == "only":  # judged by the sentence it stands in
                start = max((m.end() for m in re.finditer(r"[.!?;]\s", text[:found.start()])), default=0)
                about = only_kind(re.split(r"[.!?;](?:\s|$)", text[start:])[0])
            covered = any(first <= found.start() and found.end() <= last for first, last in backed)
            if covered or (word, about) in seen:
                continue
            seen.add((word, about))
            flags.append(flag(where, about[0], f"'{clean(word)}' {about[1]}", "check"))
    return flags


PRACTICE = "PRACTICE MODE: a fictional example. Nothing here has been confirmed and nothing may be launched from it."


def practice_mode(data, forced=False):
    """A fictional brief or plan says so itself with "mode": "practice", or the user passes --practice."""
    mode = data.get("mode", "real") if isinstance(data, dict) else "real"
    require(mode in ("real", "practice"), "mode must be \"real\" or \"practice\".")
    return forced or mode == "practice"


def report_flags(flags, limits, fmt, practice=False, extra=(), data=None):
    order = {"fix": 0, "check": 1}
    flags.sort(key=lambda f: order[f["level"]])
    fixes = sum(f["level"] == "fix" for f in flags)
    note = "Limits used: " + clean(f"{limits['basis']} {limits['before_use']}", 1000)
    if "check the current platform documentation" not in note:
        note += " These settings are unverified. Please check the current platform documentation."
    if fmt == "json":
        print(to_json({"mode": "practice" if practice else "real", "fix": fixes, "check": len(flags) - fixes, "flags": flags,
                       "launch_approved": False, "limits_note": note, **(data or {})}))
    else:
        print(f"# Plan check{' (practice)' if practice else ''}\n")
        if practice:
            print(f"**{PRACTICE}** Statements in the plan such as \"tracking tested\" are simulated.\n")
        print(f"{fixes} to fix, {len(flags) - fixes} for a person to check. This checks the draft only; it never "
              "confirms that a campaign is ready to launch.\n")
        if flags:
            print("\n".join(table(("", "Where", "What"), [(f["level"], f["where"], f["message"]) for f in flags])))
        if extra:
            print("\n" + "\n".join(extra))
        print("\n" + note)
    return int(fixes > 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, epilog="Run economics.py, check_plan.py or the review script with --help.")
    parser.parse_args()
    parser.print_help()
