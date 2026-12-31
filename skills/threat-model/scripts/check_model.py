"""Keep a threat model honest: compare threat-model.json with the code, a diff or a findings list.

Reads local files and prints to standard output. Problems with the input go to standard error. It writes
one file only if --out names it, and only after the command succeeded. It never runs project code, runs git
or opens a network connection.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

MAX_BYTES = 1_000_000
MAX_INPUT = 20_000_000
MAX_AGE = 180  # days before an answer is old
MAX_LINE = 1000  # longer lines are generated or minified; patterns look at the start only


class Invalid(ValueError):
    """Bad input. Carries every problem found, not only the first."""

    def __init__(self, problems):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


# ---------------------------------------------------------------- vocabulary

STRIDE = ("spoofing", "tampering", "repudiation", "information_disclosure",
          "denial_of_service", "elevation_of_privilege")
PRIVACY = ("privacy_linking", "privacy_identifying", "privacy_non_repudiation", "privacy_detecting",
           "privacy_disclosure", "privacy_unawareness", "privacy_non_compliance")
CATEGORIES = STRIDE + PRIVACY + ("abuse",)
# Which STRIDE questions apply to which diagram element.
APPLIES = {
    "process": STRIDE,
    "store": ("tampering", "repudiation", "information_disclosure", "denial_of_service"),
    "external": ("spoofing", "repudiation"),
    "actor": ("spoofing", "repudiation"),
    "flow": ("tampering", "information_disclosure", "denial_of_service"),
}
LEVELS = ("low", "medium", "high")
RATING = {("high", "high"): "critical", ("high", "medium"): "high", ("medium", "high"): "high",
          ("medium", "medium"): "medium", ("high", "low"): "medium", ("low", "high"): "medium",
          ("medium", "low"): "low", ("low", "medium"): "low", ("low", "low"): "low"}
RATING_ORDER = ("critical", "high", "medium", "low")
REACH = ("internet", "partner", "internal", "local", "none", "unknown")
STATUSES = ("open", "partial", "mitigated", "accepted", "transferred")
SOURCE_TYPES = ("code", "config", "owner", "external", "assumption")
BASES = ("confirmed", "inherited", "practice")
CONTENT_ID = "content-sha256:"  # stands in for a commit when the project has no version control

# group: (ID prefix, required fields, optional fields)
GROUPS = {
    "assets": ("A", "name sensitivity owner why sources", ""),
    "zones": ("Z", "name controlled_by sources", ""),
    "actors": ("P", "name trust zone sources", "description"),
    "components": ("K", "name type zone paths sources", "description"),
    "entry_points": ("E", "name component actors authentication reach sources", "description"),
    "boundaries": ("B", "name between enforcement sources", ""),
    "flows": ("D", "name from to assets sources", "protocol description"),
    "mitigations": ("M", "name state owner sources", "verification limits"),
    "threats": ("T", "title category targets assets scenario likelihood impact rating_reason status "
                     "mitigations residual owner next_step review_by sources",
                "cwe steps decision findings"),
    "conditions": ("C", "statement claims", "targets"),
    "disagreements": ("X", "question positions treated_as owner", ""),
}
TOP = ("schema project scope scope_paths method reviewed_on commit environments sources_read not_read not_found "
       "dismissed retired revisions " + " ".join(GROUPS)).split()

SECRET_FILE = re.compile(
    r"(^\.env($|\.)|\.(pem|key|p12|pfx|jks|keystore|tfvars|tfstate|kdbx)$|^id_(rsa|dsa|ecdsa|ed25519)$|"
    r"^(credentials|secrets?)(\.(json|ya?ml|toml|ini|txt|env|cfg|conf|properties|xml))?$|^\.(npmrc|pypirc|netrc|htpasswd)$|service[-_]?account.*\.json$)", re.I)
SECRET_VALUE = re.compile(
    r"(-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:sk|rk)_live_[A-Za-z0-9]{8,}|\bsk-[A-Za-z0-9_-]{20,}|"
    r"\bAKIA[A-Z0-9]{12,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|"
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|\b[a-z][a-z0-9+]*://[^/\s:@'\"]+:[^/\s@'\"{$]{3,}@)")
SECRET_ASSIGN = re.compile(
    r"((?:password|passwd|secret|token|api_?key|private_?key)[\w-]*[\"']?\s*(?:=>|[:=])\s*)"
    r"([\"'])(?!\2)([^\"'\s]{6,})\2", re.I)


def redact(text):
    text = SECRET_ASSIGN.sub(r"\1\2[redacted]\2", text)
    text = SECRET_VALUE.sub("[redacted]", text)
    return text if len(text) <= 200 else text[:197] + "..."


def looks_secret(text):
    return bool(SECRET_VALUE.search(text) or SECRET_ASSIGN.search(text))


# ---------------------------------------------------------------- code signals

ROUTE_VERBS = r"(?:get|post|put|patch|delete|options|head|all|route|websocket|api_route)"
SIGNALS = [(kind, re.compile(pattern, flags)) for kind, pattern, flags in (
    ("entry_point", r"^@[\w.]+\." + ROUTE_VERBS + r"\(\s*[rf]?[\"'`]", 0),
    ("entry_point", r"^(?:re_)?path\(\s*r?[\"']|^url\(\s*r?[\"']", 0),
    ("entry_point", r"\b(?:app|router|server|fastify|api|\w+[rR]outer)\.(?:get|post|put|patch|delete|all|ws)"
                    r"\(\s*[\"'`]/", 0),
    ("entry_point", r"^@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b|^@(?:Get|Post|Put|Patch|Delete|All)\(|"
                    r"^@(?:MessagePattern|EventPattern|KafkaListener|RabbitListener|SqsListener)\(", 0),
    ("entry_point", r"\b(?:HandleFunc|Handle)\(\s*\"|\b\w+\.(?:GET|POST|PUT|PATCH|DELETE)\(\s*\"", 0),
    ("entry_point", r"^export\s+(?:const|(?:async\s+)?function)\s+(?:GET|POST|PUT|PATCH|DELETE)\b", 0),
    ("entry_point", r"^Route::(?:get|post|put|patch|delete|any|match|resource)\(", 0),
    ("entry_point", r"^(?:get|post|put|patch|delete|resources?|mount)\s+[\"':]\S", 0),
    ("entry_point", r"^\[Http(?:Get|Post|Put|Patch|Delete)|\.Map(?:Get|Post|Put|Patch|Delete)\(", 0),
    ("entry_point", r"^def\s+(?:do_(?:GET|POST|PUT|PATCH|DELETE)|lambda_handler)\b|"
                    r"^@(?:\w+\.)?(?:shared_)?task\b|^exports\.handler\b|^rpc\s+\w+\s*\(", 0),
    ("outbound_call", r"\b(?:requests|httpx|axios|aiohttp|http|https|got|client)\.(?:get|post|put|patch|delete|"
                      r"request|Get|Post)\(|(?<![.>:\w])fetch\(|\burlopen\(|\bnew\s+(?:HttpClient|XMLHttpRequest)\b|"
                      r"\bRestTemplate\b|\bcurl_exec\(", 0),
    ("outbound_call", r"\.fetch\(", 0),  # elsewhere this is a lookup: ENV.fetch, a table, a database cursor
    ("data_store", r"\b(?:psycopg2?|sqlite3|pymysql|mysql|asyncpg|redis|pg)\b.*\bconnect|\bcreate_engine\(|"
                   r"\bnew\s+(?:Pool|PrismaClient|MongoClient|Redis)\b|\bMongoClient\(|\bsql\.Open\(|"
                   r"\bmongoose\.connect\(|\bboto3\.(?:client|resource)\(", 0),
    ("query_built_from_text", r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*(?:[\"']\s*\+|\$\{|%\s*\(|\.format\()|"
                              r"\bf[\"'].*\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*\{|\b(?:WHERE|LIKE|AND)\b.*[\"']\s*\+", 0),
    ("command_execution", r"\bsubprocess\.|\bos\.(?:system|popen)\(|\bchild_process\b|(?<![.\w])exec(?:Sync|File)?\(|"
                          r"\beval\(|\bRuntime\.getRuntime\(|\bProcessBuilder\b|\bexec\.Command\(", 0),
    ("unsafe_parsing", r"\bpickle\.loads?\(|\byaml\.load\(|\bunserialize\(|\bObjectInputStream\b|"
                       r"\bMarshal\.load|\bdangerouslySetInnerHTML\b|\binnerHTML\s*=", 0),
    ("file_input", r"\brequest\.files\b|\bmulter\(|\bUploadFile\b|\bMultipartFile\b|\bFormFile\(|\bextractall\(", 0),
    ("secret_use", r"\b(?:os\.environ|os\.getenv|process\.env|System\.getenv|Deno\.env|ENV(?=\.fetch|\[))\b.*"
                   r"(?:KEY|SECRET|TOKEN|PASSWORD|DATABASE_URL)", 0),
    ("control", r"\b(?:login|auth|role|permission|jwt|csrf|scope)s?_?(?:required|protect\w*)\b|"
                r"\b(?:requireAuth|isAuthenticated|ensureLoggedIn|verifyToken|authorize|authenticate|"
                r"getServerSession|UseGuards|PreAuthorize|Authorize|before_action|has_permission|"
                r"check_password|bcrypt|argon2|compare_digest|timingSafeEqual|verify_signature|"
                r"signature_is_valid|constructEvent|rate_?limit\w*|limiter|helmet|sanitize\w*|escape\w*)\b|"
                r"\bDepends\(|\babort\(40[0139]\)|\b(?:user_id|owner_id|customer_id|tenant_id|org_id|account_id)\b"
                r".*(?:!=|==|<>)|\b(?:user|owner|customer|tenant|org|account|created_by)(?:_?id)?\s*=\s*(?:\$\d|\?|%s|%\(|:\w|@\w)|"
                r"\bROW LEVEL SECURITY\b", re.I),
    ("exposure_setting", r"\b0\.0\.0\.0(?:/0)?\b|\bpublicly_accessible\b|\bpublic\s*[=:]\s*true\b|"
                         r"\bprivileged\s*[=:]\s*true\b|allow_?origins?\b.*\*|Allow-Origin.*\*|"
                         r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|\bdebug\s*[=:]\s*true\b|"
                         r"\bDISABLE ROW LEVEL SECURITY\b", re.I),
)]
CODE_SUFFIX = set(".py .js .jsx .ts .tsx .mjs .cjs .go .java .kt .kts .scala .rb .php .cs .rs .swift .c .cc .cpp .h "
                  ".sql .graphql .proto .vue .svelte .sh .tf .hcl .yaml .yml .toml .json .ini .cfg .conf .xml "
                  ".properties .gradle".split())
CODE_NAME = {"dockerfile", "containerfile", "procfile", "caddyfile", "makefile", "jenkinsfile"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "target", "coverage", ".venv", "venv",
             "__pycache__", ".next", ".nuxt", ".terraform", ".tox", ".mypy_cache", ".idea", ".gradle"}
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|specs?|fixtures|e2e)/|(^|/)test_[^/]*$|"
                       r"[._-](test|spec)\.[a-z]+$|_test\.go$", re.I)
MANIFEST = re.compile(r"(^|/)(package(-lock)?\.json|requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|"
                      r"yarn\.lock|pnpm-lock\.yaml|go\.(mod|sum)|Gemfile(\.lock)?|Cargo\.(toml|lock)|pom\.xml|"
                      r"build\.gradle(\.kts)?|composer\.(json|lock))$")
DEPLOY = re.compile(r"(^|/)(Dockerfile[^/]*|docker-compose[^/]*|compose\.ya?ml|Procfile|fly\.toml|vercel\.json|"
                    r"netlify\.toml|serverless\.ya?ml|wrangler\.toml|[^/]+\.tf)$|"
                    r"(^|/)(\.github/workflows|deploy(ment)?s?|k8s|kubernetes|helm|charts|infra|terraform)/", re.I)
COMMENT = ("#", "//", "*", "/*", "--", "<!--")


def norm(line):
    return " ".join(line.split())


def is_code(path):
    name = path.rsplit("/", 1)[-1].lower()
    return Path(name).suffix in CODE_SUFFIX or name in CODE_NAME or name.startswith("dockerfile")


# Patterns too general to use outside their own language.
ONLY_IN = {r"^(?:re_)?path\(": (".py",), r"^(?:get|post|put|patch|delete|resources?|mount)\s": (".rb",),
           r"\.fetch\(": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")}


# A store without a database: memory at the top level of a file, a local file, browser storage. Someone must classify it.
MODULE_MEMORY = {
    (".py",): re.compile(r"^(?!__)[A-Za-z_]\w*\s*(?::[^=]+)?=\s*(?:\{\}|\[\]|(?:dict|list|set|OrderedDict|deque)\(\)|"
                         r"(?:collections\.)?defaultdict\()"),
    (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"): re.compile(
        r"^(?:export\s+)?(?:const|let|var)\s+\w+\s*(?::[^=]+)?=\s*(?:new\s+(?:Map|Set|WeakMap)\b|\{\}|\[\]|Object\.create\(null\))")}
LOCAL_STORE = re.compile(
    r"\bopen\(.*,\s*(?:mode\s*=\s*)?[\"'][rbt]*[wax][rwbt+]*[\"']|\.write_(?:text|bytes)\(|\b(?:write|append)File(?:Sync)?\(|"
    r"\bcreateWriteStream\(|\b(?:local|session)Storage\b|\bindexedDB\b|\bAsyncStorage\b|\bUserDefaults\b|"
    r"\bSharedPreferences\b|\b(?:shelve|dbm)\.open\(|\b(?:pickle|json|yaml)\.dump\(|\bos\.(?:WriteFile|Create)\(")
# Writing to a log is never a check, whatever words the message holds.
LOG_CALL = re.compile(r"^(?:await\s+)?(?:\w+\.)*(?:\w*log(?:ger|ging)?|console)\."
                      r"(?:info|debug|warn|warning|error|exception|critical|fatal|trace|log|write|notice|print\w*)\(|"
                      r"^(?:Log|syslog|print|println|puts)\b(?:::\w+)?\s*\(|"
                      r"^(?:fmt\.Print|System\.(?:out|err)\.)", re.I)
LOGGED_SECRET = re.compile(r"(?<!status[ _-])(?<!exit[ _-])(?<!error[ _-])(?<!response[ _-])(?<!country[ _-])(?<![a-z])code(?![a-z])|"
                           r"otp(?![a-z])|token|secret|passw(?:or)?d|passcode|api_?key|cookie|credential", re.I)
KINDS = list(dict.fromkeys([kind for kind, _ in SIGNALS] + ["possible_local_store", "sensitive_log"]))


def fits(pattern, path):
    return all(path.lower().endswith(ends) for start, ends in ONLY_IN.items() if pattern.pattern.startswith(start))


def signals_in(line, path):
    text = norm(line[:MAX_LINE])
    if not text or (text.startswith(COMMENT) and not text.startswith("#[")):
        return []
    found = []
    for kind, pattern in SIGNALS:
        if kind not in found and pattern.search(text) and fits(pattern, path):
            found.append(kind)
    if LOG_CALL.search(text):
        found = [k for k in found if k != "control"] + ["sensitive_log"] * bool(LOGGED_SECRET.search(text))
    if "data_store" not in found and (LOCAL_STORE.search(text) or any(
            path.lower().endswith(ends) and pattern.search(line) for ends, pattern in MODULE_MEMORY.items())):
        found.append("possible_local_store")
    return found


# ---------------------------------------------------------------- reading files

def safe_name(name):
    return (isinstance(name, str) and name and "\\" not in name and not name.startswith("/")
            and ":" not in name and all(ord(c) >= 32 for c in name)
            and not set(name.split("/")) & {"", ".", ".."})


def repo_text(root, name):
    """Return (state, text). Refuses links, secret-bearing files and anything outside the repository."""
    if not safe_name(name):
        return "not_opened", None
    if any(SECRET_FILE.search(part) for part in name.split("/")):
        return "not_opened", None
    path = root
    try:
        for part in name.split("/"):
            path = path / part
            if path.is_symlink():
                return "not_opened", None
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            return "not_opened", None
        return "ok", path.read_bytes().decode("utf-8-sig")
    except (FileNotFoundError, NotADirectoryError):
        return "missing", None
    except (OSError, UnicodeDecodeError):
        return "not_opened", None


def read_input(name):
    """Read a file the user named, or standard input for '-'."""
    try:
        if name == "-":
            raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        else:
            with open(name, "rb") as stream:
                raw = stream.read(MAX_INPUT + 1)
    except OSError as error:
        raise Invalid("Cannot read %s: %s" % (name, error.strerror)) from None
    if len(raw) > MAX_INPUT:
        raise Invalid("%s is larger than %d bytes" % (name, MAX_INPUT))
    return raw


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Invalid("Duplicate key in a JSON object: " + ", ".join(sorted({
            k for k, _ in pairs if sum(k == other for other, _ in pairs) > 1})))
    return result


def read_json(name):
    try:
        return json.loads(read_input(name).decode("utf-8-sig"), object_pairs_hook=unique_keys)
    except UnicodeDecodeError:
        raise Invalid("%s is not UTF-8" % name) from None
    except json.JSONDecodeError as error:
        raise Invalid("%s is not valid JSON: line %d, %s" % (name, error.lineno, error.msg)) from None
    except RecursionError:
        raise Invalid("%s is nested too deeply" % name) from None


# ---------------------------------------------------------------- validating the model

def parse_date(value):
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            pass
    return None


def is_id(value, prefix):
    return isinstance(value, str) and re.fullmatch(prefix + r"-[1-9][0-9]{0,5}", value) is not None


def filled(value):
    return isinstance(value, str) and bool(value.strip())


def rating(threat):
    return RATING[(threat["likelihood"], threat["impact"])]


def cited(sources):
    return [s for s in sources if s["type"] in ("code", "config")]


class Checker:
    """Collects every structural problem in a model."""

    def __init__(self, doc):
        self.doc, self.problems, self.rows = doc, [], {}

    def say(self, where, message):
        self.problems.append("%s: %s" % (where, message))

    def shape(self, where, item, required, optional=""):
        if type(item) is not dict:
            self.say(where, "expected an object")
            return False
        missing = set(required.split()) - set(item)
        extra = set(item) - set(required.split()) - set(optional.split())
        if missing:
            self.say(where, "missing " + ", ".join(sorted(missing)))
        if extra:
            self.say(where, "unknown field " + ", ".join(sorted(map(str, extra))))
        return not missing and not extra

    def text(self, where, item, names):
        for name in names.split():
            if not filled(item[name]):
                self.say(where, name + " must be non-empty text")

    def choice(self, where, name, value, allowed):
        if not isinstance(value, str) or value not in allowed:
            self.say(where, "%s must be one of %s" % (name, ", ".join(allowed)))
            return False
        return True

    def day(self, where, name, value):
        if parse_date(value) is None:
            self.say(where, name + " must be a YYYY-MM-DD date")

    def refs(self, where, name, value, prefixes, allow_empty=False):
        if type(value) is not list or not all(isinstance(v, str) for v in value) or len(set(value)) != len(value):
            self.say(where, name + " must be a list of distinct IDs")
            return
        if not value and not allow_empty:
            self.say(where, name + " must not be empty")
        for ref in value:
            if not any(is_id(ref, p) for p in prefixes) or ref not in self.rows:
                self.say(where, "%s refers to %s, which is not a known %s ID" % (name, ref, "/".join(prefixes)))

    def sources(self, where, value, allowed=SOURCE_TYPES):
        if type(value) is not list or not value:
            self.say(where, "sources must list at least one source")
            return
        for number, source in enumerate(value, 1):
            spot = "%s source %d" % (where, number)
            kind = source.get("type") if type(source) is dict else None
            if not self.choice(spot, "type", kind, allowed):
                continue
            if kind in ("code", "config"):
                if not self.shape(spot, source, "type path line text"):
                    continue
                if not safe_name(source["path"]):
                    self.say(spot, "path must be relative to the repository root with forward slashes")
                elif any(SECRET_FILE.search(part) for part in source["path"].split("/")):
                    self.say(spot, "cites a secret-bearing file; list it under not_read instead")
                elif kind == "config" and re.search(r"\.(md|txt|rst|adoc)$", source["path"], re.I):
                    self.say(spot, "a document is not a deployment definition; cite the real setting or use external")
                if type(source["line"]) is not int or source["line"] < 1:
                    self.say(spot, "line must be a positive number")
                lines = source["text"].split("\n") if isinstance(source["text"], str) else []
                if not lines or len(lines) > 10 or not all(norm(x) for x in lines):
                    self.say(spot, "text must quote 1 to 10 consecutive non-blank lines exactly")
                elif len(re.sub(r"\W", "", source["text"])) < 5:
                    self.say(spot, "text is too short to identify the line; quote a more specific one")
            elif kind == "assumption":
                if self.shape(spot, source, "type ref"):
                    self.text(spot, source, "ref")
            elif kind == "test_run":
                if self.shape(spot, source, "type ref date commit result"):
                    self.text(spot, source, "ref commit")
                    self.day(spot, "date", source["date"])
                    self.choice(spot, "result", source["result"], ("passed", "failed"))
            elif self.shape(spot, source, "type ref date", "basis"):
                self.text(spot, source, "ref")
                self.day(spot, "date", source["date"])
                if "basis" in source:
                    self.choice(spot, "basis", source["basis"], BASES)

    def run(self):
        doc = self.doc
        if not self.shape("model", doc, " ".join(TOP), "interview"):
            return self
        if doc["schema"] != 1 or type(doc["schema"]) is not int:
            self.say("model", "schema must be 1")
        self.text("model", doc, "project scope method commit")
        self.day("model", "reviewed_on", doc["reviewed_on"])
        if str(doc["commit"]).startswith(CONTENT_ID) and not re.fullmatch(CONTENT_ID + "[0-9a-f]{64}", str(doc["commit"])):
            self.say("model", "commit is not a content digest as printed by the digest command")
        self.scan_secrets("model", doc)
        lists = "scope_paths environments sources_read not_read not_found dismissed retired revisions".split() + list(GROUPS)
        for name in lists + ["interview"] * ("interview" in doc):
            if type(doc[name]) is not list:
                self.say(name, "must be a list")
        if self.problems:
            return self
        if not doc["scope_paths"] or not all(isinstance(p, str) and (p == "." or safe_name(p.rstrip("/")))
                                             for p in doc["scope_paths"]):
            self.say("scope_paths", "must list folders or files in the repository, or \".\" for all of it")
        self.environments = [e.get("name") if type(e) is dict else None for e in doc["environments"]]
        for number, env in enumerate(doc["environments"], 1):
            where = "environment %d" % number
            if self.shape(where, env, "name description"):
                self.text(where, env, "name description")
        if self.problems:
            return self
        if not self.environments or len(set(map(str, self.environments))) != len(self.environments):
            self.say("environments", "name at least one environment, each once")
        for name in ("assets", "zones", "actors", "components", "flows"):
            if not doc[name]:
                self.say(name, "must not be empty")

        well_formed = []
        for group, (prefix, required, optional) in GROUPS.items():
            for number, row in enumerate(doc[group], 1):
                key = row.get("id") if type(row) is dict else None
                where = key if isinstance(key, str) else "%s entry %d" % (group, number)
                good = self.shape(where, row, "id " + required, optional)
                if not is_id(key, prefix):
                    self.say(where, "id must look like %s-1" % prefix)
                    good = False
                elif key in self.rows:
                    self.say(where, "id is used twice")
                    good = False
                else:
                    self.rows[key] = row
                if good:
                    well_formed.append((group, key, row))
        for group, key, row in well_formed:
            if "sources" in row:
                self.sources(key, row["sources"])
            getattr(self, "check_" + group)(key, row)
        if not self.problems:
            self.check_crossings()
        self.check_lists()
        return self

    def scan_secrets(self, where, value):
        if isinstance(value, str):
            if looks_secret(value):
                self.say(where, "contains something that looks like a secret value; remove it (value not shown)")
        elif type(value) is list:
            for number, item in enumerate(value, 1):
                key = item.get("id") if type(item) is dict else None
                self.scan_secrets(key if isinstance(key, str) else "%s[%d]" % (where, number), item)
        elif type(value) is dict:
            for name, item in value.items():
                self.scan_secrets("%s.%s" % (where, name), item)

    def check_assets(self, key, row):
        self.text(key, row, "name owner why")
        self.choice(key, "sensitivity", row["sensitivity"], LEVELS)

    def check_zones(self, key, row):
        self.text(key, row, "name controlled_by")

    def check_actors(self, key, row):
        self.text(key, row, "name")
        self.choice(key, "trust", row["trust"], ("untrusted", "authenticated", "privileged", "third_party", "internal"))
        self.refs(key, "zone", [row["zone"]], ["Z"])

    def check_components(self, key, row):
        self.text(key, row, "name")
        self.choice(key, "type", row["type"], ("process", "store", "external"))
        self.refs(key, "zone", [row["zone"]], ["Z"])
        paths = row["paths"]
        if type(paths) is not list or not all(safe_name(p.rstrip("/")) if isinstance(p, str) else False for p in paths):
            self.say(key, "paths must be a list of repository files or folders")
        elif not paths and row["type"] == "process":
            self.say(key, "a process needs at least one path")

    def check_entry_points(self, key, row):
        self.text(key, row, "name authentication")
        self.refs(key, "component", [row["component"]], ["K"])
        self.refs(key, "actors", row["actors"], ["P", "K"])
        reach = row["reach"]
        if type(reach) is not dict or set(reach) != set(self.environments):
            self.say(key, "reach needs one value for each environment")
        else:
            for env, value in reach.items():
                self.choice(key, "reach in " + env, value, REACH)

    def check_boundaries(self, key, row):
        self.text(key, row, "name")
        self.refs(key, "between", row["between"], ["Z"])
        if type(row["between"]) is list and len(row["between"]) != 2:
            self.say(key, "between must name exactly two zones")
        self.refs(key, "enforcement", row["enforcement"], ["M"], allow_empty=True)

    def check_flows(self, key, row):
        self.text(key, row, "name")
        for end in ("from", "to"):
            self.refs(key, end, [row[end]], ["P", "K"])
        self.refs(key, "assets", row["assets"], ["A"])

    def check_mitigations(self, key, row):
        self.text(key, row, "name owner")
        if not self.choice(key, "state", row["state"], ("planned", "implemented", "verified")):
            return
        if type(row["sources"]) is list and row["state"] != "planned" and not any(
                type(s) is dict and s.get("type") in ("code", "config") for s in row["sources"]):
            self.say(key, "an implemented mitigation needs a code or config source; otherwise it is planned")
        if "verification" in row:
            self.sources(key + " verification", row["verification"], SOURCE_TYPES + ("test_run",))
            if row["state"] == "verified" and "failed" in latest_results(row["verification"]):
                self.say(key, "the latest test run on record failed, so it is not verified")
            if type(row["verification"]) is list and any(
                    type(s) is dict and s.get("type") == "assumption" for s in row["verification"]):
                self.say(key, "an assumption is not verification")
            if type(row["verification"]) is list and any(type(s) is dict and is_practice(s) for s in row["verification"]):
                self.say(key, "a practice answer is not verification")
        elif row["state"] == "verified":
            self.say(key, "a verified mitigation needs verification: a test line or a dated manual check")

    def check_threats(self, key, row):
        self.text(key, row, "title scenario rating_reason residual owner next_step")
        self.choice(key, "category", row["category"], CATEGORIES)
        self.refs(key, "targets", row["targets"], ["P", "K", "E", "D"])
        self.refs(key, "assets", row["assets"], ["A"])
        self.refs(key, "mitigations", row["mitigations"], ["M"], allow_empty=True)
        self.day(key, "review_by", row["review_by"])
        levels = [self.choice(key, name, row[name], LEVELS) for name in ("likelihood", "impact")]
        status_ok = self.choice(key, "status", row["status"], STATUSES)
        for name, pattern in (("cwe", r"CWE-\d{1,5}"), ("findings", r"\S.{0,99}"), ("steps", r"(?s).*\S.*")):
            value = row.get(name, [])
            if type(value) is not list or not all(isinstance(v, str) and re.fullmatch(pattern, v) for v in value):
                self.say(key, name + " has an invalid entry")
        if status_ok and row["status"] in ("accepted", "transferred"):
            decision = row.get("decision")
            if decision is None:
                self.say(key, "%s needs a decision made by the owner" % row["status"])
            elif self.shape(key + " decision", decision, "by date reason"):
                self.text(key + " decision", decision, "by reason")
                self.day(key + " decision", "date", decision["date"])
        if all(levels) and status_ok and not self.problems:
            supported, reasons = supported_status(row, self.rows, None)
            if overclaims(row["status"], supported):
                self.say(key, "status %s is not supported: %s" % (row["status"], "; ".join(reasons)))

    def check_conditions(self, key, row):
        self.text(key, row, "statement")
        if "targets" in row:
            self.refs(key, "targets", row["targets"], ["P", "K", "E", "D"])
        if type(row["claims"]) is not list or not row["claims"]:
            self.say(key, "claims must not be empty; record an unknown claim if nothing is known")
            return
        for number, claim in enumerate(row["claims"], 1):
            where = "%s claim %d" % (key, number)
            if self.shape(where, claim, "environment stance sources"):
                self.choice(where, "environment", claim["environment"], self.environments)
                self.choice(where, "stance", claim["stance"], ("met", "not_met", "unknown"))
                self.sources(where, claim["sources"])

    def check_disagreements(self, key, row):
        self.text(key, row, "question treated_as owner")
        if type(row["positions"]) is not list or len(row["positions"]) < 2:
            self.say(key, "positions must hold at least two statements")
            return
        for number, position in enumerate(row["positions"], 1):
            where = "%s position %d" % (key, number)
            if self.shape(where, position, "claim sources"):
                self.text(where, position, "claim")
                self.sources(where, position["sources"])

    def check_crossings(self):
        pairs = {frozenset(b["between"]) for b in self.doc["boundaries"]}
        for flow in self.doc["flows"]:
            zones = flow_zones(flow, self.rows)
            if len(zones) == 2 and zones not in pairs:
                self.say(flow["id"], "crosses %s but no boundary joins those zones" % " and ".join(sorted(zones)))

    def check_source_read(self, where, item):
        if item["path"] != "." and not (isinstance(item["path"], str) and safe_name(item["path"].rstrip("/"))):
            self.say(where, "path must be relative to the project root with forward slashes")
        names = item["read"]
        if type(names) is list:
            if not names or not all(safe_name(n) for n in names) or len(set(names)) != len(names):
                self.say(where, "read must be \"all\" or a list of distinct file names inside path")
            elif "count" in item and item["count"] != len(names):
                self.say(where, "count is %s but read names %d files" % (item["count"], len(names)))
        elif names != "all":
            self.say(where, "read must be \"all\" or a list of distinct file names inside path")
        if "count" in item and (type(item["count"]) is not int or item["count"] < 1):
            self.say(where, "count must be a positive number")
        if "note" in item:
            self.text(where, item, "note")

    def check_lists(self):
        doc = self.doc
        for number, item in enumerate(doc["sources_read"], 1):
            where = "sources_read %d" % number
            if type(item) is dict:
                if self.shape(where, item, "path read", "count note"):
                    self.check_source_read(where, item)
            elif not filled(item):
                self.say(where, "must be text, or an object with path and read")
        if not doc["sources_read"]:
            self.say("sources_read", "must not be empty")
        for name, required in (("not_read", "what why consequence"), ("not_found", "looked_for searched"),
                               ("revisions", "date commit summary")):
            for number, item in enumerate(doc[name], 1):
                where = "%s %d" % (name, number)
                if self.shape(where, item, required):
                    self.text(where, item, required)
                    if "date" in item:
                        self.day(where, "date", item["date"])
        if not doc["revisions"]:
            self.say("revisions", "must hold at least the first revision")
        for number, item in enumerate(doc["dismissed"], 1):
            where = "dismissed %d" % number
            if self.shape(where, item, "targets categories reason sources"):
                self.refs(where, "targets", item["targets"], ["P", "K", "E", "D"])
                if type(item["categories"]) is not list or not item["categories"]:
                    self.say(where, "categories must not be empty")
                else:
                    for value in item["categories"]:
                        self.choice(where, "category", value, CATEGORIES)
                self.text(where, item, "reason")
                self.sources(where, item["sources"])
        for number, item in enumerate(doc.get("interview", []), 1):
            where = "interview %d" % number
            if self.shape(where, item, "question answer date basis"):
                self.text(where, item, "question answer")
                self.day(where, "date", item["date"])
                self.choice(where, "basis", item["basis"], BASES)
        seen = set()
        for number, item in enumerate(doc["retired"], 1):
            where = "retired %d" % number
            if self.shape(where, item, "id date reason"):
                self.text(where, item, "id reason")
                self.day(where, "date", item["date"])
                if str(item["id"]) in self.rows or str(item["id"]) in seen:
                    self.say(where, "a retired ID must not be used again")
                seen.add(str(item["id"]))


def latest_results(verification):
    """Results of the most recent test runs on record."""
    runs = [s for s in verification if type(s) is dict and s.get("type") == "test_run"
            and parse_date(s.get("date"))] if type(verification) is list else []
    last = max((s["date"] for s in runs), default=None)
    return [s.get("result") for s in runs if s["date"] == last]


def is_practice(source):
    return source.get("basis") == "practice"


def is_practice_model(doc):
    """One invented answer is enough: the page as a whole then describes an exercise."""
    return any(is_practice(s) for _, s in all_sources(doc)) or any(map(is_practice, doc.get("interview", [])))


def answer_basis(source, doc):
    """An answer counts as confirmed only when it is marked so and is newer than the previous revision."""
    if is_practice(source):
        return "practice"
    if source.get("basis") != "confirmed":
        return "inherited"
    dates = [r["date"] for r in doc["revisions"]]
    if len(dates) > 1 and (source["date"] < dates[-2] or source["date"] == dates[-2] < dates[-1]):
        return "inherited"
    return "confirmed"


def flow_zones(flow, rows):
    return frozenset(rows[flow[end]]["zone"] for end in ("from", "to"))


def supported_status(threat, rows, places):
    """The strongest status the evidence allows. places=None trusts citations (structure only)."""
    reasons, working, verified = [], [], []
    for key in threat["mitigations"]:
        control = rows[key]
        if control["state"] == "planned":
            reasons.append(key + " is only planned")
            continue
        if places is not None:
            broken = [s for s in cited(control["sources"]) if places.get(place_key(s), ("missing",))[0]
                      not in ("ok", "repeated", "moved")]
            if broken:
                reasons.append("%s: cited line %s:%d is no longer there" % (key, broken[0]["path"], broken[0]["line"]))
                continue
        working.append(key)
        if control["state"] == "verified":
            checks = cited(control.get("verification", []))
            if places is not None and any(places.get(place_key(s), ("missing",))[0]
                                          not in ("ok", "repeated", "moved") for s in checks):
                reasons.append(key + ": the cited verification is no longer there")
            else:
                verified.append(key)
    if not threat["mitigations"]:
        reasons.append("no mitigation is linked")
    if not working:
        return "open", reasons
    if len(working) < len(threat["mitigations"]):
        return "partial", reasons
    if rating(threat) in ("critical", "high") and not verified:
        return "partial", reasons + ["a %s threat needs at least one verified mitigation" % rating(threat)]
    return "mitigated", reasons


def overclaims(status, supported):
    order = ("open", "partial", "mitigated")
    return status in order and order.index(status) > order.index(supported)


def load_model(name):
    doc = read_json(name)
    checker = Checker(doc).run()
    if checker.problems:
        raise Invalid(checker.problems)
    return doc, checker.rows


# ---------------------------------------------------------------- evidence against the repository

def place_key(source):
    return source["path"], source["line"], source["text"]


def all_sources(doc):
    """Yield (owner ID, source) for every statement in the model."""
    for group in GROUPS:
        for row in doc[group]:
            for source in row.get("sources", []) + row.get("verification", []):
                yield row["id"], source
            for nested in row.get("claims", []) + row.get("positions", []):
                for source in nested["sources"]:
                    yield row["id"], source
    for number, item in enumerate(doc["dismissed"], 1):
        for source in item["sources"]:
            yield "dismissed %d" % number, source


def locate(lines, source):
    want = [norm(x) for x in source["text"].split("\n")]
    hits = [i + 1 for i in range(len(lines) - len(want) + 1) if lines[i:i + len(want)] == want]
    if source["line"] in hits:
        return ("ok" if len(hits) == 1 else "repeated"), source["line"]
    if len(hits) == 1:
        return "moved", hits[0]
    return "changed", None


def check_evidence(root, doc):
    files, places = {}, {}
    for _, source in all_sources(doc):
        if source["type"] not in ("code", "config") or place_key(source) in places:
            continue
        name = source["path"]
        if name not in files:
            state, text = repo_text(root, name)
            files[name] = state, [norm(x) for x in text.splitlines()] if text is not None else None
        state, lines = files[name]
        places[place_key(source)] = locate(lines, source) if state == "ok" else (state, None)
    return places


def scan(root, include_tests=False):
    found, skipped, secrets, counted, tests = [], [], [], 0, 0

    def failed(error):
        skipped.append({"path": os.path.relpath(error.filename, root).replace(os.sep, "/"), "why": "cannot be listed"})

    for folder, dirs, names in os.walk(root, onerror=failed):
        base = os.path.relpath(folder, root).replace(os.sep, "/")
        if base != "." and ".git" in dirs + names:
            skipped.append({"path": base + "/", "why": "separate repository; scan it on its own if it is in scope"})
            dirs[:] = []
            continue
        prefix = "" if base == "." else base + "/"
        for name in sorted(dirs):
            if name in SKIP_DIRS:
                if name != ".git":
                    skipped.append({"path": prefix + name + "/", "why": "generated or third-party folder"})
            elif os.path.islink(os.path.join(folder, name)):
                skipped.append({"path": prefix + name + "/", "why": "symbolic link"})
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(folder, d)))
        for name in sorted(names):
            path = prefix + name
            if SECRET_FILE.search(name) or any(SECRET_FILE.search(part) for part in path.split("/")):
                secrets.append(path)
                continue
            if name == "threat-model.json" or not is_code(path):
                continue
            state, text = repo_text(root, path)
            if state != "ok":
                skipped.append({"path": path, "why": "too large, linked or not UTF-8 text"})
                continue
            if TEST_PATH.search(path) and not include_tests:
                tests += 1
                continue
            counted += 1
            for number, line in enumerate(text.splitlines(), 1):
                for kind in signals_in(line, path):
                    found.append({"kind": kind, "path": path, "line": number, "text": redact(norm(line))})
    return {"files_scanned": counted, "test_files_not_scanned": tests, "signals": found, "not_opened_secret_files": secrets, "skipped": skipped}


OWN_FILE = re.compile(r"^(threat-model\.json|THREAT-MODEL(-FINDINGS-.*)?\.md)$")


def project_files(root, start="."):
    """Paths of regular files under a folder, plus secret-bearing ones by name. Follows no links."""
    top, files, secrets = root if start == "." else root / start, [], []
    for folder, dirs, names in os.walk(top):
        base = os.path.relpath(folder, root).replace(os.sep, "/")
        if folder != str(root) and ".git" in dirs + names:
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(folder, d)))
        for name in sorted(names):
            path = name if base == "." else base + "/" + name
            if name == ".DS_Store" or os.path.islink(os.path.join(folder, name)):
                continue
            if any(SECRET_FILE.search(part) for part in path.split("/")):
                secrets.append(path)
            elif os.path.isfile(os.path.join(folder, name)):
                files.append(path)
    return files, secrets


def content_digest(root, paths):
    """One value for the content of the files in scope. Leaves out secret-bearing files and the model's own files."""
    total, count, unread, secrets = hashlib.sha256(), 0, [], []
    names, hidden = project_files(root)
    for name in sorted(names):
        if not in_paths(name, paths) or OWN_FILE.match(name.rsplit("/", 1)[-1]):
            continue
        body = hashlib.sha256()
        try:
            with open(root / name, "rb") as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    body.update(block)
        except OSError:
            unread.append(name)
            continue
        count += 1
        total.update(name.encode("utf-8", "surrogateescape") + b"\0" + body.digest())
    secrets = [n for n in hidden if in_paths(n, paths)]
    return {"digest": CONTENT_ID + total.hexdigest(), "files": count, "left_out_secret_files": secrets, "unreadable": unread}


NUMBER = dict({w: n for n, w in enumerate("one two three four five six seven eight nine ten eleven twelve thirteen "
                                         "fourteen fifteen sixteen seventeen eighteen nineteen twenty".split(), 1)})
FILE_COUNT = re.compile(r"\b(?:(all|every)\s+(?:of\s+)?(?:the\s+|its\s+)?)?(\d{1,5}|%s)\s+(?:[a-z-]+\s+)?files?\b" % "|".join(NUMBER), re.I)
PATH_WORD = re.compile(r"(?<![\w./@:+-])(?:[\w.@+-]+/)*[\w@+-][\w.@+-]*(?:/|\.[A-Za-z]\w{0,11})(?![\w/])")
PRODUCT = re.compile(r"^(node|next|nuxt|vue|react|express|three|d3|asp)\.", re.I)


def under_project(root, name):
    """'file', 'folder' or None, without following links."""
    if name == ".":
        return "folder"
    if not safe_name(name):
        return None
    path = root
    for part in name.split("/"):
        path = path / part
        if path.is_symlink():
            return None
    return "file" if path.is_file() else "folder" if path.is_dir() else None


def sources_read_problems(root, doc):
    """Compare what the model says was read with the files that exist."""
    problems = []
    for number, item in enumerate(doc["sources_read"], 1):
        def say(why):
            problems.append({"entry": number, "source": source_read_text(item), "why": why})

        if type(item) is dict:
            path = item["path"] if item["path"] == "." else item["path"].rstrip("/")
            kind = under_project(root, path)
            if kind is None:
                say("%s does not exist in the project" % path)
                continue
            if kind == "file":
                if item["read"] != "all" or item.get("count", 1) != 1:
                    say("%s is one file" % path)
                elif any(SECRET_FILE.search(part) for part in path.split("/")):
                    say("%s is secret-bearing and must not be opened; list it under not_read" % path)
                continue
            files, secrets = project_files(root, path)
            if item["read"] == "all":
                if "count" in item and item["count"] != len(files):
                    say("says %d files, %s has %d" % (item["count"], path, len(files)))
                elif not files:
                    say("%s holds no readable files" % path)
                continue
            for name in item["read"]:
                full = name if path == "." else path + "/" + name
                if full in secrets:
                    say("%s is secret-bearing and must not be opened; list it under not_read" % full)
                elif full not in files:
                    say("%s does not exist in the project" % full)
            continue

        if re.match(r"outside the project\b", item.strip(), re.I):
            continue
        text = re.sub(r"\w+://\S+", " ", item)
        words = [w for w in PATH_WORD.findall(text) if w.endswith("/") or is_code(w) or re.search(r"\.(md|txt|rst|adoc)$", w, re.I)]
        folders = sorted({w.rstrip("/") for w in words if w.endswith("/")})
        named = set()
        for word in words:
            name = word.rstrip("/")
            tries = [name] if "/" in name or word.endswith("/") else [f + "/" + name for f in folders] + [name]
            hit = next((t for t in tries if under_project(root, t)), None)
            if hit is None and not (PRODUCT.match(name) and "/" not in name):
                say("%s does not exist in the project" % name)
            if not word.endswith("/") and not (hit is None and PRODUCT.match(name)):
                named.add(hit or name)
        claim = FILE_COUNT.search(text)
        if claim and len(folders) == 1 and under_project(root, folders[0]) == "folder":
            said, have = NUMBER.get(claim.group(2).lower()) or int(claim.group(2)), len(project_files(root, folders[0])[0])
            listed = [n for n in named if "/" not in n or n.startswith(folders[0] + "/")]
            if said > have or (claim.group(1) and said != have):
                say("says %d files, %s has %d" % (said, folders[0], have))
            elif listed and len(listed) != said:
                say("says %d files but names %d" % (said, len(listed)))
    return problems


def source_read_text(item):
    if type(item) is not dict:
        return item
    out = item["path"] + (", all files" if item["read"] == "all" else ": " + ", ".join(item["read"]))
    if item["read"] == "all" and "count" in item:
        out = "%s, all files (%d)" % (item["path"], item["count"])
    return out + (". " + item["note"] if "note" in item else "")


# ---------------------------------------------------------------- commands

def command_digest(args):
    root = repo_root(args.repo)
    if args.model and args.path:
        raise Invalid("Use --model or --path, not both")
    paths = load_model(args.model)[0]["scope_paths"] if args.model else args.path or ["."]
    if not all(p == "." or safe_name(p.rstrip("/")) for p in paths):
        raise Invalid("--path must be relative to the project root")
    missing = [p for p in paths if under_project(root, p if p == "." else p.rstrip("/")) is None]
    if missing:
        raise Invalid("Not in the project: " + ", ".join(missing))
    result = content_digest(root, paths)
    result["note"] = "Use digest as the model's commit only when the project has no version-control identifier."
    return result, int(bool(result["unreadable"]))


def command_inventory(args):
    result = scan(repo_root(args.repo), args.include_tests)

    def count(signals):
        kinds = [s["kind"] for s in signals]
        return {"signals": len(kinds), "by_kind": {k: kinds.count(k) for k in dict.fromkeys(kinds)}}

    total = count(result["signals"])
    if args.kind:
        result["signals"] = [s for s in result["signals"] if s["kind"] in args.kind]
    result["counts"] = {"total": total, "returned": count(result["signals"])}
    result["note"] = ("Signals are text patterns that show where to read. They are not findings, and a kind "
                      "that is absent may still exist in a form the patterns do not know. Classify each "
                      "possible_local_store by hand: an asset or store of its own, part of its component, or neither.")
    return result, 0


def element_kind(key, rows):
    return {"P": "actor", "D": "flow"}.get(key[0]) or rows[key]["type"]


def method_gaps(doc, rows):
    answered = {}
    for item in [{"targets": t["targets"], "categories": [t["category"]]} for t in doc["threats"]] + doc["dismissed"]:
        for key in item["targets"]:
            answered.setdefault(key, set()).update(item["categories"])
            if key[0] == "E":  # an entry point is part of its component
                answered.setdefault(rows[key]["component"], set()).update(item["categories"])
    crossing = [f for f in doc["flows"] if len(flow_zones(f, rows)) == 2]
    required = {f["id"] for f in crossing} | {f[end] for f in crossing for end in ("from", "to")}
    gaps, optional = [], []
    for key in rows:
        if key[0] not in "PKD":
            continue
        left = [c for c in APPLIES[element_kind(key, rows)] if c not in answered.get(key, set())]
        if left:
            (gaps if key in required else optional).append({"element": key, "unanswered": left})
    for entry in doc["entry_points"]:
        if entry["id"] not in answered:
            gaps.append({"element": entry["id"], "unanswered": ["any threat or a dismissal with a reason"]})
    # Outside in: entry points, then flows that cross a boundary, then the elements at each end.
    gaps.sort(key=lambda g: "EDKP".index(g["element"][0]))
    return gaps, optional


def unsupported_low(doc, rows):
    """Low likelihood that rests on a deployment fact nobody has settled."""
    found, unlinked = [], []
    low = {t["id"] for t in doc["threats"] if t["likelihood"] == "low"}
    for entry in doc["entry_points"]:
        unknown = [env for env, value in entry["reach"].items() if value == "unknown"]
        for threat in doc["threats"]:
            if unknown and threat["id"] in low and {entry["id"], entry["component"]} & set(threat["targets"]):
                found.append({"threat": threat["id"], "entry_point": entry["id"], "environments": unknown,
                              "why": "unknown reach is treated as anyone, so low likelihood is unsupported"})
    for row in doc["conditions"]:
        unsettled = []
        for env in [e["name"] for e in doc["environments"]]:
            stances = {c["stance"] for c in row["claims"] if c["environment"] == env}
            if "unknown" in stances or {"met", "not_met"} <= stances or any(
                    all(map(is_practice, c["sources"])) for c in row["claims"] if c["environment"] == env):
                unsettled.append(env)
        if not unsettled or not low:
            continue
        if "targets" not in row:
            unlinked.append({"condition": row["id"], "environments": unsettled,
                             "why": "name the elements it concerns in targets, so low ratings that rest on it can be found"})
            continue
        for key in sorted({t for target in row["targets"] for t in threats_resting_on(target, doc, rows)} & low):
            found.append({"threat": key, "condition": row["id"], "statement": row["statement"], "environments": unsettled,
                          "why": "this deployment fact is not settled, so assume the unsafe case or settle it"})
    return found, unlinked


def threat_line(threat):
    return {"id": threat["id"], "title": threat["title"], "rating": rating(threat), "status": threat["status"],
            "owner": threat["owner"], "review_by": threat["review_by"]}


def by_rating(threats):
    return sorted(threats, key=lambda t: (RATING_ORDER.index(rating(t)), int(t["id"][2:])))


def placeholders(value, where):
    """Template text that nobody filled in. Quoted code is left alone."""
    if isinstance(value, str):
        return [where] if value.startswith("REPLACE") else []
    if type(value) is dict:
        name = value["id"] if isinstance(value.get("id"), str) else where
        return [spot for key, item in value.items() if key != "text"
                for spot in placeholders(item, "%s.%s" % (name, key))]
    if type(value) is list:
        return [spot for item in value for spot in placeholders(item, where)]
    return []


def chosen_day(text):
    today = parse_date(text) if text else datetime.date.today()
    if today is None:
        raise Invalid("--on must be a YYYY-MM-DD date")
    return today


def evidence_counts(doc, places):
    """A block is one cited place of 1 to 10 lines. Overlapping blocks share physical lines."""
    blocks, lines = set(), set()
    for (path, stated, text), (_, line) in places.items():
        size = text.count("\n") + 1
        blocks.add((path, line or stated, size))
        lines |= {(path, (line or stated) + n) for n in range(size)}
    return {"citations": sum(s["type"] in ("code", "config") for _, s in all_sources(doc)),
            "distinct_blocks": len(blocks), "distinct_physical_lines": len(lines)}


def open_obligations(doc, rows):
    """What the design still owes, read from the model alone."""
    return {"open_or_partial_threats": [t["id"] for t in by_rating(doc["threats"]) if t["status"] in ("open", "partial")],
            "planned_controls": [m["id"] for m in doc["mitigations"] if m["state"] == "planned"],
            "elements_with_unanswered_questions": [g["element"] for g in method_gaps(doc, rows)[0]]}


def unresolved_conditions(doc, places=None):
    """Deployment facts nobody has settled. places=None trusts citations, as the printed page does."""
    found = []
    for row in doc["conditions"]:
        for env in [e["name"] for e in doc["environments"]]:
            verdict, why, _ = condition_verdict(row, env, places)
            if verdict == "not_established":
                found.append({"id": row["id"], "environment": env, "why": why})
    return found + [{"id": e["id"], "environment": env, "why": "reach is unknown"}
                    for e in doc["entry_points"] for env, value in e["reach"].items() if value == "unknown"]


def answer_counts(doc):
    """(places where a statement rests on an answer, answers in the interview list), each by basis."""
    sources = [s for _, s in all_sources(doc) if s["type"] in ("owner", "external")]
    asked = [dict(item, type="owner", ref=item["question"]) for item in doc.get("interview", [])]
    counts = []
    for statements in (sources, asked):
        found = [answer_basis(s, doc) for s in statements]
        counts.append({basis: found.count(basis) for basis in BASES})
    return counts


def examine(root, doc, rows, today, max_age):
    """Compare the model with the code. Returns what needs attention and the rest of the report."""
    places = check_evidence(root, doc)
    evidence = {"moved": [], "changed": [], "missing": [], "not_opened": [], "repeated": []}
    used_by = {}
    for owner, source in all_sources(doc):
        if source["type"] in ("code", "config"):
            users = used_by.setdefault(place_key(source), [])
            if owner not in users:
                users.append(owner)
    for key, (state, line) in places.items():
        if state != "ok":
            item = {"path": key[0], "line": key[1], "used_by": used_by[key]}
            if line and state == "moved":
                item["now_at"] = line
            # Repeated text only matters where a control rests on it.
            if state != "repeated" or any(k[0] == "M" for k in used_by[key]):
                evidence[state].append(item)

    overclaimed = []
    for threat in doc["threats"]:
        supported, reasons = supported_status(threat, rows, places)
        if overclaims(threat["status"], supported):
            overclaimed.append({"threat": threat["id"], "stated": threat["status"],
                                "supported": supported, "why": reasons})
    live = [t for t in doc["threats"] if t["status"] in ("open", "partial")]
    gaps, optional = method_gaps(doc, rows)

    covered = {(path, line + n) for (path, _, text), (state, line) in places.items()
               if line for n in range(text.count("\n") + 1)}
    found = scan(root)
    outside = sum(s["kind"] == "entry_point" and not in_paths(s["path"], doc["scope_paths"]) for s in found["signals"])
    found["signals"] = [s for s in found["signals"] if in_paths(s["path"], doc["scope_paths"])]
    unmodelled = [s for s in found["signals"] if s["kind"] == "entry_point" and (s["path"], s["line"]) not in covered]
    other = {}
    for item in found["signals"]:
        if item["kind"] != "entry_point" and (item["path"], item["line"]) not in covered:
            other.setdefault(item["kind"], []).append("%s:%d" % (item["path"], item["line"]))

    old, assumed = [], []
    for owner, source in all_sources(doc):
        if source["type"] in ("owner", "external"):
            age = (today - parse_date(source["date"])).days
            if (age > max_age or age < 0) and not is_practice(source):
                old.append({"used_by": owner, "ref": source["ref"], "date": source["date"]})
    for key, row in rows.items():
        if row.get("sources") and all(s["type"] == "assumption" or is_practice(s) for s in row["sources"]):
            assumed.append(key)
    unknown_facts, unlinked = unsupported_low(doc, rows)
    (occurrences, interview), not_confirmed = answer_counts(doc), []
    asked = [("interview %d" % n, dict(item, type="owner", ref=item["question"])) for n, item in enumerate(doc.get("interview", []), 1)]
    for statements in (all_sources(doc), asked):
        for owner, source in statements:
            if source["type"] not in ("owner", "external"):
                continue
            basis = answer_basis(source, doc)
            if basis != source.get("basis", basis):
                not_confirmed.append({"used_by": owner, "ref": source["ref"], "date": source["date"],
                                      "why": "older than the previous revision; mark it inherited or ask again"})
    tests = {"run_on_record": [], "test_cited_but_no_run_on_record": [], "manual_check_only": [], "run_at_another_version": []}
    for row in doc["mitigations"]:
        kinds = {s["type"] for s in row.get("verification", [])}
        if kinds:
            tests["run_on_record" if "test_run" in kinds else "manual_check_only" if not kinds & {"code", "config"}
                  else "test_cited_but_no_run_on_record"].append(row["id"])
        if any(s["type"] == "test_run" and s["commit"] != doc["commit"] for s in row.get("verification", [])):
            tests["run_at_another_version"].append(row["id"])

    attention = {
        "template_text_left": placeholders(doc, "model"),
        "sources_read_mismatch": sources_read_problems(root, doc),
        "evidence_to_fix": evidence["changed"] + evidence["missing"] + evidence["not_opened"],
        "evidence_moved": evidence["moved"],
        "control_evidence_not_unique": evidence["repeated"],
        "status_not_supported": overclaimed,
        "unmodelled_entry_points": unmodelled,
        "method_gaps": gaps,
        "review_overdue": [threat_line(t) for t in by_rating(doc["threats"]) if parse_date(t["review_by"]) < today],
        "old_answers": old,
        "answers_wrongly_marked_confirmed": not_confirmed,
        "likelihood_not_supported": unknown_facts,
        "conditions_without_targets": unlinked,
        "no_owner": [t["id"] for t in by_rating(live) if t["owner"].strip().lower() in ("unassigned", "unknown", "tbd")],
    }
    attention = {k: v for k, v in attention.items() if v}
    counts = {}
    for threat in doc["threats"]:
        counts[threat["status"]] = counts.get(threat["status"], 0) + 1
    version = "recorded, not compared"
    if doc["commit"].startswith(CONTENT_ID):
        same = content_digest(root, doc["scope_paths"])["digest"] == doc["commit"]
        version = "content is the same as when reviewed" if same else "content changed since the review"
        if not same:
            attention["content_changed_since_review"] = [doc["commit"]]
    return attention, {
        "version": version, "practice_model": is_practice_model(doc),
        "summary": {"threats": len(doc["threats"]), "by_status": counts, "evidence_checked": evidence_counts(doc, places),
                    "source_occurrences": occurrences, "interview_answers": interview, "verification": tests},
        "open_threats": [threat_line(t) for t in by_rating(live)],
        "threats_without_working_mitigation": [t["id"] for t in by_rating(live)
                                               if supported_status(t, rows, places)[0] == "open"],
        "rests_on_assumption_only": assumed,
        "test_files": {"not_scanned": found["test_files_not_scanned"], "note": TEST_NOTE % found["test_files_not_scanned"]},
        "for_information": {"uncited_signals": other, "entry_points_outside_scope": outside, "unanswered_inside_a_zone": optional,
                            "not_opened_secret_files": found["not_opened_secret_files"], "skipped": found["skipped"]},
        "validation": {"open_design_obligations": open_obligations(doc, rows),
                       "unresolved_deployment_conditions": unresolved_conditions(doc, places)},
    }


TEST_NOTE = ("%d test file(s) were not scanned for routes, stores, outside calls or other signals. Lines the model cites "
             "in tests are still checked. Run inventory --include-tests to scan them.")
STATUS_LINE = "- Check status: "


def status_text(attention, today):
    """The one line of the page that depends on a run of the check, not on the model."""
    if attention is None:
        return STATUS_LINE + "not run when this page was printed."
    if not attention:
        return STATUS_LINE + "**ok** on %s." % today
    return STATUS_LINE + "**attention** on %s: %s." % (today, ", ".join(
        "%s (%d)" % (k.replace("_", " "), len(v)) for k, v in attention.items()))


def document_state(name, doc, attention):
    try:
        have = read_input(name).decode("utf-8-sig").splitlines()
    except (Invalid, UnicodeDecodeError):
        return "missing_or_unreadable"
    spots = [n for n, line in enumerate(have) if line.startswith(STATUS_LINE)]
    if not spots:
        return "out_of_date"
    printed, have[spots[-1]] = have[spots[-1]], status_text(None, None)
    form = re.fullmatch(re.escape(STATUS_LINE) + r"(?:not run when this page was printed|\*\*(ok)\*\* on [\d-]{10}|"
                        r"\*\*(attention)\*\* on [\d-]{10}: [\w ,()]+)\.", printed)
    if not form or have != render(doc).splitlines():
        return "out_of_date"
    stated = form.group(1) or form.group(2)
    return "check_status_out_of_date" if stated and stated != ("attention" if attention else "ok") else "in_sync"


def command_check(args):
    root, (doc, rows) = repo_root(args.repo), load_model(args.model)
    attention, report = examine(root, doc, rows, chosen_day(args.on), args.max_age)
    if args.document:
        state = document_state(args.document, doc, attention)
        if state != "in_sync":
            attention["document"] = state
    if args.fail_on_open:
        limit = RATING_ORDER.index(args.fail_on_open)
        found = [t["id"] for t in report["open_threats"] if RATING_ORDER.index(t["rating"]) <= limit]
        if found:
            attention["open_at_or_above_" + args.fail_on_open] = found
    status = "attention" if attention else "ok"
    if not attention:
        unread = [s for s in report["for_information"]["skipped"] if s["why"] != "generated or third-party folder"]
        report["status_note"] = (
            "ok means that the model fits the code this script could read. It does not mean the system is safe: %d open or "
            "partial threats, %d unresolved deployment conditions, %d places not read, %d test files not scanned%s." % (
                len(report["open_threats"]), len(report["validation"]["unresolved_deployment_conditions"]),
                len(unread) + len(report["for_information"]["not_opened_secret_files"]), report["test_files"]["not_scanned"],
                ", and some answers are invented" if report["practice_model"] else ""))
    report["validation"] = dict({"check_status": status, "needs_attention": list(attention)}, **report["validation"])
    return dict({"status": status, "attention": attention}, **report), int(bool(attention))


# ---------------------------------------------------------------- diff

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def diff_path(raw, side):
    raw = raw.rstrip("\r\n")
    if raw.startswith('"'):
        end = raw.rfind('"')
        body = raw[1:end]
        out, i = bytearray(), 0
        simple = {"n": 10, "t": 9, "r": 13, '"': 34, "\\": 92, "a": 7, "b": 8, "f": 12, "v": 11}
        while i < len(body):
            if body[i] == "\\" and re.match(r"[0-7]{3}", body[i + 1:i + 4]):
                out.append(int(body[i + 1:i + 4], 8) & 255)
                i += 4
            elif body[i] == "\\" and i + 1 < len(body):
                out.append(simple.get(body[i + 1], ord(body[i + 1]) & 255))
                i += 2
            else:
                out += body[i].encode("utf-8", "replace")
                i += 1
        raw = out.decode("utf-8", "replace")
    else:
        raw = raw.split("\t", 1)[0]
    if raw == "/dev/null":
        return None
    if side == "none":
        return raw
    # a/ b/ are git defaults; i/ c/ w/ o/ appear with mnemonic prefixes.
    return raw[2:] if re.match(r"[%s]/" % ("aicwo" if side == "old" else "bicwo"), raw) else raw


def parse_diff(raw):
    lines = raw.decode("utf-8", "replace").split("\n")
    files, current, i = [], None, 0

    def start():
        files.append({"old": None, "new": None, "hunks": [], "binary": False, "renamed": False, "seen": False})
        return files[-1]

    while i < len(lines):
        line = lines[i].rstrip("\r")
        if line.startswith("@@@"):
            raise Invalid("Combined merge diffs are not supported. Compare two commits instead.")
        if line.startswith("diff --git "):
            current = start()
            match = re.match(r'diff --git (?:a/(.+) b/\1|"a/(.+)" "b/\2")$', line)
            if match:
                name = match.group(1) or diff_path('"a/' + match.group(2) + '"', "old")
                current["old"] = current["new"] = name
        elif line.startswith("rename from ") or line.startswith("copy from "):
            current["old"], current["renamed"] = diff_path_plain(line.split(" from ", 1)[1]), line.startswith("rename")
        elif line.startswith("rename to ") or line.startswith("copy to "):
            current["new"] = diff_path_plain(line.split(" to ", 1)[1])
        elif line.startswith("deleted file mode") and current:
            current["new"] = None
        elif line.startswith("new file mode") and current:
            current["old"] = None
        elif (line.startswith("Binary files ") or line.startswith("GIT binary patch")) and current:
            current["binary"] = True
        elif line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            if current is None or current["seen"]:
                current = start()
            current["seen"] = True
            current["old"], current["new"] = diff_path(line[4:], "old"), diff_path(lines[i + 1][4:], "new")
            i += 1
        elif HUNK.match(line):
            if current is None or not current["seen"]:
                raise Invalid("Diff line %d: hunk without file names" % (i + 1))
            groups = HUNK.match(line).groups()
            old, new = int(groups[0]), int(groups[2])
            left, right = (int(g) if g is not None else 1 for g in (groups[1], groups[3]))
            hunk = []
            while left > 0 or right > 0:
                i += 1
                if i >= len(lines):
                    raise Invalid("The diff ends in the middle of a hunk; it may be truncated.")
                row = lines[i].rstrip("\r")
                mark, text = (row[0], row[1:]) if row else (" ", "")
                if mark == "\\":
                    continue
                if mark not in " +-":
                    raise Invalid("Diff line %d: unexpected text inside a hunk" % (i + 1))
                hunk.append((mark, old, new, text))
                old, left = (old + 1, left - 1) if mark in " -" else (old, left)
                new, right = (new + 1, right - 1) if mark in " +" else (new, right)
            if left or right:
                raise Invalid("Diff line %d: hunk lengths do not match its header" % (i + 1))
            current["hunks"].append(hunk)
        i += 1
    if not files:
        raise Invalid("No file changes found. The diff is empty or not a unified diff; "
                      "check the command that produced it.")
    return files


def diff_path_plain(raw):
    return diff_path(raw, "none") if raw.startswith('"') else raw


def evidence_after(source, change):
    """How one citation in the old version fares: (state, new line)."""
    if change["new"] is None:
        return "removed", None
    want = [norm(x) for x in source["text"].split("\n")]
    first, last, shift, hit = source["line"], source["line"] + len(want) - 1, 0, False
    removed_text, new_rows, near = [], [], False
    for hunk in change["hunks"]:
        blanks, ended = 0, False
        for mark, old, new, text in hunk:
            if mark == " " and old > last:  # stop looking "below" once the cited block has ended
                blanks = 0 if text.strip() else blanks + 1
                ended |= blanks == 2 or re.match(r"[})\]]+;?\s*$", text) is not None
            if mark == "-":
                removed_text.append(norm(text))
                shift -= old < first
                hit |= first <= old <= last
                near |= last < old <= last + 5 and not ended
            elif mark == "+":
                shift += old <= first
                hit |= first < old <= last
                near |= last < old <= last + 5 and not ended
            if mark in " +":
                new_rows.append((new, norm(text)))
    if not hit and all(x in removed_text for x in want):
        hit = True  # the model's line number was off, but the cited text itself was removed
    if hit:
        texts = [t for _, t in new_rows]
        found = [new_rows[i][0] for i in range(len(texts) - len(want) + 1) if texts[i:i + len(want)] == want
                 and new_rows[i + len(want) - 1][0] - new_rows[i][0] == len(want) - 1]
        return ("moved", found[0]) if len(found) == 1 else ("removed", None)
    return ("nearby" if near else "unchanged"), first + shift


def in_paths(path, prefixes):
    return "." in prefixes or any(path == p.rstrip("/") or path.startswith(p.rstrip("/") + "/") for p in prefixes)


def threats_resting_on(key, doc, rows):
    """Threats that need another look when one model entry changes."""
    keys = {key}
    if key[0] == "Z":
        keys |= {r for r, row in rows.items() if r[0] in "PK" and row["zone"] == key}
        keys |= {b["id"] for b in doc["boundaries"] if key in b["between"]}
    for boundary in doc["boundaries"]:
        if boundary["id"] in keys:
            keys |= {f["id"] for f in doc["flows"] if flow_zones(f, rows) == frozenset(boundary["between"])}
    if key[0] == "K":
        keys |= {e["id"] for e in doc["entry_points"] if e["component"] == key}
    if key[0] in "PK":
        keys |= {f["id"] for f in doc["flows"] if key in (f["from"], f["to"])}
    return [t["id"] for t in doc["threats"] if keys & ({t["id"]} | set(t["targets"] + t["mitigations"] + t["assets"]))]


CHECK_NAME = re.compile(r"auth|login|session|role|perm|admin|token|guard|protect|require|verif|limit|csrf", re.I)


def routes_that_lost_a_check(added, removed):
    """Same route on the old and new line, but a check is only on the old one: a name that looks like one, or any name
    if the new line only drops names."""
    def parts(item):
        quoted = re.search(r"[\"'`]([^\"'`]+)[\"'`]", item["text"])
        rest = re.sub(r"([\"'`])[^\"'`]*\1", " ", item["text"])
        return quoted and quoted.group(1), set(re.findall(r"[A-Za-z_]\w*", rest))

    found = []
    new = [(i, *parts(i)) for i in added if i["kind"] == "entry_point"]
    for old in (r for r in removed if r["kind"] == "entry_point"):
        route, names = parts(old)
        same = [(i, words) for i, other, words in new if route and other == route and i["path"] == old["path"]]
        gone = sorted(n for n in names if same and all(n not in words for _, words in same) and (
            CHECK_NAME.search(n) or all(words < names for _, words in same)))
        if gone:
            found.append({"route": route, "check_only_on_the_old_line": gone, "was": old["text"], "now": same[0][0]["text"],
                          "at": "%s:%d" % (same[0][0]["path"], same[0][0]["line"]),
                          "do": "Find out whether another layer still applies this check. If not, reopen the threats it answered."})
    return found


DECORATOR = re.compile(r"@([\w.]+)")
NOT_A_CHECK = {"property", "staticmethod", "classmethod", "abstractmethod", "override", "Override", "dataclass", "wraps"}


def decorated_functions(change, side):
    """Functions of one file as one side of a diff shows them, each with the lines (decorators) directly above it."""
    skip, path, found = "+" if side == "old" else "-", change[side], []

    def close(block, whole, function):
        if block:
            found.append({"function": function, "whole": whole, "decorators": block, "path": path,
                          "routes": [b["text"] for b in block if "entry_point" in signals_in(b["text"], path)]})

    for hunk in change["hunks"]:
        block, depth, whole = [], 0, bool(hunk) and hunk[0][1 if side == "old" else 2] <= 1  # whole: the diff shows the line before the first decorator
        for mark, old, new, text in hunk:
            if mark == skip:
                continue
            line = norm(text)
            bare = re.sub(r"([\"'`])(?:\\.|(?!\1).)*\1", "", line)
            if depth > 0:  # a decorator that runs over several lines
                block[-1]["text"] += " " + line
                block[-1]["mark"] = mark if mark != " " else block[-1]["mark"]
                depth += sum(map(bare.count, "([{")) - sum(map(bare.count, ")]}"))
                continue
            name = DECORATOR.match(line)
            if name:
                block.append({"name": name.group(1), "text": line, "mark": mark, "line": old if side == "old" else new})
                depth = sum(map(bare.count, "([{")) - sum(map(bare.count, ")]}"))
            elif line and not line.startswith(COMMENT):
                called = re.search(r"\b(?:def|function|fun|func|class)\s+(\w+)|(\w+)\s*[(=]", line)
                close(block, whole, called and (called.group(1) or called.group(2)))
                block, whole = [], True
        close(block, whole, None)  # the diff ends before the function's own line
    return found


def decorators_lost(files):
    """Any decorator taken from a route's function counts, known name or not: only a reader can say what it did."""
    after = [f for change in files if change["new"] and is_code(change["new"]) for f in decorated_functions(change, "new")]
    plain_after = {(change["new"], m.group(1)) for change in files if change["new"] for hunk in change["hunks"]
                   for mark, _, _, text in hunk if mark != "-"
                   for m in [re.search(r"\b(?:def|function|fun|func)\s+(\w+)", text)] if m}
    lost = []
    for change in files:
        if not change["old"] or not is_code(change["old"]) or TEST_PATH.search(change["old"]):
            continue
        for was in decorated_functions(change, "old"):
            if not was["routes"] and was["whole"]:
                continue
            now = [f for f in after if set(f["routes"]) & set(was["routes"])] or [
                f for f in after if f["path"] == change["new"] and f["function"] == was["function"]]
            if was["function"] and not now and (change["new"], was["function"]) not in plain_after:
                continue  # the whole function is gone; the lost route is listed among the removed signals
            kept = [d for f in now for d in f["decorators"]]
            for item in was["decorators"]:
                if item["mark"] != "-" or item["text"] in was["routes"] or item["name"] in NOT_A_CHECK or any(
                        d["text"] == item["text"] for d in kept):
                    continue
                other = [d["text"] for d in kept if d["name"] == item["name"]]
                lost.append({"route": redact(was["routes"][0]) if was["routes"] else "not shown in the diff",
                             "function": was["function"], "check_only_on_the_old_line": [item["name"]], "was": redact(item["text"]),
                             "now": redact(other[0]) if other else "no such decorator", "at": "%s:%d" % (change["old"], item["line"]),
                             "do": "Find out what this decorator did. If it was a check and nothing replaces it, reopen the threats it answered."})
    return lost


def command_change(args):
    doc, rows = load_model(args.model)
    files = parse_diff(read_input(args.diff))
    added, removed, notes, unread = [], [], [], []
    for change in files:
        path = change["new"] or change["old"]
        if change["binary"] or not path:
            unread.append({"path": path or "(name not given)", "why": "binary or unnamed; look at it by hand"})
            continue
        if any(SECRET_FILE.search(part) for part in path.split("/")):
            unread.append({"path": path, "why": "secret-bearing file; ask the owner what changed"})
            continue
        if MANIFEST.search(path):
            notes.append({"path": path, "why": "dependencies changed; check new packages and the assets they can reach"})
        if DEPLOY.search(path):
            notes.append({"path": path, "why": "deployment changed; re-check reach, zones and conditions"})
        if TEST_PATH.search(path) or not is_code(path):
            continue
        for hunk in change["hunks"]:
            for mark, old, new, text in hunk:
                if mark == " ":
                    continue
                for kind in signals_in(text, path):
                    item = {"kind": kind, "path": path if mark == "+" else change["old"],
                            "line": new if mark == "+" else old, "text": redact(norm(text))}
                    (added if mark == "+" else removed).append(item)
    # A line that only moved or was re-indented inside one file is not a new or lost signal.
    for item in list(added):
        twin = next((r for r in removed if (r["kind"], r["text"]) == (item["kind"], item["text"])
                     and any(c["old"] == r["path"] and c["new"] == item["path"] for c in files)), None)
        if twin:
            added.remove(item)
            removed.remove(twin)

    invalid, reread, updates, lost, users = [], [], [], {}, {}
    changes = {c["old"]: c for c in files if c["old"]}
    for owner, source in all_sources(doc):
        if source["type"] in ("code", "config") and source["path"] in changes:
            users.setdefault(place_key(source), (source, []))[1].append(owner)
    for key, (source, owners) in users.items():
        change, owners = changes[source["path"]], sorted(set(owners))
        state, line = evidence_after(source, change)
        revisit = {t for o in owners if o in rows for t in threats_resting_on(o, doc, rows)}
        item = {"at": "%s:%d" % (source["path"], source["line"]), "used_by": owners,
                "revisit_threats": sorted(revisit, key=lambda k: int(k[2:]))}
        if state == "removed":
            invalid.append(item)
            lost[key] = ("changed", None)
            continue
        if state in ("moved", "nearby"):
            reread.append(dict(item, why="moved or re-indented" if state == "moved" else "lines just below it changed"))
        if line != source["line"] or change["new"] != source["path"]:
            updates.append({"from": item["at"], "to": "%s:%d" % (change["new"], line), "used_by": owners})
    places = {place_key(s): lost.get(place_key(s), ("ok", s["line"]))
              for _, s in all_sources(doc) if s["type"] in ("code", "config")}
    downgraded = []
    for threat in doc["threats"]:
        supported, reasons = supported_status(threat, rows, places)
        if overclaims(threat["status"], supported):
            downgraded.append({"threat": threat["id"], "title": threat["title"], "stated": threat["status"],
                               "supported_after_change": supported, "why": reasons})

    touched, outside, beyond = {}, [], []
    for change in files:
        names = [n for n in (change["old"], change["new"]) if n]
        owners = [c["id"] for c in doc["components"] if any(in_paths(n, c["paths"]) for n in names)]
        for key in owners:
            touched.setdefault(key, []).append(names[-1])
        if not owners and names and is_code(names[-1]) and not TEST_PATH.search(names[-1]):
            (outside if in_paths(names[-1], doc["scope_paths"]) else beyond).append(names[-1])
    work = []
    for item in added:
        if item["kind"] == "entry_point":
            keys = [c["id"] for c in doc["components"] if in_paths(item["path"], c["paths"])]
            near = sorted({a["text"] for a in added if a["kind"] == "control" and a["path"] == item["path"]
                           and abs(a["line"] - item["line"]) <= 8})
            work.append({"for": "%s:%d" % (item["path"], item["line"]), "text": item["text"], "component": keys,
                         "checks_seen_next_to_it": near or "none in the added lines; find out whether a wrapper applies one",
                         "do": "Add an entry point (actors, authentication, reach per environment) and answer the six "
                               "STRIDE questions for it. Read the handler and what it calls."})
        elif item["kind"] in ("outbound_call", "data_store"):
            work.append({"for": "%s:%d" % (item["path"], item["line"]), "text": item["text"],
                         "do": "Check whether this is a new flow, component or trust boundary. "
                               "Who chooses the destination, and which assets travel?"})
        elif item["kind"] in ("query_built_from_text", "command_execution", "unsafe_parsing", "file_input"):
            work.append({"for": "%s:%d" % (item["path"], item["line"]), "text": item["text"],
                         "do": "Trace the input back to an entry point and add or revisit a tampering threat."})
        elif item["kind"] == "possible_local_store":
            work.append({"for": "%s:%d" % (item["path"], item["line"]), "text": item["text"],
                         "do": "Classify by hand: a new store or asset, part of its component, or neither. What does it keep, and for how long?"})
        elif item["kind"] == "sensitive_log":
            work.append({"for": "%s:%d" % (item["path"], item["line"]), "text": item["text"],
                         "do": "This may write a secret or code to the log. Check the value, who reads the log, and the disclosure threats."})
        elif item["kind"] == "exposure_setting":
            work.append({"for": "%s:%d" % (item["path"], item["line"]), "text": item["text"],
                         "do": "Re-check reach and zones for the environment this setting belongs to."})
    dropped = [dict(r, do="Explain where this check went. If it is gone, reopen the threats it answered.")
               for r in removed if r["kind"] == "control"]
    for key, (source, owners) in users.items():
        controls = sorted({o for o in owners if o[0] == "M"})
        span = range(source["line"], source["line"] + source["text"].count("\n") + 1)
        if key in lost and controls and not any(d["path"] == source["path"] and d["line"] in span for d in dropped):
            dropped.append({"kind": "cited_control", "path": source["path"], "line": source["line"],
                            "text": redact(norm(source["text"])), "used_by": controls,
                            "do": "The model cites this as a control and the change alters it. Explain what replaced it, or reopen the threats."})
    unguarded = routes_that_lost_a_check(added, removed) + decorators_lost(files)
    edited = sorted({c["new"] or c["old"] for c in files if any(in_paths(n, k["paths"]) for k in doc["components"]
                     for n in (c["old"], c["new"]) if n) and is_code(c["new"] or c["old"])
                     and not TEST_PATH.search(c["new"] or c["old"]) and any(
                         mark != " " and norm(text) and not norm(text).startswith(COMMENT)
                         for hunk in c["hunks"] for mark, _, _, text in hunk)})
    attention = bool(edited or unguarded or work or invalid or reread or downgraded or dropped or notes or outside or unread)
    result = {
        "status": "attention" if attention else "no_model_impact_found",
        "files_changed": len(files),
        "model_work": work, "controls_removed": dropped, "routes_that_lost_a_check": unguarded,
        "evidence_invalidated": invalid, "status_not_supported_after_change": downgraded,
        "evidence_to_reread": reread, "line_updates": updates,
        "components_touched": [{"component": k, "files": sorted(set(v)), "revisit_threats": threats_resting_on(k, doc, rows)}
                               for k, v in sorted(touched.items())],
        "modelled_code_changed": edited, "code_outside_every_component": sorted(set(outside)),
        "outside_the_model_scope": sorted(set(beyond)),
        "deployment_and_dependency_changes": notes, "not_analysed": unread,
        "other_signals_added": [a for a in added if a["kind"] in ("secret_use", "control")],
        "other_signals_removed": [r for r in removed if r["kind"] != "control"],
        "note": "Pattern matches show where to read, and modelled_code_changed lists files to read even if nothing matched. Read every changed hunk; logic changes match no pattern.",
    }
    return result, int(attention)


# ---------------------------------------------------------------- findings and deployment conditions

def review_rows(data):
    """A staged review report: confirmed and suspected findings, and notes on what it leaves out."""
    rows, notes = [], []
    for group, status in (("findings", "confirmed"), ("suspected", "suspected")):
        for row in data.get(group) or []:
            if type(row) is not dict:
                rows.append(row)
                continue
            row = dict(row, status=status, title=row.get("title") or row.get("claim") or "No title given")
            stated = row.get("preconditions") or []
            row["preconditions"] = [next((p[k] for k in ("statement", "text", "note") if filled(p.get(k))), "Stated in a form this script does not know")
                                    if type(p) is dict else p for p in (stated if type(stated) is list else [stated])]
            rows.append(row)
    coverage = data.get("coverage") if type(data.get("coverage")) is dict else {}
    areas = coverage.get("areas") if type(coverage.get("areas")) is list else []
    if data.get("stage") == "before_start":
        notes.append("The review never started. Nothing was reviewed, so an empty list says nothing about the project.")
    elif data.get("decision") == "incomplete" and not rows and areas and not any(
            type(a) is dict and a.get("reviewers") for a in areas):
        notes.append("The review stopped before any area was reviewed, so an empty list says nothing about the project.")
    elif data.get("decision") == "incomplete":
        notes.append("The review was incomplete, so this list may be too.")
    for group, why in (("withheld", "withheld from the shared report; ask its owner for the private record and check them by hand"),
                       ("set_aside_as_existing", "set aside because they predate the reviewed change; they still matter to the model")):
        left = data.get(group) if type(data.get(group)) is list else []
        ids = [str(r.get("id", "?")) for r in left if type(r) is dict]
        if ids:
            notes.append("Not compared: %s, %s." % (", ".join(ids), why))
    return rows, notes


def read_findings(name):
    data = read_json(name)
    if type(data) is dict and "runs" in data:
        return read_sarif(data), []
    rows, notes = data.get("findings") if type(data) is dict else data, []
    if type(rows) is not list:
        raise Invalid("Findings must be a list, an object with a findings list, or SARIF 2.1.0")
    review = type(data) is dict and ("decision" in data or "suspected" in data)
    if review:
        if type(data.get("suspected") or []) is not list:
            raise Invalid("suspected must be a list")
        rows, notes = review_rows(data)
    result, problems, seen = [], [], set()
    for number, row in enumerate(rows, 1):
        if type(row) is not dict or not filled(row.get("id")) or not filled(row.get("title")):
            problems.append("finding %d: id and title are required" % number)
            continue
        if row["id"] in seen:
            problems.append("finding %d: id %s is used twice" % (number, row["id"]))
        seen.add(row["id"])
        cwe, conditions = row.get("cwe") or [], row.get("preconditions") or []
        cwe = [cwe] if isinstance(cwe, str) else cwe
        if type(cwe) is not list or type(conditions) is not list or not all(
                isinstance(x, str) for x in cwe + conditions):
            problems.append("%s: cwe and preconditions must be lists of text" % row["id"])
            continue
        path, line = row.get("path") or row.get("file"), row.get("line")
        extra = {k: row[k] for k in ("status", "severity", "fingerprint") if review and filled(row.get(k))}
        result.append({"id": row["id"], "title": redact(row["title"]), "cwe": cwe, "preconditions": conditions,
                       "path": path if isinstance(path, str) else None, "line": line if type(line) is int else None, **extra})
    if problems:
        raise Invalid(problems)
    return result, notes


def read_sarif(data):
    result = []
    try:
        for run_number, run in enumerate(data["runs"], 1):
            rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
            for number, item in enumerate(run.get("results", []), 1):
                rule = item.get("ruleId") or item.get("rule", {}).get("id") or "rule"
                spot = (item.get("locations") or [{}])[0].get("physicalLocation", {})
                tags = str(item.get("properties", {})) + str(rules.get(rule, {})) + rule
                result.append({"id": "%s#%d.%d" % (rule, run_number, number),
                               "title": redact(str(item.get("message", {}).get("text") or rule)),
                               "cwe": sorted({"CWE-%d" % int(n) for n in re.findall(r"cwe[-_/ ]*(\d{1,5})", tags, re.I)}),
                               "preconditions": [], "path": spot.get("artifactLocation", {}).get("uri"),
                               "line": spot.get("region", {}).get("startLine")})
    except (AttributeError, KeyError, TypeError, IndexError):
        raise Invalid("The SARIF file does not have the expected runs/results structure") from None
    return result


def condition_verdict(row, environment, places):
    """Only a current deployment line settles a condition as not met."""
    claims = [c for c in row["claims"] if c["environment"] == environment]
    stances = {c["stance"] for c in claims}
    refs = sorted({"%s:%d" % (s["path"], s["line"]) if s["type"] in ("code", "config") else s["type"]
                   for c in claims for s in c["sources"]})
    if not claims:
        return "not_established", "no claim for this environment", refs
    if {"met", "not_met"} <= stances:
        return "not_established", "sources disagree", refs
    if "unknown" in stances:
        return "not_established", "recorded as unknown", refs
    files = [s for c in claims for s in cited(c["sources"])]
    if places is not None and any(places[place_key(s)][0] not in ("ok", "repeated") for s in files):
        return "not_established", "a cited line moved or changed; re-read it", refs
    if stances == {"met"}:
        if all(s["type"] == "assumption" or is_practice(s) for c in claims for s in c["sources"]):
            practice = any(is_practice(s) for c in claims for s in c["sources"])
            return "not_established", "rests on %s only" % ("practice answers" if practice else "an assumption"), refs
        return "met", "", refs
    if all(any(s["type"] == "config" for s in c["sources"]) for c in claims):
        return "not_met", "", refs
    return "not_established", "no deployment line shows this; a statement alone cannot rule it out", refs


def command_findings(args):
    root, (doc, rows) = repo_root(args.repo), load_model(args.model)
    if args.environment not in [e["name"] for e in doc["environments"]]:
        raise Invalid("--environment must be one of: " + ", ".join(e["name"] for e in doc["environments"]))
    (findings, notes), places = read_findings(args.findings), check_evidence(root, doc)
    results, attention = [], bool(notes)

    def same_words(text):
        return norm(text).rstrip(".").lower()

    statements = {same_words(c["statement"]): c["id"] for c in doc["conditions"]}
    for finding in findings:
        # An ID must exist. A sentence is matched by its words, or shown as not established.
        stated = [statements.get(same_words(c), c) for c in finding["preconditions"]]
        unknown = [c for c in stated if re.fullmatch(r"[A-Z]-\d+", c) and (c not in rows or c[0] != "C")]
        if unknown:
            raise Invalid("%s: unknown precondition %s; add it under conditions first" % (finding["id"], ", ".join(unknown)))
        linked, candidates, actions = [], [], []
        for threat in by_rating(doc["threats"]):
            known, same_id = threat.get("findings", []), finding["id"] in threat.get("findings", [])
            # Review reports number findings afresh each run, so there an ID alone is not a link.
            if finding.get("fingerprint") in known or same_id and (
                    "status" not in finding or set(finding["cwe"]) & set(threat.get("cwe", []))):
                linked.append(threat["id"])
                continue
            if same_id:
                actions.append("%s lists %s, but for another weakness class. Review reports restart their IDs; "
                               "record the fingerprint instead." % (threat["id"], finding["id"]))
            keys = set(threat["targets"] + threat["mitigations"])
            keys |= {rows[k]["component"] for k in threat["targets"] if k[0] == "E"}
            same_kind = set(finding["cwe"]) & set(threat.get("cwe", []))
            same_place = finding["path"] and any(
                in_paths(finding["path"], rows[k].get("paths", [])) or
                any(s["path"] == finding["path"] for s in cited(rows[k].get("sources", []))) for k in keys)
            if same_kind:
                candidates.append({"threat": threat["id"], "same": ["weakness class"] + ["code area"] * bool(same_place),
                                   "status": threat["status"]})
        candidates.sort(key=lambda c: -len(c["same"]))
        conditions = []
        for key in dict.fromkeys(stated):
            if key not in rows:
                conditions.append({"id": None, "statement": redact(key), "verdict": "not_established",
                                   "why": "not among the model's conditions; add it with a claim for each environment", "sources": []})
                continue
            verdict, why, refs = condition_verdict(rows[key], args.environment, places)
            conditions.append({"id": key, "statement": rows[key]["statement"], "verdict": verdict,
                               "why": why, "sources": refs})
        votes = {c["verdict"] for c in conditions}
        verdict = "not_met" if "not_met" in votes else "met" if votes == {"met"} else "not_established"
        for key in linked:
            status = rows[key]["status"]
            if status in ("mitigated", "accepted", "transferred") and verdict != "not_met":
                actions.append("%s is recorded as %s. If this finding is confirmed, reopen it." % (key, status))
        for item in candidates:
            if item["status"] in ("mitigated", "accepted", "transferred") and "code area" in item["same"]:
                actions.append("%s is recorded as %s for the same weakness and code area. If this is the same scenario "
                               "and it is confirmed, reopen it." % (item["threat"], item["status"]))
        if not linked and candidates:
            actions.append("Read the candidate threats. Link the finding if one describes the same scenario, else add a threat.")
        if finding.get("status") == "suspected":
            actions.append("The review only suspects this. Settle it before changing a threat's status.")
        if not linked and not candidates:
            actions.append("No threat covers this. Add one, or record why it is out of scope.")
        if not conditions:
            actions.append("No preconditions stated, so exposure in %s is not established." % args.environment)
        elif verdict == "not_established":
            actions.append("Settle the open conditions with a deployment line or an owner check.")
        attention |= bool(actions)
        results.append(dict(finding, linked_threats=linked, candidate_threats=candidates, conditions=conditions,
                            preconditions_verdict=verdict, actions=actions))
    if not findings and not notes:
        notes = notes + ["The list has no findings, so nothing was compared."]
    if is_practice_model(doc):
        notes = notes + ["Practice model: some answers were invented, so these verdicts are an exercise."]
    data = {"status": "attention" if attention else "ok", "environment": args.environment, "notes": notes, "findings": results}
    if args.format == "markdown":
        return verdict_sheet(doc, data), int(attention)
    return data, int(attention)


def verdict_sheet(doc, data):
    out = ["# Finding conditions in " + plain(data["environment"]), "",
           "Model reviewed %s at %s. These verdicts cover this environment only." % (doc["reviewed_on"], plain(doc["commit"])),
           "Not met requires a current deployment line. Not established means treat the finding as reachable.", ""]
    out += ["- " + plain(n) for n in data["notes"]] + [""] * bool(data["notes"])
    for item in data["findings"]:
        out += ["## %s: %s" % (plain(item["id"]), plain(item["title"])), "",
                "Verdict: **%s**. Threats: %s. Candidates: %s." % (
                    item["preconditions_verdict"].replace("_", " "), ", ".join(item["linked_threats"]) or "none linked",
                    ", ".join(c["threat"] for c in item["candidate_threats"]) or "none"), ""]
        if item["conditions"]:
            out += table(["Condition", "Statement", "Verdict", "Sources", "Why"],
                         [[c["id"] or "not in the model", c["statement"], c["verdict"].replace("_", " "), "; ".join(c["sources"]), c["why"]]
                          for c in item["conditions"]])
        out += ["- " + plain(a) for a in item["actions"]] + [""] * bool(item["actions"])
    return "\n".join(out).rstrip() + "\n"


def command_compare(args):
    (doc, rows), (old_doc, old_rows) = load_model(args.model), load_model(args.previous)
    added, removed = sorted(set(rows) - set(old_rows)), sorted(set(old_rows) - set(rows))
    changed = {k: sorted(f for f in set(rows[k]) | set(old_rows[k]) if rows[k].get(f) != old_rows[k].get(f))
               for k in sorted(set(rows) & set(old_rows)) if rows[k] != old_rows[k]}
    citations_only = [k for k, names in changed.items() if set(names) <= {"sources", "verification"}]
    retired = {r["id"] for r in doc["retired"]}
    unexplained = [k for k in removed if k not in retired]
    unretired = sorted({r["id"] for r in old_doc["retired"]} - retired)
    revisit = set()
    for key in added + list(changed):
        if set(changed.get(key, ["all"])) - {"sources", "review_by", "owner"}:
            revisit |= set(threats_resting_on(key, doc, rows))
    for key in removed:
        revisit |= set(threats_resting_on(key, old_doc, old_rows)) & set(rows)
    closed = []
    for key, names in changed.items():
        if key[0] == "T" and "status" in names:
            closed.append({"threat": key, "from": old_rows[key]["status"], "to": rows[key]["status"]})
    def rated(threat):
        return {"likelihood": threat["likelihood"], "impact": threat["impact"], "rating": rating(threat), "status": threat["status"]}

    ratings = []
    for key in sorted({k for k in added + removed + list(changed) if k[0] == "T"}, key=lambda k: int(k[2:])):
        old, new = (rated(r[key]) if key in r else None for r in (old_rows, rows))
        ratings.append({"threat": key, "title": (rows.get(key) or old_rows[key])["title"], "old": old, "new": new,
                        "rating_changed": bool(old and new and old["rating"] != new["rating"])})
    problems = {"removed_without_a_retired_entry": unexplained, "retired_entries_dropped": unretired}
    if doc["revisions"][:len(old_doc["revisions"])] != old_doc["revisions"]:
        problems["revision_history_rewritten"] = True
    elif (added or removed or changed) and len(doc["revisions"]) == len(old_doc["revisions"]):
        problems["no_new_revision_entry"] = True
    problems = {k: v for k, v in problems.items() if v}
    result = {"status": "attention" if problems else "ok", "attention": problems, "added": added, "removed": removed,
              "changed_fields": {k: v for k, v in changed.items() if k not in citations_only},
              "citations_only_changed": citations_only, "status_changes": closed, "threat_ratings": ratings,
              "revisit_threats": sorted(revisit, key=lambda k: int(k[2:]))}
    return result, int(bool(problems))


# ---------------------------------------------------------------- readable document

def plain(value):
    text = norm(str(value)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", text)


def table(head, rows):
    if not rows:
        return ["None recorded.", ""]
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + [
        "| " + " | ".join(c if isinstance(c, Code) else plain(c) for c in row) + " |" for row in rows] + [""]


class Code(str):
    """Text that is already safe Markdown."""


BASIS_TEXT = {"confirmed": "confirmed in this review", "inherited": "inherited, not asked again",
              "practice": "invented, not from the owner"}


def show_sources(sources, doc):
    parts = []
    for source in sources:
        if source["type"] in ("code", "config"):
            name = source["path"].replace("`", "'").replace("|", "\\|")
            parts.append("`%s:%d`" % (name, source["line"]))
        elif source["type"] == "assumption":
            parts.append("ASSUMPTION: " + plain(source["ref"]))
        else:
            label = "owner's claim" if source["type"] == "owner" else "external"
            basis = BASIS_TEXT[answer_basis(source, doc)]
            if is_practice(source):
                label = "practice answer"
            parts.append("%s, %s, %s: %s" % (label, source["date"], basis, plain(source["ref"])))
    return Code("; ".join(parts))


def control_state(row):
    kinds = {s["type"] for s in row.get("verification", [])}
    if row["state"] == "verified" and kinds & {"code", "config"} and not kinds - {"code", "config"}:
        return "verified by a written test, no run on record"
    return row["state"]


def show_verification(sources, doc):
    """Keep a test that exists apart from a test that ran."""
    runs = ["test run %s at %s, %s: %s" % (s["date"], plain(s["commit"]), s["result"].upper() if s["result"] == "failed" else s["result"],
                                          plain(s["ref"])) for s in sources if s["type"] == "test_run"]
    tests = cited(sources)
    parts = ["test written: " + show_sources(tests, doc) + ("" if runs else " (no run on record)")] if tests else []
    others = [s for s in sources if s["type"] not in ("code", "config", "test_run")]
    return Code("; ".join(parts + runs + ([show_sources(others, doc)] if others else [])))


def show_threat(threat, rows, doc):
    out = ["### %s: %s" % (threat["id"], plain(threat["title"])), "",
           "**%s** (likelihood %s, impact %s), **%s**. Category: %s%s." % (
               rating(threat).capitalize(), threat["likelihood"], threat["impact"], threat["status"],
               threat["category"].replace("_", " "), "".join(", " + c for c in threat.get("cwe", []))), ""]
    out += ["- Where: " + ", ".join("%s %s" % (k, plain(rows[k]["name"])) for k in threat["targets"]),
            "- Assets: " + ", ".join("%s %s" % (k, plain(rows[k]["name"])) for k in threat["assets"]),
            "- Scenario: " + plain(threat["scenario"])]
    out += ["  %d. %s" % (n, plain(step)) for n, step in enumerate(threat.get("steps", []), 1)]
    out += ["- Rating reason: " + plain(threat["rating_reason"]),
            "- Mitigations: " + (", ".join("%s %s (%s)" % (k, plain(rows[k]["name"]), control_state(rows[k]))
                                           for k in threat["mitigations"]) or "none"),
            "- What remains: " + plain(threat["residual"])]
    if "decision" in threat:
        out.append("- Decision: %s, %s: %s" % (plain(threat["decision"]["by"]), threat["decision"]["date"],
                                               plain(threat["decision"]["reason"])))
    if threat.get("findings"):
        out.append("- Findings: " + ", ".join(map(plain, threat["findings"])))
    out += ["- Owner: %s. Next: %s. Review by %s." % (plain(threat["owner"]), plain(threat["next_step"]).rstrip("."),
                                                      threat["review_by"]),
            "- Sources: " + show_sources(threat["sources"], doc), ""]
    return out


def diagram(doc):
    def label(text):
        return re.sub(r"[^\w .,:/()-]", " ", text).strip() or "unnamed"

    out = ["```mermaid", "flowchart LR"]
    for zone in doc["zones"]:
        out.append('  subgraph %s["%s: %s"]' % (zone["id"].replace("-", ""), zone["id"], label(zone["name"])))
        for actor in doc["actors"]:
            if actor["zone"] == zone["id"]:
                out.append('    %s(["%s: %s"])' % (actor["id"].replace("-", ""), actor["id"], label(actor["name"])))
        for part in doc["components"]:
            if part["zone"] == zone["id"]:
                shape = {"process": '["%s"]', "store": '[("%s")]', "external": '[["%s"]]'}[part["type"]]
                out.append("    " + part["id"].replace("-", "") + shape % ("%s: %s" % (part["id"], label(part["name"]))))
        out.append("  end")
    for flow in doc["flows"]:
        out.append('  %s -->|"%s"| %s' % (flow["from"].replace("-", ""), flow["id"], flow["to"].replace("-", "")))
    return out + ["```", "", "An arrow points from the side that starts the exchange to the side it contacts. The reply "
                  "travels back along the same arrow and has no arrow of its own. Box: process. Cylinder: data store. "
                  "Double-edged box: external system. Rounded box: person or other actor. Frame: one zone.", ""]


def show_validation(doc, rows, status):
    def listed(names):
        return "%d%s" % (len(names), " (%s)" % ", ".join(names) if names else "")

    owed, facts = open_obligations(doc, rows), unresolved_conditions(doc)
    return ["## Validation", "", status,
            "- Open design obligations: open or partial threats %s; planned controls not built %s; elements with unanswered questions %s." % (
                listed(owed["open_or_partial_threats"]), listed(owed["planned_controls"]),
                listed(owed["elements_with_unanswered_questions"])),
            "- Unresolved deployment conditions: %d%s." % (len(facts), " (%s)" % "; ".join(
                "%s in %s: %s" % (f["id"], plain(f["environment"]), f["why"]) for f in facts) if facts else ""), "",
            "The check compares this model with the code. \"ok\" means the two agree, not that the system is secure."]


def render(doc, status=None):
    rows = {row["id"]: row for group in GROUPS for row in doc[group]}
    ordered = by_rating(doc["threats"])
    live = [t for t in ordered if t["status"] in ("open", "partial")]
    out = ["# Threat model: " + plain(doc["project"]), ""]
    if is_practice_model(doc):
        occurrences, interview = answer_counts(doc)
        out += ["> **PRACTICE MODEL.** Some answers were invented for an exercise and no owner gave them. Owners, dates and "
                "decisions may be invented too. Do not use this page to accept a risk or to describe a real system.", ">",
                "> Invented: %d of %d answers in the interview list (`interview_answers`). Statements in this model lean on an "
                "answer in %d places, %d of them on an invented one (`source_occurrences`). One answer can support many "
                "statements, so the second pair is not a number of answers." % (
                    interview["practice"], sum(interview.values()), sum(occurrences.values()), occurrences["practice"]), ""]
    out += [
           "Generated from `threat-model.json`. Edit that file and render again; do not edit this page.", "",
           "Reviewed %s at %s. Method: %s." % (doc["reviewed_on"], plain(doc["commit"]), plain(doc["method"]).rstrip(".")),
           "", "`file:line` marks what the code or configuration shows. \"Owner's claim\" and \"ASSUMPTION\" mark what it "
           "does not show. \"Inherited\" means carried over from an earlier interview, document or model and not asked again. "
           "\"Test written\" means the test exists; only \"test run\" means a result is on record. A mitigated threat is one with working controls on record, not proof of safety.", "",
           "## Open risks", ""]
    out += table(["Threat", "Rating", "Status", "What could happen", "Owner", "Next step", "Review by"],
                 [[t["id"], rating(t), t["status"], t["title"], t["owner"], t["next_step"], t["review_by"]] for t in live])
    out += ["## Scope", "", plain(doc["scope"]), "",
            "Paths in scope: " + ("the whole repository" if "." in doc["scope_paths"]
                                  else ", ".join(map(plain, doc["scope_paths"]))) + ".", ""]
    out += table(["Environment", "Description"], [[e["name"], e["description"]] for e in doc["environments"]])
    out += ["## How the system fits together", ""] + diagram(doc)
    out += table(["Flow", "Name", "From", "To", "Assets", "Protocol", "Crosses a boundary", "Sources"],
                 [[f["id"], f["name"], f["from"], f["to"], ", ".join(f["assets"]), f.get("protocol", ""),
                   "yes" if len(flow_zones(f, rows)) == 2 else "no", show_sources(f["sources"], doc)] for f in doc["flows"]])
    out += ["### Trust boundaries", ""]
    out += table(["Boundary", "Name", "Between", "Enforced by", "Sources"],
                 [[b["id"], b["name"], " and ".join(b["between"]), ", ".join(b["enforcement"]) or "nothing recorded",
                   show_sources(b["sources"], doc)] for b in doc["boundaries"]])
    out += ["### Zones", ""]
    out += table(["Zone", "Name", "Controlled by", "Sources"],
                 [[z["id"], z["name"], z["controlled_by"], show_sources(z["sources"], doc)] for z in doc["zones"]])
    out += ["### Components", ""]
    out += table(["Component", "Name", "Type", "Zone", "Paths", "Sources"],
                 [[c["id"], c["name"], c["type"], c["zone"], ", ".join(c["paths"]), show_sources(c["sources"], doc)]
                  for c in doc["components"]])
    out += ["## What matters", ""]
    out += table(["Asset", "Name", "Sensitivity", "Owner", "Why it matters", "Sources"],
                 [[a["id"], a["name"], a["sensitivity"], a["owner"], a["why"], show_sources(a["sources"], doc)]
                  for a in doc["assets"]])
    out += ["## Who can act", ""]
    out += table(["Actor", "Name", "Trust", "Zone", "Sources"],
                 [[p["id"], p["name"], p["trust"].replace("_", " "), p["zone"], show_sources(p["sources"], doc)]
                  for p in doc["actors"]])
    out += ["## Entry points", ""]
    out += table(["Entry point", "Name", "Component", "Used by", "Authentication", "Reach", "Sources"],
                 [[e["id"], e["name"], e["component"], ", ".join(e["actors"]), e["authentication"],
                   ", ".join("%s: %s" % (k, "unknown, treated as anyone" if v == "unknown" else v)
                             for k, v in e["reach"].items()), show_sources(e["sources"], doc)] for e in doc["entry_points"]])
    out += ["## Threats", ""]
    for threat in ordered:
        out += show_threat(threat, rows, doc)
    out += ["## Mitigations", ""]
    out += table(["Mitigation", "Name", "State", "Owner", "Where", "Verified by", "Limits"],
                 [[m["id"], m["name"], control_state(m), m["owner"], show_sources(m["sources"], doc),
                   show_verification(m.get("verification", []), doc), m.get("limits", "")] for m in doc["mitigations"]])
    out += ["## Considered and dismissed", ""]
    out += table(["Where", "Category", "Reason", "Sources"],
                 [[", ".join(d["targets"]), ", ".join(c.replace("_", " ") for c in d["categories"]), d["reason"],
                   show_sources(d["sources"], doc)] for d in doc["dismissed"]])
    out += ["## Deployment conditions", ""]
    out += table(["Condition", "Statement", "Environment", "Claim", "Sources"],
                 [[c["id"], c["statement"], k["environment"], k["stance"].replace("_", " "), show_sources(k["sources"], doc)]
                  for c in doc["conditions"] for k in c["claims"]])
    if doc.get("interview"):
        out += ["## Interview", ""]
        out += table(["Question", "Answer", "Date", "Basis"],
                     [[i["question"], i["answer"], i["date"], BASIS_TEXT[answer_basis(i, doc)]] for i in doc["interview"]])
    out += ["## Limits of this model", "", "Read:", ""] + ["- " + plain(source_read_text(s)) for s in doc["sources_read"]] + ["", "Not read:", ""]
    out += table(["What", "Why", "What it could change"],
                 [[n["what"], n["why"], n["consequence"]] for n in doc["not_read"]])
    out += ["Not found in the sources read:", ""]
    out += table(["Looked for", "Searched"], [[n["looked_for"], n["searched"]] for n in doc["not_found"]])
    out += ["Sources that disagree:", ""]
    out += table(["Question", "Positions", "Treated as", "Who can settle it"],
                 [["%s: %s" % (x["id"], x["question"]), Code(" / ".join(
                     "%s (%s)" % (plain(p["claim"]), show_sources(p["sources"], doc)) for p in x["positions"])),
                   x["treated_as"], x["owner"]] for x in doc["disagreements"]])
    out += ["## History", ""]
    out += table(["Date", "Commit", "Change"], [[r["date"], r["commit"], r["summary"]] for r in doc["revisions"]])
    if doc["retired"]:
        out += ["Retired IDs:", ""]
        out += table(["ID", "Date", "Reason"], [[r["id"], r["date"], r["reason"]] for r in doc["retired"]])
    out += show_validation(doc, rows, status or status_text(None, None))
    return "\n".join(out).rstrip() + "\n"


def command_refresh(args):
    """Only citations whose exact text now sits in one other place are renumbered."""
    root, (doc, _) = repo_root(args.repo), load_model(args.model)
    places, moved, broken = check_evidence(root, doc), set(), set()
    for _, source in all_sources(doc):
        if source["type"] in ("code", "config"):
            state, line = places.get(place_key(source), ("ok", None))
            name = "%s:%d" % (source["path"], source["line"])
            if state == "moved":
                moved.add(name)
                source["line"] = line
            elif state in ("changed", "missing", "not_opened"):
                broken.add(name)
    sys.stderr.write("%d citation(s) renumbered, %d still broken%s\n" % (
        len(moved), len(broken), ": " + ", ".join(sorted(broken)) if broken else ""))
    return doc, int(bool(broken))


def command_render(args):
    doc, rows = load_model(args.model)
    if not args.repo:
        if args.on:
            raise Invalid("--on needs --project")
        return render(doc), 0
    today = chosen_day(args.on)
    return render(doc, status_text(examine(repo_root(args.repo), doc, rows, today, MAX_AGE)[0], today)), 0


# ---------------------------------------------------------------- command line

def repo_root(name):
    root = Path(name).resolve()
    if not root.is_dir():
        raise Invalid("--project is not a folder: " + str(name))
    return root


def refuse(problems):
    """Never on standard output: it may be redirected onto a page or model that should survive."""
    sys.stderr.write(json.dumps({"status": "invalid", "problems": problems}, indent=2) + "\n")
    return 2


def save(name, text, inputs):
    """Write beside the target, then swap it in, so a failure never touches the file that is there."""
    target = Path(name)
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise Invalid("--out must be a regular file, not a link or folder: " + name)
    if any(i and i != "-" and os.path.exists(i) and target.exists() and os.path.samefile(i, name) for i in inputs):
        raise Invalid("--out must not be a file this command reads: " + name)
    draft = target.with_name(".%s.%d.tmp" % (target.name, os.getpid()))
    try:
        data = text.encode("utf-8")
        with open(draft, "xb") as stream:
            stream.write(data)
        if target.exists():
            os.chmod(draft, stat.S_IMODE(target.stat().st_mode))
        os.replace(draft, target)
    except FileExistsError:
        raise Invalid("A temporary file is in the way: %s" % draft) from None
    except (OSError, UnicodeEncodeError) as error:
        if draft.exists():
            draft.unlink()
        raise Invalid("Cannot write %s: %s" % (name, getattr(error, "strerror", None) or error)) from None


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False,
        epilog="Exit codes: 0 nothing needs attention, 1 something does (see the output), 2 invalid input or usage "
               "(explained on standard error, nothing on standard output, and --out left untouched).")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name, function, text, model=True):
        sub = commands.add_parser(name, help=text, description=text, allow_abbrev=False)
        sub.set_defaults(run=function)
        if model:
            sub.add_argument("--model", required=True, help="path to threat-model.json; it may be outside the project")
        return sub

    def can_save(sub):
        sub.add_argument("--out", metavar="FILE", help="save the result here instead of printing it. An existing file is "
                         "replaced only if the command succeeds (exit 0 or 1)")

    sub = add("inventory", command_inventory, "List places in a repository worth reading before modelling.", False)
    sub.add_argument("--project", "--repo", dest="repo", required=True, metavar="FOLDER", help="root of the project being modelled")
    sub.add_argument("--kind", action="append", choices=sorted(KINDS),
                     help="show only this kind of signal, repeatable; counts show the total and what is returned")
    sub.add_argument("--include-tests", action="store_true", help="also scan test folders")
    sub = add("digest", command_digest, "Print a content digest to use as the version when there is no commit.", False)
    sub.add_argument("--project", "--repo", dest="repo", required=True, metavar="FOLDER", help="root of the project being modelled")
    sub.add_argument("--path", action="append", help="limit to this file or folder, repeatable")
    sub.add_argument("--model", help="take the paths from this model's scope_paths instead")
    sub = add("check", command_check, "Validate the model and compare it with the code.")
    sub.add_argument("--project", "--repo", dest="repo", required=True, metavar="FOLDER", help="root of the project being modelled")
    sub.add_argument("--document", help="THREAT-MODEL.md, to confirm it matches the model")
    sub.add_argument("--on", help="date to judge review dates against, YYYY-MM-DD (default today)")
    sub.add_argument("--max-age", type=int, default=MAX_AGE, help="days before an owner answer is old (default %d)" % MAX_AGE)
    sub.add_argument("--fail-on-open", choices=RATING_ORDER, help="also exit 1 for open threats at or above this rating")
    sub = add("render", command_render, "Print the readable THREAT-MODEL.md.")
    sub.add_argument("--project", "--repo", dest="repo", metavar="FOLDER", help="also check the model and print the result at the end of the page")
    sub.add_argument("--on", help="date for that check, YYYY-MM-DD (default today)")
    can_save(sub)
    sub = add("refresh", command_refresh, "Print the model with line numbers updated for cited text that only moved.")
    sub.add_argument("--project", "--repo", dest="repo", required=True, metavar="FOLDER", help="root of the project being modelled")
    can_save(sub)
    sub = add("change", command_change, "Say what a unified diff adds to or invalidates in the model.")
    sub.add_argument("--diff", required=True, help="unified diff file, or - for standard input")
    sub = add("findings", command_findings, "Match findings to threats and judge their conditions in one environment.")
    sub.add_argument("--findings", required=True, help="findings JSON, SARIF 2.1.0, or a report.json in the agenttask-security-review/1 format")
    sub.add_argument("--project", "--repo", dest="repo", required=True, metavar="FOLDER", help="root of the project being modelled")
    sub.add_argument("--environment", required=True, help="one environment named in the model")
    sub.add_argument("--format", choices=("json", "markdown"), default="json", help="markdown prints the verdict sheet")
    can_save(sub)
    sub = add("compare", command_compare, "Compare two versions of the model.")
    sub.add_argument("--previous", required=True, help="earlier threat-model.json")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    try:
        result, code = args.run(args)
        text = result if isinstance(result, str) else json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if getattr(args, "out", None):
            save(args.out, text, [getattr(args, name, None) for name in ("model", "findings")])
            text = "Saved %s\n" % args.out
    except Invalid as error:
        return refuse(error.problems)
    except RecursionError:
        return refuse(["The input is nested too deeply."])
    sys.stdout.write(text)
    return code


if __name__ == "__main__":
    sys.exit(main())
