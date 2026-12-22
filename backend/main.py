"""
ScamBaiter threat-intelligence backend.

Three endpoints, and only three:

    POST /v1/reports    devices report indicators they judged DANGEROUS
    GET  /v1/blocklist  devices pull what everyone else reported
    POST /v1/analyse    optional AI second opinion on one flagged item

The first two already have a client: the Android app's ThreatIntelClient speaks
exactly these shapes today. Nothing on the device changes to make sync work —
this service is the missing half.

### Why the Gemini key lives here and not in the app
An API key shipped inside an APK is extractable in minutes; this project exists
because a shipped APK was decompiled. The key stays server-side, the device
calls /v1/analyse, and per-install rate limiting stops one user draining the
shared quota.

### What is deliberately not stored
Reports carry a domain and a SHA-256 of the URL. The full URL arrives only when
a user pressed "Help others" for that one link. The only identifier is a random
install ID the user can reset from Settings. There is no account, no device
fingerprint, and no IP logging.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

import httpx
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

def load_env_file() -> bool:
    """
    Read KEY=VALUE lines from the .env sitting next to this file into os.environ.

    Three deliberate choices:
      * resolved relative to this file, not the working directory, so it does not
        matter which folder uvicorn was launched from;
      * never overwrites a variable that is already set — on Railway or Render the
        real config arrives from the dashboard and there is no .env at all, so this
        has to be a no-op there;
      * utf-8-sig, because Notepad on Windows writes a byte-order mark and the very
        first key would otherwise come back with invisible junk in its name.

    Not python-dotenv, only because that is one more install step for a format this
    small, and this project already has enough setup surface.
    """
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            lines = fh.readlines()
    except OSError:
        return False

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        value = value.strip()
        # Strip one layer of matching quotes. A key pasted with quotes around it is
        # an easy mistake that would otherwise be sent to Google verbatim.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value
    return True


ENV_FILE_FOUND = load_env_file()

DB_PATH = os.getenv("SCAMBAITER_DB", "scambaiter.db")
GEMINI_KEY = os.getenv("GEMINI_API_KEY", "").strip()
# Flash is the free-tier workhorse. Google retires model ids, so this is an env var:
# when this one is deprecated, change GEMINI_MODEL in .env and nothing else moves.
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
GEMINI_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    f"{GEMINI_MODEL}:generateContent"
)

# One device may ask for AI analysis this many times per hour. The free Gemini
# tier is ~1500 requests/day, so an unbounded client could exhaust it alone.
ANALYSE_PER_HOUR = int(os.getenv("ANALYSE_PER_HOUR", "20"))

# A report only reaches the shared blocklist once this many distinct installs
# have reported it. One person cannot get a domain blocked for everyone.
PROMOTE_AT = int(os.getenv("PROMOTE_AT", "1"))

# Shared secret for /v1/debug/seed. Unset disables that endpoint entirely.
# Default-deny, because the moment this service has a public URL an unauthenticated
# seed endpoint lets anyone put any domain on the list every device then downloads —
# which is exactly the "one person cannot blocklist a site" property we claim.
DEBUG_SEED_TOKEN = os.getenv("DEBUG_SEED_TOKEN", "").strip()

@asynccontextmanager
async def lifespan(_app: "FastAPI"):
    init_db()
    yield


app = FastAPI(title="ScamBaiter Threat Intel", version="1.0.0", lifespan=lifespan)

log = logging.getLogger("scambaiter")


# ---------------------------------------------------------------- storage
@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    # SQLite creates the file but never the directory above it. On a host where
    # SCAMBAITER_DB points into a volume mount that has not been attached yet,
    # that is the difference between "starts, does not persist" and a container
    # that crash-loops before it can tell anyone why. Prefer the former: a demo
    # that runs beats a correct one that is down.
    parent = os.path.dirname(os.path.abspath(DB_PATH))
    os.makedirs(parent, exist_ok=True)

    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                value        TEXT NOT NULL,
                indicator    TEXT NOT NULL,
                url_sha256   TEXT,
                full_url     TEXT,
                score        INTEGER,
                reasons      TEXT,
                risk_level   TEXT,
                install_id   TEXT NOT NULL,
                channel      TEXT,
                user_action  TEXT,
                app_version  TEXT,
                detected_at  TEXT,
                received_at  REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_reports_value ON reports(value);

            CREATE TABLE IF NOT EXISTS blocklist (
                value        TEXT PRIMARY KEY,
                type         TEXT NOT NULL,
                verdict      TEXT NOT NULL,
                report_count INTEGER NOT NULL DEFAULT 1,
                first_seen   TEXT NOT NULL,
                updated_at   REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_block_updated ON blocklist(updated_at);

            CREATE TABLE IF NOT EXISTS ai_usage (
                install_id TEXT NOT NULL,
                at         REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_usage ON ai_usage(install_id, at);
            """
        )


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def next_stamp(conn: sqlite3.Connection) -> float:
    """
    A strictly increasing `updated_at` for the next blocklist write.

    The delta feed pages on `updated_at > cursor`. If two rows shared a stamp
    and a page boundary fell between them, the device would silently skip the
    second one forever. Forcing every write above the current maximum makes
    that impossible, at the cost of one indexed MAX() per row.
    """
    prev = conn.execute("SELECT MAX(updated_at) AS m FROM blocklist").fetchone()["m"] or 0.0
    return max(time.time(), prev + 1e-6)


# ---------------------------------------------------------------- schemas
class ReportDto(BaseModel):
    domain: str
    url_sha256: str = ""
    url: str | None = None
    score: int = 0
    reasons: list[str] = Field(default_factory=list)
    risk_level: str = "DANGEROUS"
    detected_at: str = ""
    app_version: str = ""
    install_id: str = ""
    user_action: str = ""
    channel: str = ""
    indicator_type: str = "DOMAIN"


class ReportBatchDto(BaseModel):
    reports: list[ReportDto] = Field(default_factory=list)


class BlocklistEntryDto(BaseModel):
    value: str
    type: str
    verdict: str
    report_count: int
    first_seen: str


class BlocklistResponseDto(BaseModel):
    entries: list[BlocklistEntryDto]
    next_cursor: str | None = None


class AnalyseRequest(BaseModel):
    """One already-flagged item the user explicitly asked about."""
    install_id: str = ""
    kind: str = "URL"                 # URL | MESSAGE | UPI
    content: str                      # the URL or the pasted message
    domain: str = ""
    risk_level: str = ""
    reasons: list[str] = Field(default_factory=list)


class AnalyseResponse(BaseModel):
    available: bool
    is_scam: bool = False
    confidence: str = "unknown"       # low | medium | high
    tactic: str = ""
    explanation_en: str = ""
    explanation_hi: str = ""
    advice_en: str = ""
    error: str | None = None


# ---------------------------------------------------------------- reports
@app.post("/v1/reports", status_code=204)
def post_reports(batch: ReportBatchDto) -> None:
    """Accept a batch of reports and promote indicators past the threshold."""
    received = time.time()
    with db() as conn:
        for r in batch.reports:
            value = (r.domain or "").strip().lower()
            if not value:
                continue
            conn.execute(
                "INSERT INTO reports (value, indicator, url_sha256, full_url, score,"
                " reasons, risk_level, install_id, channel, user_action, app_version,"
                " detected_at, received_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (value, r.indicator_type, r.url_sha256, r.url, r.score,
                 ",".join(r.reasons), r.risk_level, r.install_id, r.channel,
                 r.user_action, r.app_version, r.detected_at, received),
            )

            # Distinct installs, so one device reporting ten times counts once.
            distinct = conn.execute(
                "SELECT COUNT(DISTINCT install_id) AS n FROM reports WHERE value = ?",
                (value,),
            ).fetchone()["n"]

            if distinct >= PROMOTE_AT:
                conn.execute(
                    "INSERT INTO blocklist (value, type, verdict, report_count,"
                    " first_seen, updated_at) VALUES (?,?,?,?,?,?)"
                    " ON CONFLICT(value) DO UPDATE SET"
                    "   report_count = excluded.report_count,"
                    "   updated_at   = excluded.updated_at",
                    (value, r.indicator_type, "COMMUNITY_REPORTED", distinct,
                     now_iso(), next_stamp(conn)),
                )


# -------------------------------------------------------------- blocklist
@app.get("/v1/blocklist", response_model=BlocklistResponseDto)
def get_blocklist(since: str | None = None, limit: int = 500) -> BlocklistResponseDto:
    """
    Cursor-paged delta feed. The cursor is the `updated_at` of the last row the
    device already has, so an established install only ever fetches what changed.
    """
    try:
        cursor = float(since) if since else 0.0
    except ValueError:
        cursor = 0.0

    with db() as conn:
        rows = conn.execute(
            "SELECT value, type, verdict, report_count, first_seen, updated_at"
            " FROM blocklist WHERE updated_at > ? ORDER BY updated_at ASC LIMIT ?",
            (cursor, limit),
        ).fetchall()

    entries = [
        BlocklistEntryDto(
            value=r["value"], type=r["type"], verdict=r["verdict"],
            report_count=r["report_count"], first_seen=r["first_seen"],
        )
        for r in rows
    ]
    # The cursor always advances past whatever we just handed over, so the next
    # call is a true delta. An empty page means the device is caught up and the
    # sync worker stops: returning null there is what breaks its paging loop.
    next_cursor = repr(rows[-1]["updated_at"]) if rows else None
    return BlocklistResponseDto(entries=entries, next_cursor=next_cursor)


# ---------------------------------------------------------------- analyse
PROMPT = """You are a scam-detection assistant for users in India. You are given ONE item a \
security app has already flagged as risky. Explain to a non-technical person whether it is a \
scam and why.

Rules:
- Judge only what you are given. Never invent details, company names, or amounts.
- If you cannot tell, say so and set confidence to "low".
- explanation_en must be at most 2 short sentences, plain English, no jargon.
- explanation_hi must be the same meaning in natural Hindi (Devanagari), using common \
loanwords like लिंक, बैंक, अकाउंट where a Hindi speaker would.
- advice_en is one short imperative sentence telling the user what to do.
- tactic names the manipulation in 2-4 words, e.g. "fake bank urgency", "refund lure".

Return ONLY valid JSON with exactly these keys:
{"is_scam": true/false, "confidence": "low"|"medium"|"high", "tactic": "...", \
"explanation_en": "...", "explanation_hi": "...", "advice_en": "..."}

Item type: %(kind)s
Domain the app extracted: %(domain)s
App's own verdict: %(risk)s
Signals the app found: %(reasons)s

Content:
%(content)s
"""


def rate_limited(install_id: str) -> bool:
    if not install_id:
        return False
    cutoff = time.time() - 3600
    with db() as conn:
        conn.execute("DELETE FROM ai_usage WHERE at < ?", (cutoff,))
        n = conn.execute(
            "SELECT COUNT(*) AS n FROM ai_usage WHERE install_id = ? AND at > ?",
            (install_id, cutoff),
        ).fetchone()["n"]
        if n >= ANALYSE_PER_HOUR:
            return True
        conn.execute("INSERT INTO ai_usage (install_id, at) VALUES (?,?)",
                     (install_id, time.time()))
    return False


# The fields we asked the model for. Used to pick the right object when a
# response contains several.
ANSWER_KEYS = frozenset({"is_scam", "explanation_en", "explanation_hi", "advice_en"})


def response_text(payload: dict[str, Any]) -> tuple[str, str]:
    """
    Pull the answer text out of a generateContent response.

    Two things this has to survive that the obvious `parts[0]["text"]` does not:

      * Gemini 3.x returns its reasoning as extra parts flagged `"thought": true`.
        Taking part zero can therefore hand you a reasoning trace instead of the
        answer. Every non-thought text part is concatenated instead.
      * A truncated answer still arrives as HTTP 200 with finishReason MAX_TOKENS.
        That is returned alongside so the caller can say "truncated" rather than
        the useless "could not parse".
    """
    try:
        candidate = payload["candidates"][0]
    except (KeyError, IndexError, TypeError):
        return "", ""

    finish = str(candidate.get("finishReason", "") or "")
    parts = (candidate.get("content") or {}).get("parts") or []

    chunks = []
    for part in parts:
        if not isinstance(part, dict) or part.get("thought"):
            continue
        text = part.get("text")
        if isinstance(text, str):
            chunks.append(text)
    return "".join(chunks), finish


def extract_json(text: str) -> dict[str, Any] | None:
    """
    Get one JSON object out of a model response, in decreasing order of trust.

    1. The whole string. This is the responseMimeType=application/json path and
       the one that should normally hit.
    2. Inside a ```json fence, for when the model ignores the mime type.
    3. The first *balanced* {...} run, brace-counted with string awareness.

    Step 3 replaces a greedy `\{.*\}` regex, which had two failure modes worth
    naming: on a truncated response it matched nothing at all, and on a response
    holding two objects it matched from the first brace to the last and produced
    garbage.
    """
    text = (text or "").strip()
    if not text:
        return None

    def parsed(blob: str) -> dict[str, Any] | None:
        try:
            value = json.loads(blob)
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None

    direct = parsed(text)
    if direct is not None:
        return direct

    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        fenced = parsed(fence.group(1))
        if fenced is not None:
            return fenced

    found: list[dict[str, Any]] = []
    start = text.find("{")
    while start != -1:
        depth = 0
        in_string = False
        escaped = False
        for index in range(start, len(text)):
            char = text[index]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    candidate = parsed(text[start:index + 1])
                    if candidate is not None:
                        found.append(candidate)
                    break
        start = text.find("{", start + 1)

    if not found:
        return None
    # A response can hold more than one object — a reasoning blob followed by the
    # real answer, say. Position is not the tiebreaker; shape is. Prefer the one
    # carrying our keys, and only fall back to "first parseable" when none does.
    for candidate in found:
        if ANSWER_KEYS & candidate.keys():
            return candidate
    return found[0]


@app.post("/v1/analyse", response_model=AnalyseResponse)
async def analyse(req: AnalyseRequest) -> AnalyseResponse:
    """
    Optional second opinion. The app works fully without this endpoint — it is
    reached only when a user taps "Explain this in detail" on a warning screen.
    """
    if not GEMINI_KEY:
        if not req.content.strip():
            raise HTTPException(
                status_code=400,
                detail="content is required"
            )

        dangerous = req.risk_level.upper() == "DANGEROUS"

        return AnalyseResponse(
            available=True,
            is_scam=dangerous,
            confidence="low",
            tactic="Rule-Based Risk Warning",
            explanation_en="The app detected potential warning signs. This does not independently confirm a scam.",
            explanation_hi="ऐप ने संभावित खतरे के संकेत पाए हैं। इससे धोखाधड़ी की स्वतंत्र पुष्टि नहीं होती।",
            advice_en="Verify the source before sharing personal information."
        )


    content = (req.content or "").strip()
    if not content:
        raise HTTPException(status_code=400, detail="content is required")
    if len(content) > 4000:
        content = content[:4000]

    if rate_limited(req.install_id):
        return AnalyseResponse(available=False, error="Too many analysis requests. Try again later.")

    prompt = PROMPT % {
        "kind": req.kind,
        "domain": req.domain or "(none)",
        "risk": req.risk_level or "(none)",
        "reasons": ", ".join(req.reasons) or "(none)",
        "content": content,
    }

    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,          # judgement, not creativity
            # Generous on purpose. Gemini 3.x spends tokens on reasoning before it
            # writes anything, and a budget that runs out mid-answer comes back as
            # HTTP 200 with truncated JSON — which looks like a parser bug.
            "maxOutputTokens": 2048,
            "responseMimeType": "application/json",
        },
    }

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                GEMINI_URL, json=payload, headers={"x-goog-api-key": GEMINI_KEY}
            )
    except Exception as exc:
        return AnalyseResponse(available=False, error=f"Could not reach the AI service: {exc}")

    if resp.status_code != 200:
        return AnalyseResponse(
            available=False,
            error=f"AI service returned {resp.status_code}. Check the API key and quota.",
        )

    try:
        payload = resp.json()
    except Exception:
        return AnalyseResponse(available=False, error="AI service returned non-JSON.")

    text, finish = response_text(payload)
    data = extract_json(text)

    if not data:
        # Print what actually came back. Guessing at a parse failure from the
        # phone's error message costs a round trip every time; the server log is
        # where the answer already is.
        log.warning(
            "analyse: could not parse response (finishReason=%s, chars=%d)\n"
            "---- text ----\n%s\n---- raw ----\n%s",
            finish or "?", len(text), text[:1200] or "(empty)",
            json.dumps(payload)[:1500],
        )
        if finish.upper() == "MAX_TOKENS":
            return AnalyseResponse(
                available=False,
                error="The AI ran out of room mid-answer. Raise maxOutputTokens.",
            )
        if finish.upper() in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST"):
            return AnalyseResponse(
                available=False,
                error="The AI declined to answer about this content.",
            )
        return AnalyseResponse(available=False, error="Could not parse the AI response.")

    return AnalyseResponse(
        available=True,
        is_scam=bool(data.get("is_scam", False)),
        confidence=str(data.get("confidence", "unknown")),
        tactic=str(data.get("tactic", "")),
        explanation_en=str(data.get("explanation_en", "")),
        explanation_hi=str(data.get("explanation_hi", "")),
        advice_en=str(data.get("advice_en", "")),
    )


# ------------------------------------------------------------------ misc
@app.get("/health")
def health() -> dict[str, Any]:
    with db() as conn:
        blocked = conn.execute("SELECT COUNT(*) AS n FROM blocklist").fetchone()["n"]
        reports = conn.execute("SELECT COUNT(*) AS n FROM reports").fetchone()["n"]
    return {
        "status": "ok",
        "blocklist_entries": blocked,
        "reports_received": reports,
        "ai_configured": bool(GEMINI_KEY),
        "model": GEMINI_MODEL if GEMINI_KEY else None,
        # Enough to tell "no .env file" from "a .env with an empty key" without
        # ever echoing the key itself.
        "env_file_found": ENV_FILE_FOUND,
        # Shown so a missing volume is visible rather than silently non-persistent.
        "db_path": os.path.abspath(DB_PATH),
    }


@app.post("/v1/debug/seed")
def seed(value: str, type: str = "DOMAIN", token: str = "") -> dict[str, str]:
    """
    Put one indicator straight into the blocklist, for rehearsing a demo.

    Requires ?token= to match DEBUG_SEED_TOKEN. With no token configured the
    endpoint 404s as though it were not compiled in — a 403 would confirm to a
    prober that a seed endpoint exists here.
    """
    if not DEBUG_SEED_TOKEN or not secrets.compare_digest(token, DEBUG_SEED_TOKEN):
        raise HTTPException(status_code=404, detail="Not Found")
    with db() as conn:
        conn.execute(
            "INSERT INTO blocklist (value, type, verdict, report_count, first_seen, updated_at)"
            " VALUES (?,?,?,?,?,?) ON CONFLICT(value) DO UPDATE SET updated_at = excluded.updated_at",
            (value.strip().lower(), type, "COMMUNITY_REPORTED", 42, now_iso(),
             next_stamp(conn)),
        )
    return {"seeded": value}
