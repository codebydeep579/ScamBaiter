"""
Backend tests. No server process, no network — FastAPI's TestClient calls the
app in-process against a throwaway SQLite file.

    pip install -r requirements-dev.txt
    python -m pytest -q

`python -m pytest`, not bare `pytest` — the bare name can resolve to a pytest
outside the virtualenv, which imports from the wrong site-packages.

What these actually guard:
  * the JSON field names match what the Android app's Retrofit DTOs expect —
    a rename here breaks sync silently on the device, which is the worst kind
    of break to find at a demo;
  * promotion counts DISTINCT installs, so one phone cannot blocklist a domain
    for everyone by reporting it repeatedly;
  * the delta cursor never skips a row and never loops forever.
"""
import importlib
import os
import tempfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(monkeypatch):
    db = os.path.join(tempfile.mkdtemp(), "t.db")
    monkeypatch.setenv("SCAMBAITER_DB", db)
    monkeypatch.setenv("PROMOTE_AT", "2")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("DEBUG_SEED_TOKEN", "test-token")
    import main
    importlib.reload(main)
    with TestClient(main.app) as c:
        yield c


def report(domain, install_id):
    return {"reports": [{
        "domain": domain,
        "url_sha256": "h" * 8,
        "score": 99,
        "reasons": ["BRAND_SPOOF"],
        "risk_level": "DANGEROUS",
        "detected_at": "2026-08-22T10:00:00Z",
        "app_version": "1.1.0",
        "install_id": install_id,
        "user_action": "BLOCKED",
        "channel": "LINK_INTERCEPT",
        "indicator_type": "DOMAIN",
    }]}


def test_health_reports_ai_off_without_a_key(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["ai_configured"] is False


def test_blocklist_starts_empty(client):
    body = client.get("/v1/blocklist").json()
    assert body["entries"] == []
    assert body["next_cursor"] is None


def test_one_install_cannot_promote_alone(client):
    # Same device, three reports. PROMOTE_AT is 2 DISTINCT installs.
    for _ in range(3):
        assert client.post("/v1/reports", json=report("evil.ru", "dev-1")).status_code == 204
    assert client.get("/v1/blocklist").json()["entries"] == []

    # A second, different device tips it over.
    client.post("/v1/reports", json=report("evil.ru", "dev-2"))
    entries = client.get("/v1/blocklist").json()["entries"]
    assert [e["value"] for e in entries] == ["evil.ru"]
    assert entries[0]["report_count"] == 2


def test_response_shape_matches_the_android_dtos(client):
    client.post("/v1/reports", json=report("evil.ru", "dev-1"))
    client.post("/v1/reports", json=report("evil.ru", "dev-2"))
    entry = client.get("/v1/blocklist").json()["entries"][0]
    # BlocklistEntryDto in ThreatIntelClient.kt.
    assert set(entry) == {"value", "type", "verdict", "report_count", "first_seen"}


def test_delta_cursor_returns_only_what_is_new(client):
    for who in ("dev-1", "dev-2"):
        client.post("/v1/reports", json=report("evil.ru", who))
    page = client.get("/v1/blocklist").json()
    cursor = page["next_cursor"]
    assert cursor is not None

    # Caught up: nothing new, and a null cursor is what stops the sync worker.
    empty = client.get("/v1/blocklist", params={"since": cursor}).json()
    assert empty["entries"] == []
    assert empty["next_cursor"] is None

    # Something new arrives; the delta carries it and nothing else.
    for who in ("dev-1", "dev-2"):
        client.post("/v1/reports", json=report("fraud.top", who))
    delta = client.get("/v1/blocklist", params={"since": cursor}).json()
    assert [e["value"] for e in delta["entries"]] == ["fraud.top"]


def test_paging_never_skips_a_row(client):
    names = [f"n{i}.xyz" for i in range(7)]
    for n in names:
        for who in ("dev-1", "dev-2"):
            client.post("/v1/reports", json=report(n, who))

    seen, cursor = [], None
    for _ in range(20):
        params = {"limit": 3}
        if cursor:
            params["since"] = cursor
        page = client.get("/v1/blocklist", params=params).json()
        seen += [e["value"] for e in page["entries"]]
        cursor = page["next_cursor"]
        if not cursor:
            break

    assert sorted(seen) == sorted(names)
    assert len(seen) == len(set(seen)), "a value came back on two pages"


def test_analyse_degrades_instead_of_failing(client):
    body = client.post("/v1/analyse", json={
        "install_id": "dev-1", "kind": "URL",
        "content": "http://paypal.com.secure-login.ru/verify",
        "domain": "secure-login.ru", "risk_level": "DANGEROUS",
        "reasons": ["BRAND_SPOOF"],
    }).json()
    # No key configured is a normal state, not a 500. The app shows the
    # warning screen exactly as it would offline.
    assert body["available"] is False
    assert body["error"]


def test_seed_puts_a_domain_straight_on_the_list(client):
    r = client.post("/v1/debug/seed", params={"value": "Fake-Bank.XYZ", "token": "test-token"})
    assert r.status_code == 200
    entries = client.get("/v1/blocklist").json()["entries"]
    assert entries[0]["value"] == "fake-bank.xyz"  # lowercased on the way in


def test_seed_refuses_a_wrong_or_missing_token(client):
    # Unauthenticated seeding on a public URL would let anyone blocklist any
    # domain for every user — the exact property PROMOTE_AT exists to protect.
    assert client.post("/v1/debug/seed", params={"value": "evil.example"}).status_code == 404
    assert client.post("/v1/debug/seed",
                       params={"value": "evil.example", "token": "wrong"}).status_code == 404
    assert client.get("/v1/blocklist").json()["entries"] == []


def test_seed_is_absent_entirely_when_no_token_is_configured(monkeypatch):
    import os, tempfile, importlib
    monkeypatch.setenv("SCAMBAITER_DB", os.path.join(tempfile.mkdtemp(), "t.db"))
    monkeypatch.setenv("DEBUG_SEED_TOKEN", "")      # the safe default for a deployment
    import main
    importlib.reload(main)
    with TestClient(main.app) as c:
        # 404, not 403 — a 403 would confirm the endpoint exists to anyone probing.
        assert c.post("/v1/debug/seed", params={"value": "x.com"}).status_code == 404
        assert c.post("/v1/debug/seed",
                      params={"value": "x.com", "token": "guess"}).status_code == 404


def test_extract_json_survives_a_markdown_fence():
    import main
    assert main.extract_json('```json\n{"is_scam": true}\n```') == {"is_scam": True}
    assert main.extract_json("no json here") is None


def test_analyse_parses_a_real_shaped_gemini_reply(monkeypatch):
    """
    The Gemini call is stubbed, so this runs with no key and no network. What
    it checks is the part that actually breaks in practice: unwrapping
    candidates[0].content.parts[0].text and getting our own fields out of it.
    """
    import os, tempfile, importlib
    monkeypatch.setenv("SCAMBAITER_DB", os.path.join(tempfile.mkdtemp(), "t.db"))
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    import main
    importlib.reload(main)

    payload = {"candidates": [{"content": {"parts": [{"text":
        '```json\n{"is_scam": true, "confidence": "high", "tactic": "fake bank urgency",'
        ' "explanation_en": "This is not PayPal.", "explanation_hi": "यह लिंक नकली है।",'
        ' "advice_en": "Do not open it."}\n```'}]}}]}

    class FakeResponse:
        status_code = 200
        def json(self): return payload

    class FakeClient:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, *a, **k): return FakeResponse()

    monkeypatch.setattr(main.httpx, "AsyncClient", FakeClient)

    with TestClient(main.app) as c:
        body = c.post("/v1/analyse", json={
            "install_id": "dev-1", "kind": "URL",
            "content": "http://paypal.com.secure-login.ru/verify",
            "domain": "secure-login.ru", "risk_level": "DANGEROUS",
            "reasons": ["BRAND_SPOOF"],
        }).json()

    assert body["available"] is True
    assert body["is_scam"] is True
    assert body["tactic"] == "fake bank urgency"
    assert body["explanation_hi"].startswith("यह")


def test_analyse_rate_limits_one_install(monkeypatch):
    import os, tempfile, importlib
    monkeypatch.setenv("SCAMBAITER_DB", os.path.join(tempfile.mkdtemp(), "t.db"))
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("ANALYSE_PER_HOUR", "2")
    import main
    importlib.reload(main)

    class FakeResponse:
        status_code = 500
        def json(self): return {}
    class FakeClient:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, *a, **k): return FakeResponse()
    monkeypatch.setattr(main.httpx, "AsyncClient", FakeClient)

    body = {"install_id": "greedy", "kind": "URL", "content": "http://x.ru"}
    with TestClient(main.app) as c:
        errors = [c.post("/v1/analyse", json=body).json()["error"] for _ in range(3)]

    # First two reach Gemini (and fail upstream); the third is stopped here.
    assert "Too many" in errors[2]
    assert "Too many" not in errors[0]


# --- Gemini response shapes -------------------------------------------------
# These exist because the first real call against gemini-3.5-flash came back as
# HTTP 200 and still failed to parse. 3.x returns reasoning as extra parts and
# can truncate mid-answer; both look identical to a naive parts[0]["text"].

import json as _json

_ANSWER = {"is_scam": True, "confidence": "high", "tactic": "fake bank urgency",
           "explanation_en": "This is not PayPal.", "explanation_hi": "यह लिंक नकली है।",
           "advice_en": "Do not open it."}
_J = _json.dumps(_ANSWER, ensure_ascii=False)


def test_extract_json_handles_every_wrapper_seen_in_the_wild():
    import main
    assert main.extract_json(_J)["tactic"] == "fake bank urgency"
    assert main.extract_json("```json\n" + _J + "\n```")["tactic"] == "fake bank urgency"
    assert main.extract_json("Here is my analysis:\n\n" + _J)["is_scam"] is True


def test_extract_json_picks_the_answer_not_the_first_object():
    import main
    # A reasoning blob ahead of the real answer must not win on position alone.
    blob = '{"thinking": "considering the domain"}\n' + _J
    assert main.extract_json(blob)["tactic"] == "fake bank urgency"


def test_extract_json_is_not_fooled_by_braces_inside_strings():
    import main
    tricky = _json.dumps({**_ANSWER, "tactic": "uses {curly} braces"}, ensure_ascii=False)
    assert main.extract_json(tricky)["tactic"] == "uses {curly} braces"


def test_extract_json_refuses_truncated_output():
    import main
    # The old greedy regex matched nothing here and the caller said "parse error"
    # when the real cause was MAX_TOKENS.
    assert main.extract_json('{"is_scam": true, "explanation_en": "half a sent') is None
    assert main.extract_json("no json at all") is None
    assert main.extract_json("") is None


def test_response_text_skips_thought_parts():
    import main
    payload = {"candidates": [{"content": {"parts": [
        {"text": "Let me reason about this first.", "thought": True},
        {"text": _J},
    ]}, "finishReason": "STOP"}]}
    text, finish = main.response_text(payload)
    assert finish == "STOP"
    assert main.extract_json(text)["tactic"] == "fake bank urgency"


def test_response_text_joins_a_split_answer():
    import main
    payload = {"candidates": [{"content": {"parts": [
        {"text": _J[:40]}, {"text": _J[40:]},
    ]}, "finishReason": "STOP"}]}
    text, _ = main.response_text(payload)
    assert main.extract_json(text)["is_scam"] is True


def test_response_text_surfaces_finish_reason_on_truncation():
    import main
    payload = {"candidates": [{"content": {"parts": [{"text": _J[:30]}]},
                              "finishReason": "MAX_TOKENS"}]}
    text, finish = main.response_text(payload)
    assert finish == "MAX_TOKENS"
    assert main.extract_json(text) is None   # caller reports truncation, not "parse error"


def test_response_text_survives_a_candidate_with_no_content():
    import main
    text, finish = main.response_text({"candidates": [{"finishReason": "SAFETY"}]})
    assert (text, finish) == ("", "SAFETY")
    assert main.response_text({}) == ("", "")
