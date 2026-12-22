# ScamBaiter backend

The server half of ScamBaiter: a shared threat-intelligence feed and an optional
Gemini Flash second opinion.

The Android app already speaks this API — `ThreatIntelClient.kt` was written
against these exact shapes. Nothing on the device changes to make sync work.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/reports` | Devices report indicators they scored DANGEROUS. Returns 204. |
| `GET` | `/v1/blocklist?since=&limit=` | Delta feed of what everyone else reported. |
| `POST` | `/v1/analyse` | Gemini Flash explains one flagged item in English and Hindi. |
| `GET` | `/health` | Liveness plus row counts. Open this in a browser to check the phone can reach you. |
| `POST` | `/v1/debug/seed?value=&token=` | Put one domain straight on the blocklist, for rehearsing a demo. Disabled unless `DEBUG_SEED_TOKEN` is set. |

## Run it

```bash
pip install -r requirements.txt
cp .env.example .env          # then paste your key into .env
uvicorn main:app --host 0.0.0.0 --port 8000
```

`--host 0.0.0.0` matters: `127.0.0.1` is reachable only from the laptop itself,
and the phone needs to reach it over Wi-Fi.

```bash
pip install -r requirements-dev.txt
python -m pytest -q           # 21 tests, no network, no server process
```

Run it as `python -m pytest`, not bare `pytest`. The bare name can resolve to a
pytest installed outside the virtualenv, which then imports from the wrong
site-packages and reports `No module named 'fastapi'`.

## The Gemini key stays here

An API key compiled into an APK can be pulled back out of it in minutes. That is
not a hypothetical for this project — the whole app exists because shipped
artifacts get taken apart. So the key lives in `.env` on the server, the device
posts to `/v1/analyse`, and `.env` is git-ignored.

Free key: <https://aistudio.google.com/apikey>. No card. The free tier for
`gemini-3.5-flash` is roughly 15 requests/minute and 1,500/day, which is why
`ANALYSE_PER_HOUR` caps what a single install ID can spend.

## Promotion, and why one person cannot blocklist a site

A report does not reach the shared blocklist on arrival. `PROMOTE_AT` distinct
install IDs must have reported the same domain first. Reporting the same domain
ten times from one phone counts once — the query is `COUNT(DISTINCT install_id)`.

`PROMOTE_AT=1` in `.env.example` is a **demo** setting, so one tap on your own
phone visibly moves a domain onto the list. A real deployment wants a much
higher number and a human review queue, and it is worth saying that out loud to
a mentor rather than being asked.

## The delta cursor

`GET /v1/blocklist` pages on `updated_at > since`, ascending. `next_cursor` is
the last row's stamp, so the next call is a true delta; an empty page returns a
null cursor, which is what stops `BlocklistSyncWorker`'s paging loop.

Every write takes its stamp from `next_stamp()`, which forces it strictly above
the current maximum. Without that, two rows written in the same batch could
share a stamp, a page boundary could fall between them, and the device would
skip the second one permanently.

## What is not stored

A report carries the registrable domain and a SHA-256 of the URL. The full URL
arrives only when the user pressed "Help others" on that one link. The only
identifier is a random install ID they can reset from Settings. No account, no
device fingerprint, no IP logging.

`/v1/analyse` sends the flagged content to Google. That is a real disclosure and
the app treats it as one: the AI toggle ships **off**, and nothing leaves the
device until the user taps "Explain this in detail" on a specific warning.

## Deploying

`Procfile` targets Railway or Render, which both read `$PORT`:

```
web: uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}
```

Set `GEMINI_API_KEY` and `PROMOTE_AT` as environment variables in the dashboard.
Storage is SQLite, which is fine for a hackathon and for a single instance;
Postgres is the change to make before more than one worker runs.

## Pointing the app at it

The base URL is a Gradle property, not a code change:

```bash
./gradlew assembleDebug -PthreatIntelUrl=http://192.168.1.5:8000/
```

The trailing slash is required — Retrofit's `baseUrl` rejects a URL without one.
