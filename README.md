# ScamBaiter

**Track:** Cybersecurity, Digital Trust and Smart Surveillance
**Problem statement:** 03-09 (IHCY9) — Autonomous Scam-Engagement & Infrastructure Mapping
**IKIGAI 2026**, Acropolis Institute of Technology & Research, Indore

An Android app that checks links, QR codes, UPI payment requests and phone calls **before** they can do harm — scoring them on the device, offline, in the gap between the tap and the browser.

---

## What it does

- **Holds the browser role**, so every `http`/`https` tap on the phone reaches `LinkInterceptorActivity` before Chrome does. Safe links are handed straight on and the user never notices; risky ones stop at a warning screen that explains *why* in plain language.
- **Scores offline.** `PhishingEngine` is pure Kotlin with no Android imports — no network call is made to reach a verdict, so it works on a phone with no signal and runs under plain JVM unit tests.
- **Extracts the registrable domain with the Public Suffix List**, so `paypal.com.secure-login.ru` resolves to `secure-login.ru`. Substring matching cannot be used to fake trust.
- **Explains itself in English and Hindi.** Findings carry reason codes and arguments rather than baked-in English strings, so translating never means touching scoring logic.
- **Optionally asks Gemini Flash for a second opinion** — after the verdict is already on screen, only when the user taps a button, and only if they turned it on. The API key lives on the server, never in the APK.

## Architecture

```mermaid
flowchart LR
    Tap["Link tap / QR / share /<br/>text selection"] --> LI["LinkInterceptorActivity"]
    LI --> GW["LinkGateway<br/><i>single decision point</i>"]
    GW --> ENG["PhishingEngine<br/><i>pure Kotlin, offline</i>"]
    ENG --> PSL["Public Suffix List<br/>+ brands + confusables<br/><i>bundled assets</i>"]
    ENG --> BS["BlocklistStore<br/><i>in-memory index</i>"]
    ENG -->|SAFE| BR["Browser"]
    ENG -->|SUSPICIOUS / DANGEROUS| WA["WarningActivity"]
    WA -->|user taps<br/>Explain in detail| AIC["AiClient"]
    AIC --> API["FastAPI backend"]
    API --> GEM["Gemini Flash"]
    GW -.->|off the hot path| ROOM[("Room / SQLite<br/>history · report_queue · blocklist")]
    ROOM --> RUW["ReportUploadWorker"]
    RUW --> API
    API --> SRV[("SQLite<br/>reports · blocklist · ai_usage")]
    BSW["BlocklistSyncWorker"] --> API
    BSW --> BS
```

## Core capability check

| Capability | Status | Evidence |
|---|---|---|
| Link interception across the whole phone | Verified on device | `LinkInterceptorActivity.kt`, `AndroidManifest.xml` |
| Offline scoring engine | Verified, 71 unit tests | `PhishingEngine.kt`, `app/src/test/` |
| Public Suffix List domain extraction | Verified, tested against the real 9,776-rule list | `PublicSuffixList.kt`, `assets/public_suffix_list.dat` |
| Warning screens, English + Hindi | Verified on device | `WarningActivity.kt`, `res/values-hi/strings.xml` |
| QR scanning | Built, works on device | `MainActivity.kt` (ML Kit `GmsBarcodeScanning`) |
| Backend sync + AI explanation | Backend verified end to end; 21 tests | `backend/main.py`, `AiClient.kt` |
| UPI payment guard | Built and unit-tested, **not yet verified on hardware** | `UpiGuard.kt`, `UpiWarningActivity.kt` |
| Scam call screening | Built and unit-tested, **not firing on our test device** | `ScamCallScreeningService.kt` |

The last two are marked honestly on purpose. They are real code with real tests, and they are not yet demonstrable on hardware.

## Threat model

**Who we defend against:** a scammer who gets a link, QR code, UPI request or call to the victim through a channel we do not control — SMS, WhatsApp, email, a printed QR sticker.

**What we assume the attacker controls:** the URL, the domain, the display text, and the timing. They can register lookalike domains, use Unicode confusables, shorten links to hide the destination, and put a hostile URL inside a QR code.

**What we do not defend against:** a compromised device, a malicious keyboard or browser, or an attack that never crosses the tap-to-open boundary. We also cannot read messages — that would require an accessibility service, and we deliberately refuse one (see below).

**Detection surface:** each finding adds risk points, some set a floor.

| Finding | Signal |
|---|---|
| Brand impersonation | Host contains a known brand but isn't on its real domain (66 brand→domain pairs) |
| Typosquatting | Levenshtein distance 1–2 from a brand name |
| Homograph / lookalike | Confusable characters folded to a skeleton (`paypa1` → `paypal`) |
| IDN homograph | Punycode decoded and checked (`xn--pypal-4ve.com` → Cyrillic `а`) |
| Hidden destination | Shorteners, raw IP addresses, `@` redirect tricks |
| High-risk TLD | `.top`, `.tk`, `.ru`, `.xyz` … |
| Urgency keywords | `verify`, `secure`, `login` in the path |
| Newly registered domain | Optional RDAP lookup, off by default |

Totals map to **SAFE** (opens immediately), **SUSPICIOUS** (warning, one tap to continue) or **DANGEROUS** (two deliberate taps to override).

## False positives, and why they drove the design

A security tool that cries wolf gets uninstalled, so the failure mode is designed for rather than hoped away:

- **Fail open, always.** If scoring throws, the link goes to the browser **unchecked**. Being unable to check a link is never a reason to break someone's phone — `LinkInterceptorActivity.kt`.
- **Warn, don't block, for calls.** A wrongly blocked link shows a warning you can click past; a wrongly blocked call is a missed call from a bank or hospital with no warning at all. Auto-blocking is opt-in behind a dialog that states the trade-off — `Prefs.Snapshot.autoBlockScamCalls`.
- **Rules over the model.** A 12-feature logistic regression runs, but `ML_ESCALATION_CAP = 20` means it can never push risk more than 20 points above what the rules found (`PhishingEngine.kt:389`). Rules are explainable; "the model said so" is not something a frightened person can act on.
- **The user can always override**, and can permanently trust a domain from the warning screen.
- **One report cannot blocklist a site.** Promotion requires `COUNT(DISTINCT install_id)` past a threshold, so a single malicious user cannot blocklist a competitor — `backend/main.py`.

## Privacy

Three permissions: `INTERNET`, `ACCESS_NETWORK_STATE`, `POST_NOTIFICATIONS`.

No SMS, no contacts, no call log, and deliberately **no accessibility service** — that is the permission real scam apps abuse, so an anti-scam app asking for it would be indefensible. It is also the reason we cannot read message contents, and we would rather state that limitation than take the permission.

Both network features ship **off**. A report carries the domain and a SHA-256 of the URL — never the URL itself, unless the user presses "Help others" on one specific link. The only identifier is a random install ID they can reset from Settings.

## The 200 ms rule

Safe links must open with under 200 ms of added latency, or the app becomes the thing users disable. That constraint is why the hot path touches memory only: no network call, no database query, settings read from a warm in-memory snapshot, and `LinkInterceptorActivity` never calls `setContentView`. Everything slow — history, reporting, RDAP, AI — is queued *after* the hand-off.

## Everything is bundled

| Data | Size |
|---|---|
| Public Suffix List | 9,776 rules |
| Brand → canonical domain | 66 pairs |
| Confusable characters | 82 mappings |
| High-risk TLDs | 27 |
| Urgency keywords | 19 |
| Link shorteners | 12 |
| NPCI UPI handles | 76 |

## Backend

`backend/` is a FastAPI service holding the three things the device cannot: the shared blocklist, the report intake that feeds it, and the Gemini API key.

```
POST /v1/reports    devices report what they scored DANGEROUS
GET  /v1/blocklist  cursor-paged delta feed
POST /v1/analyse    Gemini Flash explains one flagged item, English + Hindi
GET  /health        liveness, row counts, whether a key is configured
```

The AI is **not** the detector. `PhishingEngine` reaches its verdict offline before the button that calls Gemini even appears. If the backend is down or the quota is spent, `/v1/analyse` degrades to `available: false` and the warning screen is exactly as useful as it is offline.

The key is server-side because an APK is a zip file and anything compiled into it can be read back out.

## Build and run

```bash
./gradlew testDebugUnitTest      # 71 unit tests
./gradlew assembleDebug

cd backend
pip install -r requirements-dev.txt
python -m pytest -q              # 21 tests, no network, no server process
uvicorn main:app --host 0.0.0.0 --port 8000
```

Android SDK required; min API 24, targets API 34. Call screening needs API 29+ and is hidden entirely on older devices.

To point a debug build at a backend on your own machine:

```bash
./gradlew assembleDebug -PthreatIntelUrl=http://192.168.1.5:8000/
```

Full walkthrough including the Gemini key and phone testing: **`AI_AND_BACKEND_SETUP.md`**.

## Tests

**71 Kotlin unit tests** over the scoring engine, UPI parsing, phone normalisation, the Public Suffix List and URL handling. The engine has no Android imports, so these run on a plain JVM.

**21 Python tests** over the backend, in-process with no network — they pin the JSON field names against the Kotlin DTOs (a silent rename there breaks sync on the device), prove one install cannot promote a domain alone, and prove the delta cursor never skips or repeats a row.

An instrumented test asserts `BrowserResolver` never returns the app's own package. Without that guard the app would hand links to itself and the phone would appear to freeze.

## Known limitations

- **Unknown brands cannot be told from their clones.** For the 66 brands in the table, impersonation is detected directly. For an arbitrary website, only generic phishing patterns apply — a URL alone does not carry enough information to distinguish an original from a clean copy.
- **Apps with in-app browsers bypass interception.** Gmail and the Google app open links in Chrome Custom Tabs, which target Chrome explicitly, so Android never consults the default browser. The share-sheet and text-selection paths still work.
- **Message contents are never read.** The app sees a link only at the instant it is tapped.
- **The backend is not hosted.** It runs, and the app talks to it, but nothing is deployed — so out of the box the community blocklist is empty. The rules engine needs no blocklist; the app is useful on day one with zero users.
- **Storage is SQLite on both sides.** Fine for one server instance; Postgres is the change to make before running more than one worker.

## Stack

Kotlin · Room · DataStore · WorkManager · Retrofit · ML Kit (QR) · Coroutines · AndroidX
Python · FastAPI · SQLite · Gemini Flash

## A note on tooling

Parts of this codebase were written with AI assistance. We understand the code we submitted, and the design decisions above — the fail-open path, the ML escalation cap, warn-not-block for calls, refusing an accessibility service — are ours and we can defend each one. Ask us about any of them.

## Team

**[TEAM NAME]** — [Diya Yaduwanshi] · [Deep Asrodia] · [Anjani Soni]
