# Running the backend + AI, end to end

Everything here is PowerShell on Windows, in `C:\Users\ASUS\Downloads\scambaiter`.

You are building two halves that talk to each other:

```
   Your laptop                          Your phone
   ───────────                          ──────────
   backend/ (FastAPI)   ◄── Wi-Fi ──►   ScamBaiter APK
   holds the Gemini key                 holds no key at all
   port 8000                            built with -PthreatIntelUrl=http://<laptop-ip>:8000/
```

The app still works with none of this running. If the backend is unreachable, link
scoring, QR scanning and warning screens behave exactly as they do today — you just
don't get the shared blocklist or the AI explanation. That is deliberate, and it is
worth saying to a judge.

---

## Part 1 — Get a Gemini key (3 minutes)

1. Go to <https://aistudio.google.com/apikey> and sign in with a Google account.
2. **Create API key** → pick or create a project → copy the key.

No credit card. Free tier is roughly 15 requests/minute and 1,500/day, which is far
more than a demo needs.

**Never paste this key into any file under `app/`.** It belongs only in
`backend\.env`, which is git-ignored. A key inside an APK can be extracted from the
APK — that is the exact class of mistake this whole project is about.

---

## Part 2 — Start the backend

```powershell
cd C:\Users\ASUS\Downloads\scambaiter\backend

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> If `Activate.ps1` fails with *"running scripts is disabled on this system"*, run
> this once and try again:
> ```powershell
> Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
> ```

Create the config file:

```powershell
Copy-Item .env.example .env
notepad .env
```

Paste your key after `GEMINI_API_KEY=` (no quotes, no spaces), save, close.

Check it works before going near the phone:

```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

Expected: `21 passed`.

> Use `python -m pytest`, **not** bare `pytest`. The bare name can resolve to a
> pytest installed outside the virtualenv, which then imports from the wrong
> site-packages and fails with `No module named 'fastapi'` even though the venv
> is active and correct.
>
> This step is a health check, not a gate. If it misbehaves, skip it — the
> server is what the demo needs.

Now run it:

```powershell
uvicorn main:app --host 0.0.0.0 --port 8000
```

Leave this window open — it is your server log for the rest of the demo.

`--host 0.0.0.0` is not optional. The default `127.0.0.1` accepts connections only
from the laptop itself, and the phone is not the laptop.

In a **second** PowerShell window:

```powershell
curl.exe http://127.0.0.1:8000/health
```

Expected:

```json
{"status":"ok","blocklist_entries":0,"reports_received":0,"ai_configured":true,"model":"gemini-3.5-flash"}
```

`"ai_configured": true` means the key was read. If it says `false`, read
`env_file_found` in the same response — it tells you which of two problems you have:

- `"env_file_found": false` — the file isn't there under that name. Notepad likes to
  save as `.env.txt`. Check with `Get-ChildItem -Force` and rename if needed.
- `"env_file_found": true` but `ai_configured` still false — the file was read but
  `GEMINI_API_KEY=` is empty or misspelled.

Restart uvicorn after any change to `.env`; it is read once at startup.

---

## Part 3 — Let the phone reach the laptop

**Both devices must be on the same Wi-Fi network.** If your college Wi-Fi isolates
clients from each other — many do — turn on your phone's mobile hotspot and connect
the laptop to it instead. That always works.

Find the laptop's address:

```powershell
ipconfig
```

Look under your Wi-Fi adapter for **IPv4 Address**, something like `192.168.1.5`.
Write it down; the rest of this guide calls it `<LAPTOP-IP>`.

Open the firewall for port 8000. **Run PowerShell as Administrator** for this one:

```powershell
New-NetFirewallRule -DisplayName "ScamBaiter backend" -Direction Inbound `
  -LocalPort 8000 -Protocol TCP -Action Allow -Profile Private
```

This is the single most common reason "it worked on the laptop but not the phone".

**Now prove it before building anything.** On the phone, open Chrome and go to:

```
http://<LAPTOP-IP>:8000/health
```

You should see the same JSON. If you do not, stop here and fix it — nothing below
will work until this page loads. See Troubleshooting.

---

## Part 4 — Build the app pointed at your laptop

In a new PowerShell window:

```powershell
cd C:\Users\ASUS\Downloads\scambaiter
.\gradlew assembleDebug "-PthreatIntelUrl=http://<LAPTOP-IP>:8000/"
```

Two things that will bite you if you get them wrong:

- **The trailing slash is required.** Retrofit throws at startup on a base URL
  without one.
- **Quote the whole `-P...` argument** exactly as shown. PowerShell otherwise tries
  to read `-PthreatIntelUrl` as one of its own parameters.

Install it:

```powershell
adb install -r app\build\outputs\apk\debug\app-debug.apk
```

If `adb` isn't recognised, it lives at
`C:\Users\ASUS\AppData\Local\Android\Sdk\platform-tools\adb.exe` — use the full path
or add that folder to PATH.

> **Why HTTP works at all:** Android has blocked plain HTTP since Android 9. This
> build carries `app/src/debug/res/xml/network_security_config.xml`, which permits
> cleartext — and it is in `src/debug/`, so it is **not** in a release build. A
> release APK is still HTTPS-only.

---

## Part 5 — Turn on AI explanations

On the phone:

1. Open ScamBaiter → **Settings**.
2. Scroll to the network section, find **AI explanations**.
3. Turn it on. A dialog explains that tapping the button sends that one link to the
   server. Tap **Turn on**.

It ships off on purpose. Every other check in the app runs offline; this one does
not, and the user should be the one who decides that.

---

## Part 6 — Test it

### 6.1 The AI explanation

1. Send yourself this link in any messaging app, or type it in the QR/paste box:

   ```
   http://paypal.com.secure-login.ru/verify-account
   ```

2. Tap it. The warning screen appears — **DANGEROUS**, with the rule-engine reasons.
   This part happened entirely offline, before any network call.
3. Tap **Explain this in detail**.
4. Two or three seconds later a card appears: the tactic, a plain-language
   explanation, one line of advice, and a note saying an AI wrote it.

Switch the app to Hindi in Settings and repeat — the explanation comes back in Hindi,
because the model is asked for both languages in one call.

Watch the uvicorn window while you do this. You should see:

```
INFO:  192.168.1.x:xxxxx - "POST /v1/analyse HTTP/1.1" 200 OK
```

### 6.2 The shared blocklist round-trip

This is the more impressive demo, because it shows two devices' worth of behaviour
with one phone.

On the laptop, put a domain on the list by hand:

```powershell
curl.exe -X POST "http://127.0.0.1:8000/v1/debug/seed?value=demo-scam.xyz&token=local-demo"
```

On the phone: **Settings → Sync now**. The blocklist status line should update and
show 1 entry.

Now open `http://demo-scam.xyz` on the phone. It is flagged — not because of anything
in the URL, but because the community list says so. Nothing about that domain looks
suspicious to the rules engine, which is the point.

### 6.3 The real reporting path

1. On the phone, Settings → turn on **Help others** (contribute reports).
2. Open a dangerous link, and on the warning screen tap **Report this link**.
3. On the laptop:
   ```powershell
   curl.exe http://127.0.0.1:8000/health
   ```
   `reports_received` goes up. With `PROMOTE_AT=1` in `.env` the domain is on the
   blocklist immediately, so **Sync now** on the phone pulls back the thing the phone
   itself just reported.

`PROMOTE_AT=1` is a demo setting so this is visible in one step. Say so if a mentor
asks — the honest answer is that a real deployment needs a much higher threshold plus
human review, because otherwise one malicious user can blocklist a competitor.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `/health` loads on laptop, not on phone | Firewall, or different networks | Run the `New-NetFirewallRule` command as Administrator; or use the phone's hotspot |
| `No module named 'fastapi'` from pytest | bare `pytest` used the global Python | `python -m pytest -q` |
| `"ai_configured": false`, `"env_file_found": false` | file is named `.env.txt` or is in the wrong folder | `Get-ChildItem -Force`, rename to `.env` |
| `"ai_configured": false`, `"env_file_found": true` | `.env` read but the key line is empty | File must be exactly `.env`, not `.env.txt`. Restart uvicorn after editing |
| Phone shows "Detailed explanation isn't available" | Backend unreachable, or Gemini rejected the key | Look at the uvicorn window — the reason is printed there |
| AI service returned 400 / 404 | Model id retired | Change `GEMINI_MODEL` in `.env`; current ids at <https://ai.google.dev/gemini-api/docs/models> |
| AI service returned 429 | Free-tier quota hit | Wait a minute. `ANALYSE_PER_HOUR` in `.env` limits one phone |
| "Too many analysis requests" | Your own rate limit, not Google's | Raise `ANALYSE_PER_HOUR` in `.env` and restart |
| App builds but never calls the backend | Built without `-PthreatIntelUrl` | Rebuild with the flag. It defaults to `api.scambaiter.dev`, which does not exist |
| `CLEARTEXT communication not permitted` in logcat | Release build, or the debug overlay is missing | Use `assembleDebug` |
| `IllegalArgumentException: baseUrl must end in /` at launch | Missing trailing slash | `http://<LAPTOP-IP>:8000/` |
| Gradle can't resolve `-PthreatIntelUrl` | PowerShell ate the argument | Quote it: `"-PthreatIntelUrl=http://..."` |

Useful log filter while testing:

```powershell
adb logcat -s AiClient:* ThreatIntel:* BlocklistSync:* LinkInterceptor:*
```

---

## What to say about this in the presentation

Three points, in this order:

1. **The AI is not the detector.** The verdict on screen was reached offline by the
   rules engine in under 200 ms. The AI is asked afterwards, only if the user taps a
   button, only to *explain* a decision that has already been made. If Google is down,
   the app is unchanged.

2. **The key is not in the app.** It is on the server. We can say why: an APK is a zip
   file, and anything compiled into it can be read back out.

3. **The blocklist needs corroboration.** One phone reporting a domain does not
   blocklist it for anyone else. That is a `COUNT(DISTINCT install_id)` in the code,
   not a promise.

---

## Deploying it for real (optional, ~10 minutes)

If you want the demo to work without your laptop on the same Wi-Fi:

1. Push the repo to GitHub (already done).
2. <https://railway.app> → New Project → Deploy from GitHub → pick the repo, set the
   root directory to `backend`.
3. In the service's Variables tab add `GEMINI_API_KEY` and `PROMOTE_AT`.
4. Railway gives you an HTTPS URL. Rebuild:
   ```powershell
   .\gradlew assembleDebug "-PthreatIntelUrl=https://your-app.up.railway.app/"
   ```

Over HTTPS the debug cleartext exemption is no longer involved at all.

Storage is SQLite, which is fine for one instance and a hackathon. Postgres is the
change to make before running more than one worker — worth mentioning as future work
rather than pretending it scales as-is.
