# Deploying the backend

Right now the backend runs on your laptop and the phone reaches it over a USB
tunnel. Deploying gives it a permanent HTTPS address, so the phone works from
anywhere with no cable and no laptop.

**Do this as a second path, not a replacement.** Keep the USB setup working for
the actual demo — it depends on nothing you don't control. A deployed backend is
your backup if the cable, the laptop or `adb` misbehaves, and it lets you answer
"is this deployed?" with a URL instead of an explanation.

---

## Which host

| | Railway | Render |
|---|---|---|
| Cost now | 30-day trial, **$5 credit, no card** | Free tier, $0 |
| Idle behaviour | stays up | **sleeps after 15 min** |
| First request after idle | instant | **~1 minute** |
| Disk | volume available | ephemeral only |

**Use Railway.** That one-minute cold start on Render is a minute of a judge
watching a spinner, and the free tier's ephemeral disk wipes your SQLite file on
every restart. A service this small will spend far less than $5 in 30 days, which
comfortably covers the hackathon.

If you use Render anyway, hit `/health` a minute before you present so it's awake.

---

## Before you start

Everything below assumes your latest code is pushed to GitHub, including the
`DEBUG_SEED_TOKEN` change. Check:

```powershell
cd C:\Users\ASUS\Downloads\scambaiter
git status --short     # should be empty
git log --oneline -1
```

If `git status` shows changes, commit and push them first — Railway deploys from
GitHub, so anything not pushed does not exist as far as it's concerned.

---

## Step 1 — Create the project

1. Go to <https://railway.com> and **Login with GitHub**.
2. **New Project** → **Deploy from GitHub repo**.
3. Authorise Railway for your account, then pick **ScamBaiter**.

It will start building immediately and **that first build will fail**. That is
expected — it's looking at the repository root, which is an Android project with
no `requirements.txt`. Step 2 fixes it.

## Step 2 — Leave Root Directory alone; the Dockerfile handles it

The repo holds an Android app at the root and a Python service in `backend/`.
Left to itself, Railway finds `gradlew` first, decides the project is Java, tries
to build the APK and dies on `SDK location not found`. That is correct behaviour
for a build server and useless to us.

The repository now carries a **`Dockerfile` at its root** that builds only the
backend. Railway looks for a Dockerfile at the source root *before* it tries to
detect a language, so this settles the question — no detection, no Root Directory
setting, nothing to configure.

**Leave Root Directory empty.** If you already set it to `/backend`, clear it —
the Dockerfile is at the repo root, and a root directory of `/backend` would hide
it.

You will know it worked from the first line of the build log:

- `↳ Detected Java` — the Dockerfile is not being used. Check that Root Directory
  is empty and that the file really is named `Dockerfile`, capital D.
- Docker build steps (`FROM python:3.12-slim`, `pip install`) — correct.

## Step 3 — Set the variables

Open the **Variables** tab and add these. This is where `.env` goes — the file
itself is git-ignored and never leaves your laptop.

| Variable | Value | Why |
|---|---|---|
| `GEMINI_API_KEY` | your key | The whole reason a server exists |
| `GEMINI_MODEL` | `gemini-3.5-flash` | |
| `ANALYSE_PER_HOUR` | `20` | Caps what one install can spend |
| `PROMOTE_AT` | `2` | **Raise this from 1.** See below |
| `SCAMBAITER_DB` | `/data/scambaiter.db` | Needs the volume in step 4 |
| `DEBUG_SEED_TOKEN` | *leave unset* | See below |

**`PROMOTE_AT` must go up.** `1` means a single report puts a domain on the list
every device then downloads. That is a demo setting, safe only because the only
device that can reach your laptop is your own phone. On a public URL it lets one
person blocklist anyone. `2` is the minimum defensible value; a real service wants
far more, plus review.

**`DEBUG_SEED_TOKEN`: leave it unset.** With no token the seed endpoint 404s as
though it doesn't exist. Only set it — to a long random string — if you want to
seed the *deployed* blocklist during the demo:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## Step 4 — Add a volume, so data survives

Container filesystems are wiped on every redeploy and restart. Without a volume,
your blocklist empties whenever Railway restarts the service — which it does
without asking.

1. Service → **Settings** → **Volumes** → **Add Volume**.
2. Mount path:
   ```
   /data
   ```

That's what `SCAMBAITER_DB=/data/scambaiter.db` in step 3 is pointing at.

> Worth knowing for the judge's scalability question: SQLite on one volume is fine
> for one instance and a hackathon, but it's the reason this cannot scale
> horizontally. Postgres is the change to make before running a second worker, and
> saying so is a better answer than claiming it scales as-is.

## Step 5 — Give it a public URL

By default the service has no public address at all.

1. Service → **Settings** → **Networking**.
2. **Generate Domain**.

You get something like `scambaiter-production.up.railway.app`. HTTPS is automatic.

## Step 6 — Prove it works

In a browser — your laptop or your phone, it no longer matters:

```
https://your-app.up.railway.app/health
```

You want:

```json
{"status":"ok","blocklist_entries":0,"reports_received":0,
 "ai_configured":true,"model":"gemini-3.5-flash","env_file_found":false}
```

- `"ai_configured": true` — the key came through from Variables.
- `"env_file_found": false` — **correct and expected.** There is no `.env` in the
  container; config arrives as real environment variables. The loader is written to
  never overwrite those, which is exactly why the same `main.py` works in both
  places with no code change.

If the build failed instead, open the **Deployments** tab and read the log — the
error is almost always the root directory (step 2) or a missing variable.

## Step 7 — Point the app at it

```powershell
cd C:\Users\ASUS\Downloads\scambaiter
.\gradlew assembleDebug "-PthreatIntelUrl=https://your-app.up.railway.app/"
adb install -r app\build\outputs\apk\debug\app-debug.apk
```

Trailing slash still required.

Note that this build no longer needs the cleartext exemption at all — the URL is
HTTPS, so `app/src/debug/res/xml/network_security_config.xml` is irrelevant to it.
A release build would work against this backend unchanged.

## Step 8 — Test it with the cable unplugged

Unplug the phone from the laptop. Turn off the laptop's hotspot if you were using
one. The phone is now on its own mobile data.

1. Open `http://paypal.com.secure-login.ru/verify-account`.
2. Warning screen appears — that part never needed a network.
3. Tap **Explain this in detail**. The explanation comes back from Railway.
4. Settings → **Sync now** — the blocklist syncs over the internet.

Watch the **Deployments → Logs** tab in Railway while you tap; you'll see the
`POST /v1/analyse` land, the same as the uvicorn window showed locally.

---

## After deploying, update these claims

You now get to say "deployed", which is a stronger answer than "deployable":

- `README.md` → **Known limitations** still says "The backend is not hosted".
  Replace it with the live URL.
- `ScamBaiter_IKIGAI2026.pptx` slide 7 → "Backend (built and tested)" can become
  "Backend (deployed)".
- `ScamBaiter_IKIGAI2026.pptx` slide 9 → "Host the backend" is no longer a *next*
  step.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Build log says `Detected Java` | Dockerfile not found at the source root | Clear Root Directory; confirm `Dockerfile` exists at the repo root with a capital D |
| Build succeeds, URL 404s | No domain generated | Settings → Networking → Generate Domain |
| `"ai_configured": false` | Key not in Variables | Add `GEMINI_API_KEY`, redeploy |
| Blocklist empties by itself | No volume | Step 4, and check `SCAMBAITER_DB` points into it |
| `/v1/debug/seed` returns 404 | No `DEBUG_SEED_TOKEN` | That is the intended default. Set one only if you need it |
| App still hits the laptop | Built with the old URL | Rebuild with `-PthreatIntelUrl=https://…/` |
| Trial credit runs out | 30 days elapsed, or something is looping | Railway usage tab shows what is spending |
