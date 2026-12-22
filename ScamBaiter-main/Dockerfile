# Builds the ScamBaiter backend. Railway, Render, Fly and plain `docker run` all
# use this, so the build is identical everywhere.
#
# Why a Dockerfile instead of letting the platform auto-detect the language:
# this repository holds an Android app at the root and a Python service in
# backend/. Auto-detection finds gradlew first, decides the project is Java,
# tries to build the APK, and fails on a missing Android SDK — which is correct
# behaviour for a build server and useless to us. A Dockerfile removes the
# guesswork; nothing about the host's opinion matters any more.

FROM python:3.12-slim

WORKDIR /app

# Dependencies before source, so editing main.py does not reinstall FastAPI on
# every build — Docker reuses the cached layer while requirements.txt is unchanged.
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./

# The host supplies $PORT. The fallback keeps `docker run -p 8000:8000 .` working
# locally, where nothing sets it.
#
# There is no .env in this image and there should never be one: configuration
# arrives as real environment variables, which load_env_file() deliberately
# refuses to overwrite. The Gemini key lives in the host's variables, not here.
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
