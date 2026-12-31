#!/usr/bin/env bash
# Starts Evidentia with one command:   bash start.sh
# Installs what is missing, starts the database, backend and website, and opens the browser. Control + C stops it.
set -u
cd "$(dirname "$0")" || exit 1
ROOT=$PWD; PY="$ROOT/backend/.venv/bin/python"; LOG="$ROOT/backend/backend.log"
say() { printf '\n%s\n' "$1"; }
fail() { printf '\nSTOPPED: %s\n' "$1"; exit 1; }
busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

command -v python3 >/dev/null || fail "Python 3 is not installed."
command -v npm >/dev/null || fail "Node.js is not installed."
for port in 8000 3000; do
  busy "$port" && fail "Port $port is already in use. Close the other Evidentia windows (Command + Q in Terminal), then run this again."
done

if [ ! -x "$PY" ]; then say "Preparing Python (first time only)..."; python3 -m venv backend/.venv || fail "The Python environment could not be created."; fi
"$PY" -c "import fastapi, sqlalchemy, psycopg, sklearn, reportlab, multipart" 2>/dev/null || { say "Installing Python packages (first time only)..."; "$PY" -m pip install -q -r backend/requirements.txt || fail "The Python packages could not be installed."; }
[ -f backend/.env ] || cp backend/.env.example backend/.env

database_ok() { (cd backend && "$PY" -c "from app.database.session import engine; engine.connect().close()") 2>/tmp/evidentia-db.txt; }
if ! database_ok; then
  if ! busy 5432 && command -v brew >/dev/null; then say "Starting the database..."; brew services start postgresql@16 >/dev/null 2>&1; fi
  for _ in 1 2 3 4 5 6 7 8 9 10; do database_ok && break; sleep 1; done
  database_ok || { tail -3 /tmp/evidentia-db.txt; fail "The database can't be reached. Start PostgreSQL (or Postgres.app) and run this again."; }
fi

cd "$ROOT/frontend" || exit 1
if [ ! -x node_modules/.bin/next ] || [ package-lock.json -nt node_modules/.package-lock.json ]; then say "Installing website packages (first time or after an update)..."; npm install --no-fund --no-audit || fail "The website packages could not be installed."; touch node_modules/.package-lock.json; fi
if [ ! -f .next/BUILD_ID ] || [ -n "$(find app components hooks services types package-lock.json next.config.ts -newer .next/BUILD_ID -print -quit)" ]; then
  say "Building the website (only after changes)..."; npm run build >/tmp/evidentia-build.txt 2>&1 || { tail -20 /tmp/evidentia-build.txt; fail "The website could not be built."; }
fi

WEB=""; API=""
stop() { trap - EXIT INT TERM; [ -n "$WEB" ] && kill "$WEB" 2>/dev/null; [ -n "$API" ] && kill "$API" 2>/dev/null; wait 2>/dev/null; echo "Evidentia stopped."; exit 0; }
trap stop EXIT INT TERM
say "Starting Evidentia (the first start takes longer, because the detection model is trained)..."
cd "$ROOT/backend" || exit 1
"$PY" -m uvicorn app.main:app --port 8000 >"$LOG" 2>&1 & API=$!
for _ in $(seq 60); do busy 8000 && break; kill -0 "$API" 2>/dev/null || { tail -8 "$LOG"; fail "The backend did not start. The lines above say why."; }; sleep 1; done
cd "$ROOT/frontend" || exit 1
node node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000 >/tmp/evidentia-web.txt 2>&1 & WEB=$!
for _ in $(seq 30); do busy 3000 && break; kill -0 "$WEB" 2>/dev/null || { tail -8 /tmp/evidentia-web.txt; fail "The website did not start."; }; sleep 1; done
say "READY. Open http://localhost:3000"
echo "Keep this window open. Press Control + C to stop Evidentia."
if command -v open >/dev/null; then open http://localhost:3000; fi
wait "$API" "$WEB"
