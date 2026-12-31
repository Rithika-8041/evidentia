# Evidentia

**From Raw Signals to Verified Evidence.**

Evidentia turns security event logs into incidents that can be traced back to their original records. It runs two engines
on the same data, a traditional rule-based baseline and a proposed approach with machine learning and event correlation,
and measures the difference against hidden labels.

It is a research and teaching project. Use synthetic or public data, not real organisational logs.

## Run it

You need Python 3.11 or newer, Node.js 20.9 or newer, and PostgreSQL 14 or newer.

**Once:** create the database.

    psql -d postgres -c "CREATE ROLE evidentia LOGIN PASSWORD 'evidentia'"
    psql -d postgres -c "CREATE DATABASE evidentia OWNER evidentia"
    psql -d postgres -c "CREATE DATABASE evidentia_test OWNER evidentia"      # only for the tests

**Every time:**

    bash start.sh

This installs what is missing, starts everything and opens http://localhost:3000. On the first visit you create your account.
Control + C stops it. On Windows, use the manual steps.

<details><summary>Manual steps</summary>

    cd backend
    python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env
    uvicorn app.main:app --port 8000

In a second terminal:

    cd frontend
    npm install
    npm run build
    npm start -- -H 127.0.0.1

`docker compose up --build` is meant to start everything in containers, but has not been tested yet.
</details>

## Put it online

The website runs on Vercel, the backend on Render (`render.yaml`) and the database on Neon. Settings:

| Where | Name | Value |
| --- | --- | --- |
| Render | `EVIDENTIA_DATABASE_URL` | Neon connection string, with connection pooling switched off |
| Render | `EVIDENTIA_CORS_ORIGINS` | Address of the Vercel website, without a slash at the end |
| Render | `EVIDENTIA_SETUP_CODE` | Created by Render; needed once to create the first account |
| Vercel | `BACKEND_URL` | Address of the Render service, without a slash at the end |

On Vercel the root directory is `frontend`. Do not upload real organisational logs to the public site.

## Simple view

1. Drop your log files on the first page. Up to 10 files can go into one report.
2. Choose **Create report**.
3. Read the findings. Each has what happened, why it matters, an innocent explanation, next steps and the original log lines.
4. Choose **Download PDF**.

| File | What is read |
|---|---|
| CSV, JSON, JSONL | Events with a time, event type and status, plus a username or address |
| `.log`, `.txt` | Linux login logs such as `/var/log/auth.log`: SSH logins and sudo commands |
| CIC-IDS2017, UNSW-NB15 | Network flows, reported in a section of their own |

A file that can't be read is listed in the report and does not stop the others. **Detailed view** opens the research tools described below.

## Demonstration of the detailed view

| Step | Where | What to do |
|---|---|---|
| 1 | Dashboard | Open http://localhost:3000, sign in, choose **Detailed view** |
| 2 | Data Explorer | Keep 2,000 events and seed 42, choose **Generate dataset** |
| 3 | Data Explorer | Select an event ID to see its original record |
| 4, 5 | Data Explorer | **Run Baseline**, then **Run Evidentia** |
| 6, 7 | Engine Comparison | Compare the scores. The input fingerprint shows that both saw the same events |
| 8 | Dashboard | Open an incident under **Look at these first** |
| 9, 10 | Incident | Select points on the timeline, read **Why events were connected** |
| 11 | Incident | Ask **Why was this incident flagged?** |
| 12 | Incident | Select any cited event ID to check it against the original record |
| 13 | Incident | **PDF report** or **JSON report** |
| 14 | Engine Comparison | Under **Case by case**, choose *Benign password mistake* |

`python e2e/demo_walkthrough.py` plays all of this in a real browser and checks the results
(`pip install playwright && playwright install chromium`).

## Results

Mean over ten synthetic logs that were used for neither training nor tuning:

| | Baseline | Evidentia | Evidentia without ML |
|---|---|---|---|
| Event F1, standard logs | 0.749 | 0.951 | 0.804 |
| Incident F1, standard logs | 0.652 | 0.918 | 0.714 |
| Pairwise correlation F1, standard logs | 0.819 | 0.974 | 0.855 |
| Event F1, shifted logs | 0.724 | 0.908 | 0.652 |
| Incident F1, shifted logs | 0.610 | 0.861 | 0.523 |
| Pairwise correlation F1, shifted logs | 0.809 | 0.941 | 0.764 |

Full tables: [docs/BENCHMARK.md](docs/BENCHMARK.md). Reproduce them with `cd backend && python -m scripts.benchmark`.

What these numbers do and don't show:

- **They are not evidence about real logs.** Training and test logs have different seeds but come from the same generator.
- **Most of the gain comes from the trained model.** On the shifted logs, Evidentia without ML has a lower incident F1
  than the baseline. The correlation step alone is not a proven improvement.
- **The baseline was tuned too.** A grid search chose both engines' defaults on the same calibration logs. It picked a cautious
  baseline that only raises high-severity groups. Lower `min_incident_severity` in Settings to see it find more incidents
  and raise more false alarms.
- **Evidentia is slower**, by roughly 5 to 15 times. For 2,000 events that is still well under a second.
- The search slightly preferred using the model alone (0.947 against 0.944). The rules keep a 15% share as a design choice,
  in the hope of better behaviour on unfamiliar data. That hope is untested.

### A first check on a real log

`OpenSSH_2k.log` from the public Loghub collection holds 532 readable login events, 531 of them failures. Evidentia reported 12 findings that cover 505 of the
failures, and did not flag the one successful login. The other 26 failures were small bursts. This log has no labels, so precision and recall can't
be calculated, and it is a single log. The check also exposed a bug that merged unrelated attackers on one server, which is now fixed.

## How it works

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the diagram, scoring weights and folder guide, and
[docs/DATASETS.md](docs/DATASETS.md) for CIC-IDS2017 and UNSW-NB15.

**Metrics.** An event counts as detected when the engine placed it in an incident. An incident counts as correct when a one-to-one match
shares at least half of all events involved (adjustable on the page). Grouping precision and recall use B-cubed. Pairwise F1
looks at all event pairs. Benign anomalies count as harmless. Ambiguous events are reported separately and never scored.

**File format.** Event files need a timestamp, event type and status, plus a username or source IP. Common column names such as
`User`, `src_ip` or `Result` are recognised. Optional: event ID, destination IP, resource, host, and `label`,
`scenario_type`, `scenario_id` for evaluation.

| Sample | Purpose |
|---|---|
| `linux_auth.log` | Made-up SSH log with a password-guessing attack and a suspicious login |
| `auth_events_labelled.csv` | 1,000 events with labels, so scores can be calculated |
| `auth_events_unlabelled.json` | 500 events without labels |
| `auth_events_messy.csv` | Other column names, bad dates, an invalid IP and a duplicate |
| `cic_ids2017_format.csv`, `unsw_nb15_format.csv` | Fabricated rows in the public column layouts, not real extracts |

## Assistant and language models

The assistant works without a language model: it retrieves the relevant records and assembles an answer in which every fact
names its events. With a model, the answer is checked first. Statements citing unknown events, addresses, times or accounts,
and claims that something is certainly compromised, are removed. If too little is left, the record-based answer appears.
The check can't catch every wrong statement, for example a real event described incorrectly.

**Ollama** (local, free). In `backend/.env`:

    EVIDENTIA_LLM_PROVIDER=openai_compatible
    EVIDENTIA_LLM_MODEL=<a model you have pulled>

The same setting works for LM Studio, vLLM and hosted APIs with `EVIDENTIA_LLM_BASE_URL` and `EVIDENTIA_LLM_API_KEY`. A hosted API
receives the incident's log records, so use it with synthetic data only.

**Hugging Face, optionally with your own LoRA adapter:**

    pip install -r ml_lab/requirements.txt
    cd backend && python -m scripts.export_finetune_data        # needs two analysed datasets
    cd .. && python ml_lab/train_lora.py --model <model> --data ml_lab/data --out ml_lab/adapter

Then set `EVIDENTIA_LLM_PROVIDER=transformers`, `EVIDENTIA_LLM_MODEL` and `EVIDENTIA_LLM_ADAPTER_PATH`.

## Security

Implemented: size, type, row and column checks on uploads, parameterised queries, original records restricted by role, audit log,
secrets from the environment, security headers, rejected cross-site writes, and errors without internals.

**Sign-in.** The first visit creates the first account, with the admin role. Passwords are stored in PostgreSQL as salted scrypt hashes. A browser
stays signed in for 30 days. Five wrong passwords lock an account for 5 minutes. To set a new password:

    cd backend && .venv/bin/python -m scripts.reset_password <username>

There is no page for adding more accounts yet. Scripts can use tokens, see `backend/.env.example`. Set `EVIDENTIA_COOKIE_SECURE=true` once the site
runs on HTTPS.

| Role | Can |
|---|---|
| viewer | See results and normalised events |
| analyst | Also open original records, upload, run engines, add notes, create reports |
| admin | Also delete datasets, retrain the model and read the audit log |

Not included: single sign-on, rate limiting apart from sign-in, encryption at rest, database migrations. Tables are created on first start.

## Tests

    cd backend && python -m pytest          # uses the evidentia_test database and wipes it
    cd frontend && npm test && npm run typecheck
    python e2e/demo_walkthrough.py --username NAME --password PASSWORD    # with Evidentia running

## Known limits

- Hours are evaluated in UTC. For another office zone, shift `business_start` and `business_end` in Settings.
- Unfamiliar addresses can only be recognised after 24 hours of history for an account.
- Model explanations show which inputs moved a score. They are not proof of cause.

## If something fails

| Message | Fix |
|---|---|
| The database is not reachable | Start PostgreSQL. If port 5432 is taken, change it in `docker-compose.yml` and `backend/.env` |
| Evidentia's backend is not running | Run `bash start.sh` again. If it stops, the reason is in `backend/backend.log` |
| Port 3000 or 8000 is already in use | Quit Terminal completely, then start again |
| Requests from ... are not allowed | The frontend runs on another address. Add it to `EVIDENTIA_CORS_ORIGINS` |

## Credits

The opening animation is [Glyph Portal](https://ktzm.dk) by Christian Katzmann, MIT licence. Its notice is kept in `frontend/components/ui/glyph-portal.tsx`.
