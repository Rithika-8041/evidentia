# Architecture

```mermaid
flowchart LR
  subgraph UI["Next.js frontend"]
    P["Simple view: upload and report<br/>Detailed view: Dashboard, Data Explorer, Investigation,<br/>Comparison, Assistant, Reports, Settings"]
  end
  subgraph API["FastAPI backend"]
    ING["Ingestion<br/>validate, normalise, split off labels"]
    GEN["Synthetic generator"]
    CTX["Behavioural context<br/>shared by both engines"]
    A["Engine A: baseline<br/>rules, time-window groups"]
    B1["Engine B: Evidentia<br/>rules + ML scores"]
    B2["Correlation<br/>scored relationships"]
    B3["Reconstruction<br/>incident selection"]
    INV["Incident narrative<br/>facts, interpretations, unknowns"]
    EVAL["Evaluation"]
    AST["Assistant<br/>retrieve, answer, verify"]
    REP["Reports<br/>PDF, JSON"]
    FLOW["Flow analysis<br/>own features and models"]
  end
  subgraph DB["PostgreSQL"]
    RAW[("raw records")]
    EVT[("events")]
    GT[("ground truth")]
    RES[("runs, alerts, incidents, links")]
    FL[("flows, flow labels")]
  end
  LLM["Optional language model<br/>Ollama, Hugging Face, LoRA"]

  P <-->|REST| API
  GEN --> ING
  ING --> RAW & EVT & FL
  ING -->|labels only| GT
  EVT --> CTX
  CTX --> A --> INV
  CTX --> B1 --> B2 --> B3 --> INV
  INV --> RES
  RES --> EVAL
  GT -->|evaluation only| EVAL
  RES --> AST
  EVT --> AST
  AST <-.-> LLM
  RES --> REP
  RAW --> REP
  FL --> FLOW
```

## How leakage is prevented

1. `normalise_rows` moves label columns out of the record before anything is stored in `events` or `raw_records`.
2. Engines receive `EventRecord` objects, which have no label field. They are pure functions without database access.
3. The model is trained on separate synthetic logs whose seeds the generator refuses to users.
4. Whole logs go to training, validation or test, so one incident can't be on both sides.
5. A test fails if any module other than ingestion and evaluation uses the ground-truth table.

## Shared parts, and what differs

Both engines use the same behavioural context (new address, after hours, sensitive resource) and the same rules.
In logs that contain no address at all, such as Windows domain logs, the source computer takes the address's place.
Without that shared basis, a difference in scores could simply mean that one engine had less information.

| | Baseline | Evidentia |
|---|---|---|
| Event decision | Any rule fires | 85% model probability, 15% combined rules, threshold 0.5 |
| Grouping | Same source address (or account), gap up to 30 min | Relationship score of at least 0.6 |
| Raising an incident | Highest rule severity | Group confidence of at least 0.65 |
| Explanation | Rule text | Rule text, model drivers, a reason for every link |

## Relationship score

| Evidence | Weight |
|---|---|
| Same address (x 0.2 if it is a shared gateway) | 0.35 |
| Same account | 0.30 |
| Close in time, falling to 0 at 90 min | up to 0.20 |
| Same device | 0.15 |
| Meaningful order, such as failure then success | 0.15 |
| Related resources | up to 0.10 |
| Same account from a different address and device | -0.25 |

Two events need at least one shared account, address or device. Time alone never links them. Events below the alert
threshold can join an incident as context through their single strongest link, so they can't chain two incidents together.
The maximum is 1.25, so the score is a sum of evidence and not a probability.

## Folder guide

| Path | Purpose |
|---|---|
| `backend/app/ingestion`, `normalisation` | Files in, common events out |
| `backend/app/synthetic` | Log generator |
| `backend/app/detection` | Context, rules, features, model, both engines |
| `backend/app/cases` | The simple view: several files in, one report out |
| `backend/app/correlation` | Relationship scoring |
| `backend/app/investigation` | Running engines, narratives, retrieval, record-based answers |
| `backend/app/assistant` | Model providers and answer verification |
| `backend/app/evaluation` | Metrics and comparison, the only reader of ground truth |
| `backend/app/flows` | CIC-IDS2017 and UNSW-NB15 |
| `backend/app/reporting`, `security`, `api`, `database` | Reports, access control, routes, tables |
| `frontend/app`, `components`, `hooks`, `services`, `types` | Pages and their building blocks |
| `ml_lab` | LoRA fine-tuning experiment |
