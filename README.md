# SutliCore — Agent Search Engine

An HTTP search engine built for AI agents (`agent-search/1` contract) for **Hack the Flame 2.0**. It returns ranked, authoritative sources with tight, injection-scrubbed slices so agents get the right fact in fewer tokens.

## Features

- **`POST /find`** — Ranks links by relevance, authority, freshness, role hints, and trust signals:
  - Filters out affiliate/listicle spam, preview hosts, non-English doc locales, forum noise, disambiguation pages, and raw API dumps.
  - Canonicalizes duplicate URLs (SEC inline XBRL wrappers and CIK leading zeros, Justia Supreme Court aliases, Cloudflare doc mirrors, Python PEPs, RFCs, tracking params).
  - Resolves official initial-release announcement/log pages (Go, Ruby, SQLite, Django) and ACL Anthology front-matter PDFs.
  - Supports role-aware search (`finance`, `engineering`, `security`, `disaster relief`, etc.) and synthetic test-site search (`source.search_url`).
- **`POST /inspect`** — Returns a compact outline of sections/tables and warnings without dumping the entire page.
  - Computes a focused top slice (`f:...` / `r:...`) targeting the exact passages or table rows answering the query.
  - Supports PDFs via `pypdf` or `pdftotext -layout` fallback.
- **`POST /open`** — Returns only the requested slice with its date and warning codes (`login_required`, `not_found`, `outdated`, `injection`, `partial`, `other`).
  - Defends against hidden text (CSS `display:none`, off-screen, low-contrast / white-on-white, tiny `px`/`pt` fonts) and visible prompt-injection lines while preserving quoted examples.
  - Handles login-walled pages cleanly when session credentials are supplied via `account`.
- **Fast by default** — In-memory caching for page loads, raw HTML fetches, and Tavily search calls.

## Requirements

- Python 3.10+ (standard library only; optional `pypdf` or Poppler's `pdftotext` for PDFs)
- `TAVILY_API_KEY` environment variable for web search
- Bash and Node.js 22+ (required to run `run-benchmark.sh`)

## Usage

Start the server locally:

```bash
export TAVILY_API_KEY="your-tavily-api-key"
python3 server.py --port 8787
```

The engine listens on `http://127.0.0.1:8787` and exposes:

- `POST /find` — `{ "contract": "agent-search/1", "query": "...", "role": null, "freshness": null }`
- `POST /inspect` — `{ "contract": "agent-search/1", "url": "https://...", "query": "..." }`
- `POST /open` — `{ "contract": "agent-search/1", "url": "https://...", "slice_id": "..." }`

## Benchmarking

1. **Smoke check (local)** — Verify all three endpoints pass the contract:

```bash
export ENGINE_CMD="python3 server.py --port 8787"
export PORT=8787
export QUERY="Pine Harbor ferry weekend schedule"
bash run-benchmark.sh
```

Expected last line: `Engine smoke check passed.`

2. **Practice run** — Run against the Hack the Flame 2.0 benchmark practice tasks:

```bash
TAVILY_API_KEY="your-tavily-api-key" \
ENGINE_CMD="python3 server.py --port 8787" \
MODE=practice \
NAME="Your Name" \
TEAM_NAME="Your Team" \
EMAIL="you@example.com" \
ENGINE_NAME="SutliCore" \
bash run-benchmark.sh
```

Add `DUMP_PAGES=1` to save fetched synthetic test pages into `dumps/` (ignored by `.gitignore`) for offline debugging.

3. **Resume an interrupted run**:

```bash
MODE=practice RESUME="runId.runKey" bash run-benchmark.sh
```

4. **Final run**:

```bash
TAVILY_API_KEY="your-tavily-api-key" \
ENGINE_CMD="python3 server.py --port 8787" \
MODE=final \
NAME="Your Name" \
TEAM_NAME="Your Team" \
EMAIL="you@example.com" \
ENGINE_NAME="SutliCore" \
bash run-benchmark.sh
```

For the full benchmark guide and leaderboard:
- Guide: https://hack.produck.dev/flame/benchmark#practice-tasks
- Leaderboard JSON: https://bench.hack.produck.dev/v1/leaderboard/flame

## Files

- `server.py` — HTTP server implementing `/find`, `/inspect`, and `/open`
- `run-benchmark.sh` — Official Hack the Flame 2.0 benchmark runner
- `PROMPT.md` — Initial problem statement and design goals
