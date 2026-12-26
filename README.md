# Agent Search Engine

A small search engine for AI agents, built for Hack the Flame 2.0 by team Python Patakas. It hands an agent the right piece of a page instead of the whole page.

## Calls

| Endpoint | Returns |
|---|---|
| `POST /find` | Ranked links with a date, a trust score and why each fits |
| `POST /inspect` | An outline of a page and any warnings |
| `POST /open` | One requested slice |

The contract is `agent-search/1`, described in the [benchmark guide](https://hack.produck.dev/flame/benchmark).

## Run

Needs Python 3 and a [Tavily](https://tavily.com) API key.

```bash
pip install -r requirements.txt
export TAVILY_API_KEY=your_key
python server.py --port 8787
```

Test with `python -m unittest discover tests`. To run the benchmark, download `run-benchmark.sh` from the guide.

## How it works

- Tavily for web search, or the benchmark's own site search when one is given
- Pages split into slices, ranked with BM25
- Hidden text and planted instructions removed, with quoted attacks kept in articles about them
- Login walls reported instead of returned as content
- PDFs read with pypdf, tables cleaned
- Role-aware ranking, with list and affiliate pages ranked lower

## Results

The first practice run solved 1 of 14 tasks. Fixes followed from that run's log.

## Limits

- Planted-instruction detection is pattern-based and will miss rewordings.
- Some role keywords are hand-picked.
- Login support is basic and not yet confirmed against the benchmark.
- No page watching and no claim judging.

## How we used Produck

We used Produck's open-source [`user-alignment` skill](https://github.com/tryproduck/produck-skills/tree/main/skills/user-alignment) to write the [product spec](docs/prds/agent-search-engine.md), after the first version of the engine. We did not install the Produck plugin or use its MCP server.

## AI assistance

The code and documents were written with Claude.
