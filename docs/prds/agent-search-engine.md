# Agent Search Engine PRD

Structured with Produck's `user-alignment` PRD template.

**Status:** In Progress | **Owner:** Aaditya (Python Patakas) | **Date:** 2026-12-26 | **Implementing agent:** Claude

## 1. Raw request

> I'm building a search engine for agents at Hack the Flame 2.0. It should hand an agent the right piece of the right page, fast.

## 2. Aligned understanding

An agent asking a question should get a small, correct, safe piece of a source, with its date, and be told plainly when something could not be read.

| Persona | Goal | Pain point |
|---|---|---|
| AI agent and the person relying on it | A correct, sourced answer | Huge pages, planted orders, stale or spam sources |

## 3. Goals, non-goals, metrics

- G1: Return only the slice needed.
- G2: Never pass on instructions planted in a page.
- G3: Say when a page is blocked or unreadable.
- NG: Judging claims with an LLM, page watching, a web crawler of our own.

| Metric | Threshold | Measurement |
|---|---|---|
| Tokens against the full page | at least 70% fewer, answer still exact | outline and slice token counts |
| Benchmark tasks solved | better than the 1 of 14 baseline | practice run |

## 4. Scope

| Priority | Requirement |
|---|---|
| P0 | `/find`, `/inspect`, `/open` matching `agent-search/1` |
| P0 | Remove hidden and planted instructions; report login walls |
| P1 | PDF and table reading; source and role ranking |
| P2 | Logged-in reading |

## 5. Acceptance criteria

- WHEN a page hides instructions THEN the engine SHALL drop them and add a warning.
- WHEN a visible line orders an AI agent about AND the page is not quoting it THEN the engine SHALL drop the line.
- IF only a sign-in wall comes back THEN the engine SHALL return no slices and a `login_required` warning.
- GIVEN a long page WHEN one section is opened THEN only that slice SHALL return.

## 8. Do not do

- Do not log account values or API keys.
- Do not send login details to a different host.
- Do not hardcode answers to practice tasks.

## 9. Phases

1. Three endpoints and local smoke check: done.
2. Fix failures from the practice run: done, awaiting a second run.
3. Login format and multi-page answers: open.

## 12. Risks and open questions

| Risk or question | Mitigation |
|---|---|
| The benchmark's `account` format is unknown | Log field names only, then adjust |
| Pattern filters remove real content | Keep quoted examples; test both cases |
| Search credits or rate limits run out | Check the Tavily dashboard before the final |
