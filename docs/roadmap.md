# SurfaceLens Roadmap

Living document. Update the checkboxes in every PR that finishes a task.
Window: about 12 weeks, 3 members. Owners: M1 = discovery, M2 = analysis (OpenAPI, normalization, correlation, classification, risk), M3 = backend, graph, dashboard.

## Guiding rules
- SurfaceLens is a visibility and correlation tool, not a vulnerability scanner.
- Every finding keeps its evidence. Labels like "Shadow candidate" must be explainable.
- Keep single-source findings, with lower confidence.
- OpenAPI is optional input, never required.
- Only scan authorized targets. The local Docker target is the default.
- Deterministic pipeline first. No AI/LLM features until the MVP works.
- Do not build the dashboard before the data pipeline works.
- Nobody commits directly to `main`. Issue, then feature branch, then PR, then review, then merge.

## Status snapshot
Done: repo, venv, structure, Finding model, path helpers, tests, Docker test target, ground-truth answer key, HTTP probe, JS extractor.
In progress: None.
Next: Playwright crawler, then hand-off of fixtures to M2 and M3.

---

## Phase 0: Foundation (DONE)
- [x] GitHub repo created, collaborators added
- [x] Python venv and requirements.txt
- [x] Folder structure
- [x] `Finding`, `Evidence`, `Source`, `Environment` models
- [x] `normalize_path` and `extract_version` with unit tests
- [x] First commit and push
- [ ] Team meeting: everyone clones, builds venv, runs pytest and the Docker target
- [ ] Schema lock: all three approve `finding.py` (changes after this need all three)

## Phase 1: Test environment (MOSTLY DONE)
- [x] Docker FastAPI target with documented, undocumented-method, legacy, newer-version, shadow, protected (401), JS-only, dead-reference and benign endpoints
- [x] `openapi.yaml` listing only the official inventory
- [x] `static/app.js` with plain, variable-built and dead references
- [x] `docs/ground-truth.md` answer key
- [ ] Add a second container: staging service on port 8001 (for environment-exposure tests)
- [ ] Add hard cases: path differing only in letter case, trailing-slash variant, redirect (301/302), 403 endpoint, endpoint with query parameters
- [ ] Update ground-truth.md for every new endpoint

## Phase 2: Basic discovery (M1)
- [x] HTTP probe: request candidate paths, output `Finding` objects with status and evidence
- [x] Record the HTTP method per finding, and keep 401/403 responses (do not keep only 200)
- [ ] Scope guard: allowlist of authorized targets, refuse anything else
- [ ] DNS collector with dnspython (low value on localhost, so do it last)
- [ ] Save sample output to `tests/fixtures/` for M2 and M3
- Done when: probe output matches ground-truth.md for every path in its seed list.

## Phase 3: Application discovery (M1, M2 reviews)
- [x] JS extractor: find API paths in JavaScript text (plain strings first)
- [x] Handle paths built from variables (`API_BASE + "/mobile/settings"`)
- [ ] Playwright crawler: load pages, capture network requests and JS files
- [ ] Verify discovered candidates by probing them (confirms live vs dead references)
- Done when: all JS-only endpoints are found and `/api/promo/banner` is reported as a dead reference, not a live API.

## Phase 4: Normalization and OpenAPI (M2)
- [ ] Normalize hosts, paths, methods, trailing slashes, query parameters
- [ ] Path templates: `/api/users/5` and `/api/users/{id}` count as the same endpoint
- [ ] Deduplicate findings while preserving every piece of evidence
- [ ] OpenAPI parser (YAML and JSON): documented inventory as a list of (method, path)
- [ ] Documented-vs-observed comparison
- Done when: the comparison reproduces the "In openapi.yaml?" column of ground-truth.md.

## Phase 5: Correlation and classification (M2)
- [ ] Merge observations from different sources into one endpoint-level finding
- [ ] Add a `confidence` field to `Finding`, rising with independent corroborating sources
- [ ] Shadow candidate: reachable and absent from the inventory
- [ ] Legacy candidate: older version reachable while a newer one exists
- [ ] Documentation drift: documented-not-observed, observed-not-documented, undocumented method
- [ ] Environment heuristic: dev, staging, test, beta, production, else unknown
- Done when: classification results match the "Expected SurfaceLens result" column.

## Phase 6: Risk prioritization (M2, with M1 and M3)
- [ ] Explainable exposure score from: public reachability, environment, documentation status, legacy status, auth observation (401/403), number of independent sources
- [ ] Every score ships with a plain-language reason list
- [ ] Document it as an exposure-prioritization score, not a vulnerability severity
- [ ] Benign endpoints like `/health` must score low

## Phase 7: Graph and backend (M3)
- [ ] NetworkX graph: domain, host, endpoint, environment, source, finding nodes
- [ ] FastAPI backend: start scan, list scans, fetch results
- [ ] Persistence: SQLite first, with scan history
- [ ] Build against fixture JSON from `tests/fixtures/` until real pipeline output exists

## Phase 8: Dashboard and report (M3, all review)
- [ ] Minimal dashboard first (Streamlit is faster than React): findings table, filters, severity badges
- [ ] Graph view
- [ ] HTML or PDF report with evidence for each finding

## Phase 9: Testing and evaluation (everyone)
- [ ] Regression tests running against the Docker target
- [ ] Accuracy table: found vs expected, from ground-truth.md
- [ ] False-positive and false-negative analysis, with explanations
- [ ] End-to-end demo script
- [ ] Final documentation: architecture, data model, discovery, correlation, testing

---

## Suggested timeline
| Weeks | Focus |
|---|---|
| 1 | Foundation, team setup, schema lock, HTTP probe |
| 2-3 | JS extractor, crawler, scope guard, richer test target |
| 3-5 | Normalization, OpenAPI parser, comparison (in parallel with discovery) |
| 5-7 | Correlation, classification, confidence |
| 7-8 | Risk score |
| 6-9 | Graph, backend, persistence (in parallel) |
| 9-10 | Dashboard and report |
| 11-12 | Testing, evaluation, documentation, demo rehearsal |

## Cut-lines if time runs short (cut from the top)
1. Dashboard polish (keep a plain table and the report)
2. DNS and certificate-transparency collector (not useful on the local target)
3. Playwright crawler (keep the JS extractor)
4. PDF export (keep HTML)
5. Staging container
Never cut: Finding model, probe, JS extractor, OpenAPI comparison, correlation, classification, ground-truth evaluation.

## Risks
| Risk | Mitigation |
|---|---|
| Schema changes break teammates' code | Schema lock, change by PR with all three approvals |
| One person becomes the only expert on a module | PR review rotation, everyone demos their own module |
| Playwright setup problems | Do the JS extractor first, crawler second |
| Scanning something unauthorized | Scope guard plus a team rule: local target only |
| Overbuilding the dashboard | Dashboard only after pipeline output is stable |
| Windows/OneDrive sync issues with `.venv` | Keep the repo in a plain folder like `C:\Projects` |

## Definition of done for any task
- Code merged to `main` through a reviewed PR
- Unit test added or updated
- Behavior checked against ground-truth.md where relevant
- Docs updated if the data model or workflow changed
- Roadmap checkbox ticked