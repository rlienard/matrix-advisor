# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Project

Matrix Advisor proposes Cisco TrustSec SGACL contracts from observed NetFlow/IPFIX traffic so that an
SD-Access matrix can be switched to default-deny without breaking legitimate flows. A human approves
every change before it is written to Cisco ISE. Companion demo of the Cisco Live session BRKENS-3810
("How to Adopt Zero Trust using SD-Access and Default-Deny without Tears", Raphael Lienard).

Data path: switches → GoFlow2 (JSON file) → ingest (orient flows, IP → SGT) → DuckDB aggregates
(+ Parquet archive of raw flows) → advisor (coverage vs ISE matrix, extend/reuse/new) → LLM (risk +
justification) → FastAPI → React UI → approval → re-read cell → write to ISE.
Details: `docs/architecture.md`. Session context and design history: README and this file.

## Layout

```
backend/matrix_advisor/
  config.py            YAML config + secrets (env vars > secrets.json 0600); never write secrets to YAML
  i18n.py              FR/EN API messages (Message keys, rendered in ui.language)
  store.py             DuckDB schema and queries (flow_minutes 7 days, pair_daily, proposals, audit)
  ingest/              goflow.py (tail NDJSON, orient), resolver.py (IP→SGT), pipeline.py (loop)
  ise/                 client.py (ERS + OpenAPI), pxgrid.py (pxGrid 2.0 + STOMP, secondary node), service.py
                       (cache, reconcile), certs.py (pxGrid client certificate, ISE chain, <data>/certs)
  policy/              acl.py (SGACL parse/validate), matrix.py (coverage), impact.py (shared-contract impact)
  agent/               advisor.py (proposals), risk.py (heuristics), llm.py (providers + IP guard), prompts.py,
                       actions.py (approve/reject/edit and ISE writes)
  profile.py           administrator profile: user name (audit actor), e-mail, picture, passkeys (<data>/profile.json)
  api/                 routes.py (REST), auth.py (single admin, signed cookie, password hash), profile.py (user menu),
                       passkeys.py (WebAuthn, host taken from the request)
  ops.py               Prometheus /metrics (MA_METRICS_TOKEN) and scheduled backups (MA_BACKUP_*)
  main.py              wiring, background workers, static UI
backend/tests/         pytest; test_workflow.py runs the full flow against the ISE simulator, test_pxgrid_ws.py the
                       STOMP subscription; fixtures/acl_parity.json is shared with frontend/tests
frontend/src/          React + TS: components/{Dashboard,Sankey,Trend,PairPanel,Settings,Header,UserMenu,Profile,Login}.tsx,
                       Account.tsx (forms shared by Profile and Setup), Setup.tsx (first-run wizard), Tour.tsx,
                       SystemDiagram.tsx (animated SVG),
                       webauthn.ts (passkeys),
                       acl.ts mirrors policy/acl.py for live feedback, messages.ts + i18n.tsx (FR/EN, useI18n)
simulators/ise_sim/    fake ISE (ERS, deployment nodes, pxGrid REST + STOMP pubsub, /sim/conflict|session|reset|state)
simulators/flowgen/    IPFIX generator with the demo scenarios (no dependencies; --sgt adds CTS group tags)
deploy/                config templates (example, demo, lima), goflow2/mapping.yaml, lima/lima-demo.sh,
                       tls/ (Caddy HTTPS override), prometheus/ (scrape config, alert rules); see docs/operations.md,
                       lima/update.sh (continuous deployment of main in the VM)
```

## Commands

```bash
# backend
cd backend && pip install -e ".[dev]"
pytest -q                                  # must stay green
ruff check matrix_advisor tests ../simulators
MA_CONFIG=/path/to/config.yaml matrix-advisor   # API on :8000 (MA_STATIC_DIR=frontend/dist to serve the UI)

# frontend (dev server proxies /api to :8000)
cd frontend && npm install && npm run dev
npm run build                              # runs tsc -b, must type-check
npm test                                   # acl.ts parity cases (shared with backend/tests/fixtures/acl_parity.json)

# local end-to-end without Docker
cd simulators/ise_sim && uvicorn ise_sim:app --port 9060
goflow2 -listen netflow://:4739 -format json -transport file -transport.file /tmp/goflow2.ndjson \
  -mapping deploy/goflow2/mapping.yaml
python simulators/flowgen/flowgen.py --collector 127.0.0.1:4739 --speed 5
# config: openapi.base_url / pxgrid.base_url = http://127.0.0.1:9060, learning_days: 0,
#         collector.input_file = /tmp/goflow2.ndjson, allowed_exporters: [127.0.0.0/8]

# Docker demo
MA_CONFIG_TEMPLATE=/app/deploy/config.demo.yaml docker compose --profile demo --profile llm up -d --build
# macOS + Lima: ./deploy/lima/lima-demo.sh (Ollama runs natively on the Mac, reached via host.lima.internal)
```

## Invariants (do not break)

- **No IP address ever reaches the LLM.** IP → SGT resolution happens before the advisor; prompts carry
  SGT names, ports, counts and timing only. `llm.assert_no_ip` must run on every payload. `send_ip_addresses`
  is `Literal[False]` on purpose.
- **ISE is the source of truth.** The matrix cache is rebuilt from ISE (periodic, on pxGrid notification,
  after each write). Never trust the cache for a write: `actions.approve` re-reads the cell and compares its
  fingerprint with the one stored at proposal time; on mismatch return 409 and write nothing unless `merge`.
- **Shared contracts:** changing an existing SGACL defaults to a clone (`<prefix><base>_<src>`); in-place
  modification only when `impact_of_change` finds no observed traffic of another pair that would be denied.
- **Cell status:** new cells get `MONITOR` (write_mode monitor) or `ENABLED` (enforce); existing cells keep
  their status. Never downgrade an enforced cell.
- **Heuristic risk is a floor:** the LLM can raise risk, never lower it. If the LLM fails, keep the heuristic
  proposal (the app must work with no LLM at all).
- **Ownership:** created/cloned SGACLs carry `ise.sgacl_prefix` (default `MA_`); every decision is audited.
- **Secrets:** never in YAML, logs, API responses (masked as `********`) or the LLM payload.
- **No silent writes:** nothing is written to ISE without an explicit approval from the UI/API.
  The only write outside proposals is the import of a generated pxGrid certificate into the ISE trusted
  store, on an explicit click with the option on; it is audited.
- **Unknown (SGT 0):** unclassified addresses (Internet included) resolve to SGT 0. Towards it, proposals
  are permissive (`Permit IP`) only when `ise.egress_firewall` is on; read-only contracts are cloned, never
  modified.

## Workflow

- Never push to `main`. Every change, documentation included, goes on a branch (`claude/<topic>`) and
  through a pull request that the author reviews and merges. Run the backend and frontend checks above
  before opening it.
- The Lima test VM deploys `main` continuously (`deploy/lima/update.sh`, systemd user timer installed by
  `lima-demo.sh`): a change reaches it a few minutes after its PR is merged, once CI is green on `main`.

## Conventions

- Code, comments, README, commit messages: **English**. UI strings and user-facing API messages exist in
  **French and English**. French is the default and the reference wording (e.g. « Hors ligne » without hyphen,
  « En ligne », « Cisco ISE : En ligne (synchro …) »). UI text lives in `frontend/src/messages.ts` (`en` is
  type-checked against `fr`); API messages in `backend/matrix_advisor/i18n.py` (`Message(key, …)`). The language
  is one global setting, `ui.language` (« Mon profil », not in the settings), returned by `/api/auth/me` for the UI and
  used to render API messages and to write proposal justifications (LLM and heuristics); there is no
  per-browser switch and no separate justification language (a legacy `llm.language` is migrated on load).
  Each proposal records its `features.language`. `Advisor.refresh_open` (end of every advisor run, woken on a
  language change and when the LLM comes back) re-analyses pending proposals written in another language or
  without the LLM, and only translates decided ones (`prompts.translate_prompt`; risk/recommendation unchanged).
  A model-written text is never replaced by heuristics: it waits for the LLM. Writes use
  `store.save_proposal_if_unchanged` so an approval made while the model answers is never overwritten.
- Keep `frontend/src/acl.ts` and `backend/matrix_advisor/policy/acl.py` behaviourally identical, messages included
  in both languages; a change to either needs a case in `backend/tests/fixtures/acl_parity.json` (optional `"lang"`),
  which both test suites assert.
- UI look: dark theme inspired by Cisco Cloud Control (Magnetic `onecd-dark` tokens in `styles.css`:
  page `#0F1214`, card `#171B20`, primary `#649EF5`, ok `#4CBF7F`, Inter). No Cisco logo or product name:
  this is not an official Cisco product.
- Settings UX (validated in the mockup): ISE in three sub-tabs (Cluster ISE / pxGrid / Options avancées);
  one test button per page, and a status line per page where the latest event (test, save, resync)
  replaces the previous message; saving tests the service of the current page only; the cluster is
  scanned on save; the model list is refreshed whenever the dropdown opens; no temperature, IP toggle
  or config.yaml preview in the UI. Header: one aggregated « Services » pill (opens the settings).
  Dashboard: bulk select/approve/reject of pending proposals, the panel closes after a decision;
  Sankey with thin start/end bars coloured per ribbon, solid semi-transparent ribbons, rejected red,
  partially covered blue.
- Setup wizard: opens by itself only on a first run (no database yet: `profile.json` `setup: pending`), until
  completed or skipped; always available from the user menu. Its connection steps are the settings pages in
  guided mode (`Settings` prop `guide`, fields listed in `GUIDE_FIELDS`), not a second implementation.
  The simulator base URLs show there only when set. Animations stop for `prefers-reduced-motion`.
- Login: password only until a passkey exists for the host; then the passkey is the primary button and the
  password sits under « Autres options », unfolded if the passkey fails.
- UX decisions already validated with the author: SGACL editor locked by default ("Modifier" →
  "Valider la modification" / "Annuler"); approve disabled while editing; the clone/in-place choice appears
  only after "Valider la modification"; once cloned, show the clone name with « Cloné à partir de : … ».
- Add a test for every behaviour change in `policy/`, `agent/actions.py` or the API.
- Python 3.11+, line length 110, ruff clean. TypeScript strict, no unused locals.

## Known gaps / to verify against a real ISE

- ERS paths and JSON wrappers (`Sgt`, `Sgacl`, `EgressMatrixCell`), `/api/v1/deployment/node`, pxGrid control
  and REST calls were written from knowledge of ISE 3.x, not checked against official docs: validate in a lab.
- pxGrid websocket (STOMP) subscription is tested only against the simulator, whose topics and message bodies are
  approximations (SGACL and egress cell changes share `securityGroupAclTopic`): check frames on a real ISE.
- ISE staging matrix / workflow mode is not driven by the API (`write_mode: monitor` is the substitute);
  policy push to devices is left to the ISE admin.
- GoFlow2 has no Parquet output (JSON/protobuf only); the backend writes Parquet itself.
- SGT in flow records: `deploy/goflow2/mapping.yaml` assumes NetFlow v9 fields 34000/34001 and IPFIX
  enterprise elements 1232/1233 with PEN 9 (verified with flowgen `--sgt` + GoFlow2 2.2.7 only): capture
  a real switch export to confirm.
- ISE trusted-certificate import (`POST /api/v1/certs/trusted-certificate/import`, fields
  `trustForClientAuth`, `allowBasicConstraintCAFalse`…) is written from the ISE 3.x OpenAPI model and
  tested only against the simulator: check field names, required admin role and response in the ISE
  Swagger. pxGrid client approval stays manual unless auto-approve is enabled in ISE.
- Unknown is assumed to be SGT 0 (looked up by value) and `Permit IP` is found by content (`permit ip`,
  read-only first): check the names of the built-ins on the target ISE.
- Docker images and the Lima script have not been built/run yet; check arm64 availability of
  `netsampler/goflow2` on Apple Silicon.
- Roadmap: multiple matrices.
