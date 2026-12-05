# ARGUS backend

The HTTP API the dashboard reads from in `?mode=api` and the agents post to via
`agents/common/backend.py`.

FastAPI + SQLite. One file of code, one file of database, no server to install.

## Run it

```bash
pip install -r requirements.txt
uvicorn backend.main:app --reload --port 8000
```

On first run, if `ARGUS_API_KEY` is not set, a key is generated into
`backend/.api_key` (gitignored) and printed once:

```
[argus] no ARGUS_API_KEY set — generated one in backend/.api_key
[argus] key: argus-xxxxxxxxxxxxxxxxxxxxxxxx
```

Load it with real scan data:

```bash
export ARGUS_API_KEY=$(cat backend/.api_key)
curl -X POST -H "X-API-Key: $ARGUS_API_KEY" localhost:8000/api/seed
# {"ok":true,"certificates":25,"findings":17,"score":59}
```

Open the dashboard against it:

```
dashboard/index.html?mode=api
```

It will prompt for the key once and keep it in `localStorage`.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | liveness probe, no key required |
| `POST` `GET` | `/api/audit-events` | append / list audit events |
| `GET` | `/api/audit-events/verify` | re-walk the hash chain, report the first break |
| `POST` `GET` | `/api/findings` | post a scan's findings / list them |
| `PATCH` | `/api/findings/{id}` | change a finding's status |
| `POST` `GET` | `/api/certificates` | store / list scanned certificates |
| `GET` | `/api/health-scores/latest` | most recent score + breakdown |
| `GET` | `/api/health-scores` | score history, oldest first |
| `POST` `GET` | `/api/approvals` | request / list remediation approvals |
| `POST` | `/api/approvals/{id}/decision` | `approved` or `rejected` |
| `POST` `GET` | `/api/incidents` | open / list incidents |
| `GET` | `/api/remediations` | remediation step state |
| `POST` | `/api/seed` | scan the bundled sandbox and load it |

Every route except `/api/health` requires `X-API-Key`.

## The audit chain

Each event stores `prev_hash` and `hash`, where

```
hash = sha256(prev_hash + canonical_json(event))
```

`GET /api/audit-events/verify` recomputes the whole chain. Editing a row
directly in SQLite breaks it:

```console
$ curl -s -H "X-API-Key: $ARGUS_API_KEY" localhost:8000/api/audit-events/verify
{"valid":false,"events":4,"broken_at":1,"reason":"stored hash does not match recomputed hash"}
```

This closes the gap noted in `tests/BUG_REPORTS.md` **BUG-005**: because the head
hash now lives in the database rather than in the flat file, truncating the tail
is detectable by comparing the stored head against a separately held value.

## Design notes

- **SQLite, not Postgres.** This is a demo. One file, no daemon, works offline.
- **CORS is open.** The dashboard is served from a different origin (`file://` or
  GitHub Pages), so it must be. Auth is still enforced by the API key.
- **Rejections close the incident.** Approvals leave it open so a later `verify`
  step can close it.
- **No model anywhere.** The backend stores and serves what the deterministic
  pipeline computed.
