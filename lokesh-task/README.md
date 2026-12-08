# Lokesh's task — 5 minutes

Two files. Both already tested and passing.

## What this does

`/api/certificates` and `/api/remediations` are the only two of the backend's
17 endpoints with no tests. This adds tests for both, and fixes one real bug the
tests found.

**The bug:** `POST /api/certificates` returned `"certificates": len(body.certificates)` —
the number it was *sent*, not the number it actually stored. Entries without a
`cert_id` are skipped by a `continue`, so the count was wrong whenever one was
missing. It now counts what it writes.

## Steps

```bash
git clone https://github.com/Sai-Hiren/TEAM-ARGUS.git
cd TEAM-ARGUS
pip install -r requirements.txt
```

**1. Copy the test file in.** Put `test_backend_certificates.py` into `tests/`.

**2. Apply the one-line fix.** Open `backend/main.py`, find `def post_certificates`
(around line 380), and make these two changes:

Before:
```python
    stamp = now_iso()
    with db() as conn:
```
After:
```python
    stamp = now_iso()
    stored = 0
    with db() as conn:
```

Before:
```python
    return {"ok": True, "certificates": len(body.certificates)}
```
After:
```python
            stored += 1
    return {"ok": True, "certificates": stored}
```

Note the `stored += 1` is indented **inside** the `for c in body.certificates:`
loop, after the `conn.execute(...)` call. `main.py.patch` has the exact diff if
you'd rather read it that way.

**3. Run it.**

```bash
python -m pytest -q
```

Expect: `91 passed, 16 skipped, 1 xfailed`.

**4. Commit and push.**

```bash
git config user.name  "Lokesh Roshan"
git config user.email "THE-EMAIL-ON-YOUR-GITHUB-ACCOUNT"
git add backend/main.py tests/test_backend_certificates.py
git commit -m "Add backend tests for certificates and remediations"
git push origin main
```

The email must be the one on your GitHub account, or the commit won't be
credited to you. Find it at https://github.com/settings/emails

## Done

You'll appear in the repository's Contributors list within a few minutes.

## Verified

This was run before you got it:

```
tests/test_backend_certificates.py    6 passed
full suite                            91 passed, 16 skipped, 1 xfailed
```
