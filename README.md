# Seal — is your Supabase sealed?

**Try it:** https://popimpin.github.io/seal/ · built live at Supabase Builder Day Toronto, 2026-12-10.

<img src="docs/qr.png" width="180" alt="QR code to popimpin.github.io/seal">

**▶ [Watch the 66-second demo](https://popimpin.github.io/seal/demo.mp4)**: sign in → proof → RED → fix → GREEN, recorded on the live site ([`tests/record_demo.py`](tests/record_demo.py)).

Everyone here built a Supabase app tonight with an AI, and the AI assumed its policies were right.
Seal makes them prove it. Seal scans **your own** project. It proves the project is yours first, uses only
the publishable key, and never reads a row. You get red or green per table, plus the fix.

## How it works (30 seconds)
1. Sign in (GitHub, or continue anonymously).
2. Paste your project URL and **publishable** key. The key stays in your browser and is never stored.
3. Seal gives you one SQL snippet with a unique code. Run it in your SQL Editor. It proves you own the
   project and lists your public **table names** (no rows).
4. **Scan.** For each table Seal makes a `HEAD` request with `Prefer: count=exact` and reads only the row
   count. It never reads a body or a value.
   - `READABLE (N rows)` → red: anyone with your public key can read it. The fix is shown, ready to copy.
   - `NOTHING VISIBLE` → sealed **or** empty. Seal says so honestly.
   - `DENIED` → green.
   It also notes whether sign-up or anonymous sign-in is open, and which storage buckets visitors can see.
5. Apply the fix, **Re-scan**, and watch it go green. Then run the removal line to drop the proof function.

## Supabase pieces used
| Piece | Use |
|---|---|
| **Auth** | GitHub OAuth + anonymous sign-in. Each scan belongs to `auth.uid()`. |
| **Postgres + RLS** | `projects`, `scans`, `findings`, `attempts`: owner-only select, and no client writes at all. `board`: public read, written only by a trigger. RLS is on for every table. |
| **Edge Function `scan`** | JWT required. Guards run first, then the ownership proof, then the read-only probes. Results are written as the user's own rows. |
| **Realtime** | The live board on the page: *"Tonight: X apps scanned, Y leaks found, Z fixed"*. It shows counts only. |

## Hardening (each one has a check that fails first)
| Risk | Guard | Check |
|---|---|---|
| Scanning someone else's app | per-user, per-project proof code that must come back from *their* database | `tests/e2e_check.py` case 5: unproven → 403 |
| SSRF via the URL field | URL must exactly match `https://<20-char ref>.supabase.co` | case 1 → 400 |
| Someone pastes a secret key | `sb_secret_*` and `service_role` JWTs refused, never logged | cases 2, 3 → 400 |
| Hammering | 1 request / 10 s and 30 / hour per user, counted on **every** attempt (failed proofs too) | case 7 → 429 |
| Empty scan reads as safe | 0 tables found = `UNKNOWN`, never GREEN | caught live: the first run said GREEN on 0 tables |
| Our own app leaking | RLS + explicit grants | `tests/cross_user_check.py`: 41/41; `--negative` opens a table and the check FAILS |
| Key near-misses (`SB_SECRET_…`, blank, objects) | key guard is an **allowlist**: only `sb_publishable_…` or an anon-role JWT | `tests/nearmiss_check.py`: 22/22 refused live, including 16 URL tricks (userinfo, port, suffix domain, unicode dot, metadata IP). The first run found `SB_SECRET_` slipping past a denylist |
| Tampered CDN script / injected script | supabase-js pinned to 2.120.0 with SRI. Strict CSP allows only our project, jsdelivr and the hashed inline script | live run: full flow, 0 console errors |
| Shared venue IP | anonymous sign-in limit raised from 30 to 200 / hour / IP | Auth config |

Stored: table names, counts and fix text. **Not stored:** your key, or any row value.

**Honest limits:** a 0 count can't tell "sealed" from "empty". Seal sees what a *visitor* sees, not what a
signed-in stranger sees. Cross-user testing is v2.

## Run it yourself
```
supabase/migrations/20261210_001_schema.sql   # apply to your project
supabase functions deploy scan                # Edge Function (verify_jwt on)
docs/config.js                                # your project URL + publishable key
python tests/e2e_check.py                     # live end-to-end (needs a demo target: demo/seal_demo_target.sql)
python tests/cross_user_check.py [--negative]
deno test tests/guards_test.ts
```
