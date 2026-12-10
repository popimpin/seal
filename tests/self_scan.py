"""Seal scans itself: issue -> install proof in the seal project -> scan -> remove proof.
Prints the verdict per table. Never prints keys or row values."""
import json, os, sys, time, urllib.request, urllib.error
H = os.path.expanduser("~/.config/ohm/")
REF = "mldfxwsjwkfcbfthozgf"; SEAL = f"https://{REF}.supabase.co"
PAT = open(H + "seal_pat").read().strip()
PUB = [k["api_key"] for k in json.load(open(H + "seal_keys.json")) if k["type"] == "publishable"][0]
def req(m, u, b=None, h=None):
    r = urllib.request.Request(u, method=m, data=json.dumps(b).encode() if b is not None else None,
                               headers={"Content-Type": "application/json", "User-Agent": "seal-self", **(h or {})})
    try:
        with urllib.request.urlopen(r, timeout=60) as x: return x.status, json.loads(x.read() or b"null")
    except urllib.error.HTTPError as e: return e.code, e.read().decode()[:200]
def sql(q): return req("POST", f"https://api.supabase.com/v1/projects/{REF}/database/query", {"query": q}, {"Authorization": "Bearer " + PAT})
s, b = req("POST", SEAL + "/auth/v1/signup", {}, {"apikey": PUB}); jwt = b["access_token"]
hd = {"apikey": PUB, "Authorization": "Bearer " + jwt}
body = {"project_url": SEAL, "anon_key": PUB, "action": "issue"}
s, b = req("POST", SEAL + "/functions/v1/scan", body, hd); assert s == 200, (s, b)
st, _ = sql(b["proof_sql"]); assert st == 201, st
sql("notify pgrst, 'reload schema';")
try:
    time.sleep(12)
    s, b = req("POST", SEAL + "/functions/v1/scan", {**body, "action": "scan"}, hd)
    print("status", s, "verdict", b.get("verdict") if isinstance(b, dict) else b)
    for t in (b.get("tables") or []):
        print(f"  {t['table']:10s} {t['status']:16s} rows={t['row_count']}")
    if isinstance(b, dict):
        print("  auth:", b["auth"]["note"]); print("  storage:", b["storage"]["note"])
finally:
    st, _ = sql("drop function if exists public.seal_proof();")
    st2, left = sql("select count(*) n from pg_proc where proname='seal_proof'")
    print("proof removed:", st == 201 and left[0]["n"] == 0)
