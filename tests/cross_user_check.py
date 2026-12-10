"""Our own app must not leak: cross-user + visitor probe against the LIVE seal project.
User A gets real rows (issue on the demo). Then, for every table:
  - visitor (publishable key only) reads -> only `board` may return rows
  - user B reads A's rows -> 0
  - user B / visitor insert, update, delete -> refused or 0 rows touched
Red-first: --negative opens `scans` to everyone for one probe and expects THIS check to FAIL, then closes it.
Never prints keys or row values. Exit 0 only if every case holds.
"""
import json, os, sys, time, urllib.request, urllib.error

H = os.path.expanduser("~/.config/ohm/")
SEAL_REF = "mldfxwsjwkfcbfthozgf"
SEAL = f"https://{SEAL_REF}.supabase.co"
PAT = open(H + "seal_pat").read().strip()
PUB = [k["api_key"] for k in json.load(open(H + "seal_keys.json")) if k["type"] == "publishable"][0]
DEMO_PUB = [k["api_key"] for k in json.load(open(H + "seal_demo_keys.json")) if k["type"] == "publishable"][0]
TABLES = ["projects", "scans", "findings", "attempts", "board"]

def req(method, url, body=None, headers=None):
    r = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json", "User-Agent": "seal-xuser", **(headers or {})})
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, None

def sql(q):
    return req("POST", f"https://api.supabase.com/v1/projects/{SEAL_REF}/database/query", {"query": q}, {"Authorization": "Bearer " + PAT})

def user():
    s, b = req("POST", SEAL + "/auth/v1/signup", {}, {"apikey": PUB}); assert s == 200, s
    return b["access_token"]

def H_(jwt=None):
    h = {"apikey": PUB, "Prefer": "return=representation"}
    if jwt: h["Authorization"] = "Bearer " + jwt
    return h

negative = "--negative" in sys.argv
results = []
def check(name, ok, detail=""):
    results.append(ok); print(("PASS " if ok else "FAIL ") + name + (" :: " + str(detail) if detail else ""))

a, bb = user(), user()
s, _ = req("POST", SEAL + "/functions/v1/scan",
           {"project_url": "https://tjgadfuztsluinkxkxvd.supabase.co", "anon_key": DEMO_PUB, "action": "issue"}, H_(a))
assert s == 200, ("issue for user A failed", s)
st, cnt = sql("select (select count(*) from public.projects) p, (select count(*) from public.attempts) a")
check("population: projects + attempts rows exist", st == 201 and cnt[0]["p"] >= 1 and cnt[0]["a"] >= 1, cnt)

if negative:
    sql("create policy zz_negative_open on public.scans for select to anon using (true); grant select on public.scans to anon;")
try:
    for t in TABLES:
        s, rows = req("GET", f"{SEAL}/rest/v1/{t}?select=*&limit=5", None, H_())
        n = len(rows) if isinstance(rows, list) else 0
        if t == "board":
            check(f"visitor reads board (public by design)", s == 200 and n == 1, f"{s} rows={n}")
        else:
            check(f"visitor reads {t} -> nothing", n == 0, f"{s} rows={n}")
        s, rows = req("GET", f"{SEAL}/rest/v1/{t}?select=*&limit=5", None, H_(bb))
        n = len(rows) if isinstance(rows, list) else 0
        if t != "board":
            check(f"user B reads {t} -> 0 rows of A's", n == 0, f"{s} rows={n}")
        for who, h in (("visitor", H_()), ("user B", H_(bb))):
            s, rows = req("POST", f"{SEAL}/rest/v1/{t}", {"id": 1} if t == "board" else {}, h)
            check(f"{who} insert {t} refused", s >= 400, s)
            s, rows = req("PATCH", f"{SEAL}/rest/v1/{t}?id=gt.0", {"id": 1} if t == "board" else {"owner": None}, h)
            touched = len(rows) if isinstance(rows, list) else 0
            check(f"{who} update {t} touches nothing", s >= 400 or touched == 0, f"{s} touched={touched}")
            s, rows = req("DELETE", f"{SEAL}/rest/v1/{t}?id=gt.0", None, h)
            touched = len(rows) if isinstance(rows, list) else 0
            check(f"{who} delete {t} touches nothing", s >= 400 or touched == 0, f"{s} touched={touched}")
    s, rows = req("POST", f"{SEAL}/rest/v1/rpc/refresh_board", {}, H_(bb))
    check("user B cannot call refresh_board", s >= 400, s)
finally:
    if negative:
        sql("drop policy if exists zz_negative_open on public.scans; revoke select on public.scans from anon;")

ok = bool(results) and all(results)
print(f"{sum(results)}/{len(results)} passed" + (" (NEGATIVE run: expected to FAIL)" if negative else ""))
sys.exit(0 if ok else 1)
