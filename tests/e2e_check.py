"""End-to-end check against the LIVE seal function, red-first.
Reads keys from ~/.config/ohm/seal_* (never printed). Exit 0 only if every case holds.
  1 bad URL refused (400)            2 secret key refused (400)        3 service_role JWT refused (400)
  4 no JWT refused (401)             5 foreign project unproven -> 403 6 demo proven -> guestbook READABLE 4, orders not readable
  7 second request within 10 s -> 429   8 after fix on demo -> GREEN, board counts fixed
"""
import json, os, sys, time, urllib.request, urllib.error

H = os.path.expanduser("~/.config/ohm/")
SEAL = "https://mldfxwsjwkfcbfthozgf.supabase.co"
DEMO_REF = "tjgadfuztsluinkxkxvd"
DEMO = f"https://{DEMO_REF}.supabase.co"
PAT = open(H + "seal_pat").read().strip()
def keys(n): return json.load(open(H + n + "_keys.json"))
def key(n, t, name=None):
    return [k["api_key"] for k in keys(n) if k.get("type") == t and (name is None or k.get("name") == name)][0]
SEAL_PUB = key("seal", "publishable")
DEMO_PUB = key("seal_demo", "publishable")
DEMO_SERVICE_JWT = key("seal_demo", "legacy", "service_role")
DEMO_SECRET = key("seal_demo", "secret")

def req(method, url, body=None, headers=None):
    r = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json", "User-Agent": "seal-e2e", **(headers or {})})
    try:
        with urllib.request.urlopen(r, timeout=60) as x: return x.status, json.loads(x.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw.decode()[:200]

def demo_sql(q):
    return req("POST", f"https://api.supabase.com/v1/projects/{DEMO_REF}/database/query", {"query": q},
               {"Authorization": "Bearer " + PAT})

def new_user():
    s, b = req("POST", SEAL + "/auth/v1/signup", {}, {"apikey": SEAL_PUB})
    assert s == 200 and b.get("access_token"), ("anon sign-in failed", s, b)
    return b["access_token"]

def scan(jwt, body):
    h = {"apikey": SEAL_PUB}
    if jwt: h["Authorization"] = "Bearer " + jwt
    return req("POST", SEAL + "/functions/v1/scan", body, h)

results = []
def check(name, cond, detail):
    results.append(cond); print(("PASS " if cond else "FAIL ") + name + " :: " + json.dumps(detail)[:220])

# reset demo to leaky state
demo_sql("alter table public.guestbook disable row level security; drop function if exists public.seal_proof();")

u = new_user()
s, b = scan(u, {"project_url": "https://evil.example.com", "anon_key": DEMO_PUB, "action": "scan"}); check("1 bad URL refused", s == 400, [s, b])
s, b = scan(u, {"project_url": DEMO, "anon_key": DEMO_SECRET, "action": "scan"}); check("2 secret key refused", s == 400, [s, b])
s, b = scan(u, {"project_url": DEMO, "anon_key": DEMO_SERVICE_JWT, "action": "scan"}); check("3 service_role JWT refused", s == 400, [s, b])
s, b = scan(None, {"project_url": DEMO, "anon_key": DEMO_PUB, "action": "scan"}); check("4 no JWT refused", s == 401, [s, str(b)[:80]])

# 5: a stranger issues a code for the demo but cannot install it -> not proven
v = new_user()
s, b = scan(v, {"project_url": DEMO, "anon_key": DEMO_PUB, "action": "issue"}); assert s == 200, (s, b)
time.sleep(11)
s, b = scan(v, {"project_url": DEMO, "anon_key": DEMO_PUB, "action": "scan"}); check("5 unproven project refused", s == 403, [s, b])

# 6: owner issues, installs proof in demo, scans
time.sleep(11)
s, b = scan(u, {"project_url": DEMO, "anon_key": DEMO_PUB, "action": "issue"}); assert s == 200, (s, b)
st, out = demo_sql(b["proof_sql"]); assert st == 201, (st, out)
demo_sql("notify pgrst, 'reload schema';"); time.sleep(3)
time.sleep(11)
s, b = scan(u, {"project_url": DEMO, "anon_key": DEMO_PUB, "action": "scan"})
t = {x["table"]: x for x in (b.get("tables") or [])} if isinstance(b, dict) else {}
check("6a scan ran with >=2 tables", s == 200 and len(t) >= 2, [s, list(t)])
check("6b guestbook READABLE 4", t.get("guestbook", {}).get("status") == "READABLE" and t["guestbook"]["row_count"] == 4, t.get("guestbook"))
check("6c orders not readable", t.get("orders", {}).get("status") in ("NOTHING_VISIBLE", "DENIED"), t.get("orders"))
check("6d verdict RED", b.get("verdict") == "RED", b.get("verdict"))

s, b = scan(u, {"project_url": DEMO, "anon_key": DEMO_PUB, "action": "scan"}); check("7 rate limit 429 within 10 s", s == 429, [s, b])

# 8: apply the fix Seal gave, re-scan -> GREEN, board shows a fix
demo_sql("alter table public.guestbook enable row level security;")
time.sleep(11)
s, b = scan(u, {"project_url": DEMO, "anon_key": DEMO_PUB, "action": "scan"})
check("8a after fix GREEN", s == 200 and b.get("verdict") == "GREEN", [s, b.get("verdict") if isinstance(b, dict) else b])
s, board = req("GET", SEAL + "/rest/v1/board?select=apps_scanned,leaks_found,fixed", None, {"apikey": SEAL_PUB})
check("8b board public + fixed>=1", s == 200 and board and board[0]["fixed"] >= 1, board)

# leave demo leaky + proof removed, ready for the stage
demo_sql("alter table public.guestbook disable row level security; drop function if exists public.seal_proof();")
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if results and all(results) else 1)
