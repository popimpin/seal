"""Near-miss inputs the guards were never written for. Every one must be REFUSED (4xx) by the live function.
Never prints keys."""
import json, os, sys, time, urllib.request, urllib.error
H = os.path.expanduser("~/.config/ohm/")
SEAL = "https://mldfxwsjwkfcbfthozgf.supabase.co"
PUB = [k["api_key"] for k in json.load(open(H + "seal_keys.json")) if k["type"] == "publishable"][0]
DEMO_PUB = [k["api_key"] for k in json.load(open(H + "seal_demo_keys.json")) if k["type"] == "publishable"][0]
DEMO_SECRET = [k["api_key"] for k in json.load(open(H + "seal_demo_keys.json")) if k["type"] == "secret"][0]
REF = "tjgadfuztsluinkxkxvd"
def req(b, jwt):
    r = urllib.request.Request(SEAL + "/functions/v1/scan", method="POST", data=json.dumps(b).encode(),
        headers={"Content-Type": "application/json", "apikey": PUB, "Authorization": "Bearer " + jwt, "User-Agent": "seal-nm"})
    try:
        with urllib.request.urlopen(r, timeout=60) as x: return x.status, x.read().decode()[:160]
    except urllib.error.HTTPError as e: return e.code, e.read().decode()[:160]
s = json.loads(urllib.request.urlopen(urllib.request.Request(SEAL + "/auth/v1/signup", method="POST", data=b"{}",
    headers={"Content-Type": "application/json", "apikey": PUB, "User-Agent": "seal-nm"})).read())
jwt = s["access_token"]
URLS = {
  "uppercase ref": f"https://{REF.upper()}.supabase.co",
  "http not https": f"http://{REF}.supabase.co",
  "suffix domain": f"https://{REF}.supabase.co.evil.com",
  "userinfo": f"https://x@{REF}.supabase.co",
  "port": f"https://{REF}.supabase.co:8443",
  "path": f"https://{REF}.supabase.co/rest/v1",
  "trailing newline": f"https://{REF}.supabase.co\n",
  "leading space": f" https://{REF}.supabase.co",
  "query": f"https://{REF}.supabase.co?x=1",
  "fragment": f"https://{REF}.supabase.co#a",
  "19-char ref": f"https://{REF[:19]}.supabase.co",
  "21-char ref": f"https://{REF}a.supabase.co",
  "unicode dot": f"https://{REF}。supabase.co",
  "internal host": "http://169.254.169.254/latest/meta-data",
  "localhost": "http://localhost:54321",
  "array url": [f"https://{REF}.supabase.co"],
}
KEYS = {
  "secret with spaces": "  " + DEMO_SECRET + "  ",
  "secret uppercase prefix": "SB_SECRET_" + DEMO_SECRET[len("sb_secret_"):],
  "empty key": "",
  "object key": {"k": 1},
}
results = []
for name, u in URLS.items():
    st, body = req({"project_url": u, "anon_key": DEMO_PUB, "action": "issue"}, jwt)
    ok = 400 <= st < 500 and st != 429
    results.append(ok); print(("PASS " if ok else "FAIL ") + f"url {name}: {st}")
    if st == 429: time.sleep(10)
for name, k in KEYS.items():
    st, body = req({"project_url": f"https://{REF}.supabase.co", "anon_key": k, "action": "issue"}, jwt)
    ok = 400 <= st < 500 and st != 429
    results.append(ok); print(("PASS " if ok else "FAIL ") + f"key {name}: {st}")
for name, act in {"unknown action": "delete", "missing action": None}.items():
    b = {"project_url": f"https://{REF}.supabase.co", "anon_key": DEMO_PUB}
    if act: b["action"] = act
    st, _ = req(b, jwt); ok = 400 <= st < 500 and st != 429; results.append(ok); print(("PASS " if ok else "FAIL ") + f"{name}: {st}")
print(f"{sum(results)}/{len(results)} refused"); sys.exit(0 if results and all(results) else 1)
