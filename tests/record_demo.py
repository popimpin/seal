"""Record the README demo video of the LIVE page: sign in -> proof SQL -> scan RED -> fix -> re-scan GREEN.
The 'run this in your SQL editor' steps are applied to the seal-demo target via the management API,
and a caption says so. Output: docs/demo.webm (converted to mp4 by the caller if ffmpeg exists).
Never shows keys: the key field is a password input."""
import asyncio, json, os, shutil, urllib.request
from playwright.async_api import async_playwright

H = os.path.expanduser("~/.config/ohm/")
PAT = open(H + "seal_pat").read().strip()
DEMO_PUB = [k["api_key"] for k in json.load(open(H + "seal_demo_keys.json")) if k["type"] == "publishable"][0]
OUT = os.path.join(os.path.dirname(__file__), "..", "docs")

def demo_sql(q):
    r = urllib.request.Request("https://api.supabase.com/v1/projects/tjgadfuztsluinkxkxvd/database/query",
        data=json.dumps({"query": q}).encode(),
        headers={"Authorization": "Bearer " + PAT, "Content-Type": "application/json", "User-Agent": "seal-demo-rec"})
    return urllib.request.urlopen(r, timeout=60).status

CAP_JS = """(t) => { let c = document.getElementById('demo-cap');
  if (!c) { c = document.createElement('div'); c.id = 'demo-cap';
    c.style.cssText = 'position:fixed;left:12px;right:12px;bottom:16px;z-index:99999;padding:14px 16px;border-radius:12px;'
      + 'background:rgba(62,207,142,.96);color:#0d1117;font:600 17px/1.35 system-ui,sans-serif;box-shadow:0 8px 30px rgba(0,0,0,.5)';
    document.body.appendChild(c); }
  c.textContent = t; }"""

async def main():
    demo_sql("alter table public.guestbook disable row level security; drop function if exists public.seal_proof();")
    tmp = os.path.join(OUT, "_rec"); shutil.rmtree(tmp, ignore_errors=False) if os.path.isdir(tmp) else None
    async with async_playwright() as p:
        br = await p.chromium.launch()
        ctx = await br.new_context(viewport={"width": 430, "height": 860}, device_scale_factor=2,
                                   record_video_dir=tmp, record_video_size={"width": 430, "height": 860})
        pg = await ctx.new_page()
        cap = lambda t: pg.evaluate(CAP_JS, t)
        async def show(sel):
            await pg.locator(sel).scroll_into_view_if_needed(); await pg.wait_for_timeout(400)
        await pg.goto("https://popimpin.github.io/seal/", wait_until="networkidle")
        await cap("Seal: is your Supabase sealed? Checks YOUR project with the public key. Never reads a row.")
        await pg.wait_for_timeout(3500)
        await cap("1. Sign in (GitHub, or anonymously)"); await pg.wait_for_timeout(1500)
        await pg.click("#btn-anon"); await pg.wait_for_timeout(2000)
        await show("#project-url")
        await cap("2. Paste your project URL and publishable key (stays in your browser)")
        await pg.type("#project-url", "https://tjgadfuztsluinkxkxvd.supabase.co", delay=25)
        await pg.fill("#anon-key", DEMO_PUB); await pg.wait_for_timeout(1500)
        await cap("3. Get your proof SQL: a unique code that proves the project is yours")
        await pg.click("#btn-issue"); await pg.wait_for_timeout(2500)
        await show("#proof-sql"); await pg.wait_for_timeout(2500)
        sql = await pg.inner_text("#proof-sql")
        await cap("Run it in your Supabase SQL Editor (done here for the demo)")
        assert demo_sql(sql) == 201; demo_sql("notify pgrst, 'reload schema';")
        await pg.wait_for_timeout(9000)   # also clears the 10 s rate limit
        await cap("4. Scan: only row COUNTS are read, never a row")
        await show("#btn-scan"); await pg.click("#btn-scan"); await pg.wait_for_timeout(6000)
        await show("#verdict-banner"); await pg.wait_for_timeout(500)
        await cap("RED: 'guestbook' is readable by anyone with your public key, and here's the fix")
        await pg.wait_for_timeout(2500)
        await pg.mouse.wheel(0, 380); await pg.wait_for_timeout(3500)
        await cap("5. Apply the fix in your SQL Editor (done here for the demo)")
        assert demo_sql("alter table public.guestbook enable row level security;") == 201
        await pg.wait_for_timeout(9000)
        await cap("6. Re-scan")
        await show("#btn-rescan"); await pg.click("#btn-rescan"); await pg.wait_for_timeout(6000)
        await show("#verdict-banner"); await cap("GREEN: sealed. The live board counts it as fixed.")
        await pg.wait_for_timeout(3500)
        await pg.evaluate("window.scrollTo({top:0,behavior:'smooth'})"); await pg.wait_for_timeout(2500)
        await cap("Last step: run the removal line to drop the proof function. popimpin.github.io/seal")
        await pg.wait_for_timeout(3500)
        vid = await pg.video.path()
        await ctx.close(); await br.close()
    demo_sql("alter table public.guestbook disable row level security; drop function if exists public.seal_proof();")
    final = os.path.join(OUT, "demo.webm"); shutil.move(vid, final); os.rmdir(tmp)
    print("video:", final, os.path.getsize(final), "bytes")

asyncio.run(main())
