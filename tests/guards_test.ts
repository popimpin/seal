function assertEquals<T>(actual: T, expected: T, msg?: string): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(
      `${msg ? msg + ": " : ""}expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
    );
  }
}

function assertFalse(value: boolean, msg?: string): void {
  if (value !== false) {
    throw new Error(`${msg ? msg + ": " : ""}expected false, got ${String(value)}`);
  }
}
import {
  validateAnonKey,
  validateProjectUrl,
  validateRequestBody,
} from "../supabase/functions/scan/guards.ts";

function makeJwt(payload: Record<string, unknown>): string {
  const encode = (obj: unknown) =>
    btoa(JSON.stringify(obj))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  return `${encode({ alg: "HS256", typ: "JWT" })}.${encode(payload)}.fakesig`;
}

Deno.test("validateProjectUrl accepts valid 20-char supabase.co URLs", () => {
  const a = validateProjectUrl("https://abcdefghijklmnopqrst.supabase.co");
  assertEquals(a.ok, true);
  if (a.ok) {
    assertEquals(a.projectRef, "abcdefghijklmnopqrst");
    assertEquals(a.projectUrl, "https://abcdefghijklmnopqrst.supabase.co");
  }

  const b = validateProjectUrl("https://0123456789abcdefghij.supabase.co/");
  assertEquals(b.ok, true);
  if (b.ok) {
    assertEquals(b.projectRef, "0123456789abcdefghij");
    assertEquals(b.projectUrl, "https://0123456789abcdefghij.supabase.co");
  }
});

Deno.test("validateProjectUrl refuses SSRF and malformed URLs", () => {
  const badUrls: unknown[] = [
    "",
    null,
    undefined,
    123,
    "http://abcdefghijklmnopqrst.supabase.co",
    "https://abcdefghijklmnopqrst.supabase.co/rest/v1/",
    "https://abcdefghijklmnopqrst.supabase.co:8080",
    "https://user:pass@abcdefghijklmnopqrst.supabase.co",
    "https://169.254.169.254/latest/meta-data",
    "http://localhost:54321",
    "https://127.0.0.1",
    "https://shortref.supabase.co",
    "https://abcdefghijklmnopqrstu.supabase.co",
    "https://ABCDEFGHIJKLMNOPQRST.supabase.co",
    "https://abcdefghijklmnopqrst.supabase.co.evil.com",
    "https://abcdefghijklmnopqrst.supabase.co?x=1",
    "https://abcdefghijklmnopqrst.supabase.co#frag",
    " https://abcdefghijklmnopqrst.supabase.co",
  ];

  for (const url of badUrls) {
    const res = validateProjectUrl(url);
    assertFalse(res.ok, `Expected refusal for ${String(url)}`);
  }
});

Deno.test("validateAnonKey accepts anon JWT and sb_publishable_ key", () => {
  const anonJwt = makeJwt({ role: "anon", iss: "supabase", ref: "abc" });
  const r1 = validateAnonKey(anonJwt);
  assertEquals(r1.ok, true);

  const r2 = validateAnonKey("sb_publishable_test1234567890");
  assertEquals(r2.ok, true);
});

Deno.test("validateAnonKey refuses sb_secret_ and service_role JWTs", () => {
  const secretKeys: unknown[] = [
    "",
    "   ",
    null,
    "sb_secret_abcdef123456",
    makeJwt({ role: "service_role", iss: "supabase" }),
    makeJwt({ role: "SERVICE_ROLE", iss: "supabase" }),
    "eyJhbGciOiJIUzI1NiJ9.!!!invalid_base64!!!.sig",
  ];

  for (const key of secretKeys) {
    const res = validateAnonKey(key);
    assertFalse(res.ok, `Expected refusal for secret/bad key`);
  }
});

Deno.test("validateRequestBody enforces action and sanitizes tables", () => {
  const validUrl = "https://abcdefghijklmnopqrst.supabase.co";
  const validKey = makeJwt({ role: "anon" });

  const badAction = validateRequestBody({
    project_url: validUrl,
    anon_key: validKey,
    action: "drop",
  });
  assertFalse(badAction.ok);

  const validScan = validateRequestBody({
    project_url: validUrl,
    anon_key: validKey,
    action: "scan",
    tables: ["users", "bad;table", "posts", "users"],
  });
  assertEquals(validScan.ok, true);
  if (validScan.ok) {
    assertEquals(validScan.tables, ["users", "posts"]);
  }
});

Deno.test("validateAnonKey: allowlist refuses near-misses (found live 2026-12-10)", () => {
  for (const k of ["SB_SECRET_abcdefghijklmnop", "Sb_Secret_abcdefghijklmnop", "random-string", "sb_publishable_", "a.b.c"]) {
    const r = validateAnonKey(k);
    if (r.ok) throw new Error("should refuse: " + k.slice(0, 12));
  }
});
