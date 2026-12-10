import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { validateRequestBody } from "./guards.ts";

const FETCH_TIMEOUT_MS = 8000;
const MAX_TABLES = 50;
const PROBE_CONCURRENCY = 5;

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

interface TableFinding {
  table: string;
  status: "READABLE" | "NOTHING_VISIBLE" | "DENIED" | "ERROR";
  row_count: number;
  severity: "red" | "green" | "neutral";
  fix: string | null;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json",
    },
  });
}

function generateProofCode(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
    "",
  );
  return `seal_${hex}`;
}

function buildProofSql(code: string): string {
  // Returns the code (ownership proof) and the NAMES of public tables (never rows).
  // Needed because new projects only list tables to secret keys.
  return [
    `drop function if exists public.seal_proof();`,
    `create function public.seal_proof() returns json`,
    `language sql security definer set search_path = '' as $$`,
    `  select json_build_object('code', '${code}', 'tables',`,
    `    (select coalesce(json_agg(tablename order by tablename), '[]'::json) from pg_catalog.pg_tables where schemaname = 'public'))`,
    `$$;`,
    `grant execute on function public.seal_proof() to anon;`,
  ].join("\n");
}

const REMOVAL_SQL = "drop function public.seal_proof();";

function buildFixSql(table: string): string {
  return [
    `-- Closes the table to visitors at once (RLS with no policy = nobody but the service role).`,
    `alter table public.${table} enable row level security;`,
    `-- Then let each signed-in user see only their own rows (rename user_id to your owner column):`,
    `-- create policy "owner_only_${table}" on public.${table}`,
    `--   for all to authenticated`,
    `--   using ((select auth.uid()) = user_id)`,
    `--   with check ((select auth.uid()) = user_id);`,
  ].join("\n");
}

function parseContentRangeTotal(header: string | null): number | null {
  if (!header) return null;
  const slashIdx = header.indexOf("/");
  if (slashIdx === -1) return null;
  const totalPart = header.slice(slashIdx + 1).trim();
  if (totalPart === "*" || totalPart === "") return null;
  const parsed = Number.parseInt(totalPart, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
): Promise<Response> {
  return await fetch(url, {
    ...init,
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
}

async function probeTable(
  projectUrl: string,
  anonKey: string,
  table: string,
): Promise<TableFinding> {
  const endpoint = `${projectUrl}/rest/v1/${encodeURIComponent(table)}?select=*`;
  try {
    const res = await fetchWithTimeout(endpoint, {
      method: "HEAD",
      headers: {
        apikey: anonKey,
        Authorization: `Bearer ${anonKey}`,
        Prefer: "count=exact",
        Range: "0-0",
      },
    });

    if (res.status === 401 || res.status === 403) {
      return {
        table,
        status: "DENIED",
        row_count: 0,
        severity: "green",
        fix: null,
      };
    }

    if (res.status === 200 || res.status === 206 || res.status === 416) {
      const total = parseContentRangeTotal(res.headers.get("Content-Range"));
      if (total !== null && total > 0) {
        return {
          table,
          status: "READABLE",
          row_count: total,
          severity: "red",
          fix: buildFixSql(table),
        };
      }
      return {
        table,
        status: "NOTHING_VISIBLE",
        row_count: 0,
        severity: "neutral",
        fix: null,
      };
    }

    return {
      table,
      status: "ERROR",
      row_count: 0,
      severity: "neutral",
      fix: null,
    };
  } catch {
    return {
      table,
      status: "ERROR",
      row_count: 0,
      severity: "neutral",
      fix: null,
    };
  }
}

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let nextIndex = 0;

  async function worker() {
    while (nextIndex < items.length) {
      const idx = nextIndex++;
      results[idx] = await fn(items[idx]);
    }
  }

  const workers = Array.from(
    { length: Math.min(concurrency, items.length) },
    () => worker(),
  );
  await Promise.all(workers);
  return results;
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed" }, 405);
  }

  const authHeader = req.headers.get("Authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return jsonResponse({ error: "Missing authorization token" }, 401);
  }

  let rawBody: unknown;
  try {
    rawBody = await req.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON body" }, 400);
  }

  const guard = validateRequestBody(rawBody);
  if (!guard.ok) {
    return jsonResponse({ error: guard.reason }, 400);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const supabaseAnonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

  if (!supabaseUrl || !supabaseAnonKey || !serviceRoleKey) {
    return jsonResponse({ error: "Server configuration error" }, 500);
  }

  // Caller JWT client for reads & auth verification
  const userClient = createClient(supabaseUrl, supabaseAnonKey, {
    global: { headers: { Authorization: authHeader } },
  });

  const {
    data: { user },
    error: userError,
  } = await userClient.auth.getUser();

  if (userError || !user) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  // Service-role client used only for inserts/upserts
  const serviceClient = createClient(supabaseUrl, serviceRoleKey);

  // Per-user rate limit over ALL attempts (issue or scan, proven or not): 1 / 10 s, 30 / hour.
  // Counted before any outbound fetch, so failed proofs cost the caller too.
  const now = Date.now();
  const [recentRes, hourlyRes] = await Promise.all([
    serviceClient.from("attempts").select("id", { count: "exact", head: true })
      .eq("owner", user.id).gte("created_at", new Date(now - 10_000).toISOString()),
    serviceClient.from("attempts").select("id", { count: "exact", head: true })
      .eq("owner", user.id).gte("created_at", new Date(now - 3_600_000).toISOString()),
  ]);
  if (recentRes.error || hourlyRes.error) {
    return jsonResponse({ error: "Rate limit check failed" }, 503);
  }
  if ((recentRes.count ?? 0) >= 1) {
    return jsonResponse({ error: "Rate limit: wait 10 seconds between requests" }, 429);
  }
  if ((hourlyRes.count ?? 0) >= 30) {
    return jsonResponse({ error: "Rate limit: maximum 30 requests per hour" }, 429);
  }
  await serviceClient.from("attempts").insert({ owner: user.id, action: guard.action });

  if (guard.action === "issue") {
    const proofCode = generateProofCode();

    const { error: upsertErr } = await serviceClient
      .from("projects")
      .upsert(
        {
          owner: user.id,
          project_ref: guard.projectRef,
          proof_code: proofCode,
        },
        { onConflict: "owner,project_ref" },
      );

    if (upsertErr) {
      return jsonResponse(
        { error: "Failed to record proof code" },
        500,
      );
    }

    return jsonResponse({
      action: "issue",
      project_ref: guard.projectRef,
      proof_code: proofCode,
      proof_sql: buildProofSql(proofCode),
      removal_sql: REMOVAL_SQL,
    });
  }

  // Verify ownership proof via user's issued proof_code
  const { data: projectRow, error: projErr } = await userClient
    .from("projects")
    .select("id, proof_code")
    .eq("owner", user.id)
    .eq("project_ref", guard.projectRef)
    .maybeSingle();

  if (projErr || !projectRow?.proof_code) {
    return jsonResponse({ error: "not proven" }, 403);
  }

  let proofTables: string[] = [];
  try {
    const proofRes = await fetchWithTimeout(
      `${guard.projectUrl}/rest/v1/rpc/seal_proof`,
      {
        method: "POST",
        headers: {
          apikey: guard.anonKey,
          Authorization: `Bearer ${guard.anonKey}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );

    if (!proofRes.ok) {
      return jsonResponse({ error: "not proven" }, 403);
    }

    const proofValue = await proofRes.json();
    const proofCode = typeof proofValue === "string" ? proofValue : proofValue?.code;
    if (Array.isArray(proofValue?.tables)) {
      proofTables = proofValue.tables
        .filter((t: unknown) => typeof t === "string" && /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(t as string))
        .slice(0, MAX_TABLES);
    }
    if (proofCode !== projectRow.proof_code) {
      return jsonResponse({ error: "not proven" }, 403);
    }
  } catch {
    return jsonResponse({ error: "not proven" }, 403);
  }

  // Discover tables via OpenAPI root (fallback to user-supplied table names)
  let discoveredTables: string[] = [];
  let openapiAvailable = false;

  try {
    const rootRes = await fetchWithTimeout(`${guard.projectUrl}/rest/v1/`, {
      method: "GET",
      headers: {
        apikey: guard.anonKey,
        Authorization: `Bearer ${guard.anonKey}`,
        Accept: "application/openapi+json",
      },
    });

    if (rootRes.ok) {
      const spec = (await rootRes.json()) as Record<string, unknown>;
      const defs = spec?.definitions;
      if (defs && typeof defs === "object" && !Array.isArray(defs)) {
        discoveredTables = Object.keys(defs)
          .filter((name) => /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name))
          .slice(0, MAX_TABLES);
        openapiAvailable = true;
      }
    }
  } catch {
    openapiAvailable = false;
  }

  for (const t of proofTables) {
    if (!discoveredTables.includes(t) && discoveredTables.length < MAX_TABLES) discoveredTables.push(t);
  }
  if (discoveredTables.length === 0 && guard.tables.length > 0) {
    discoveredTables = guard.tables.slice(0, MAX_TABLES);
  }

  const tableFindings = await mapWithConcurrency(
    discoveredTables,
    PROBE_CONCURRENCY,
    (table) => probeTable(guard.projectUrl, guard.anonKey, table),
  );

  // Probe auth settings
  let authNote = "Auth settings unavailable";
  let openSignup = false;
  let anonymousSignIn = false;
  try {
    const authRes = await fetchWithTimeout(
      `${guard.projectUrl}/auth/v1/settings`,
      {
        method: "GET",
        headers: {
          apikey: guard.anonKey,
        },
      },
    );
    if (authRes.ok) {
      const settings = (await authRes.json()) as Record<string, unknown>;
      const ext = (settings.external ?? {}) as Record<string, unknown>;
      openSignup = settings.disable_signup === false;
      anonymousSignIn = Boolean(ext.anonymous_users);
      const flags: string[] = [];
      if (openSignup) flags.push("open sign-up enabled");
      if (anonymousSignIn) flags.push("anonymous sign-in enabled");
      authNote = flags.length > 0
        ? `Note: ${flags.join(", ")} ("authenticated" means anyone).`
        : "Sign-up and anonymous sign-in are disabled.";
    }
  } catch {
    authNote = "Auth settings check timed out or refused.";
  }

  // Probe storage buckets
  let storageNote = "Storage bucket listing unavailable";
  let visibleBuckets = 0;
  let publicBuckets = 0;
  try {
    const storageRes = await fetchWithTimeout(
      `${guard.projectUrl}/storage/v1/bucket`,
      {
        method: "GET",
        headers: {
          apikey: guard.anonKey,
          Authorization: `Bearer ${guard.anonKey}`,
        },
      },
    );
    if (storageRes.ok) {
      const buckets = await storageRes.json();
      if (Array.isArray(buckets)) {
        visibleBuckets = buckets.length;
        publicBuckets = buckets.filter(
          (b) => b && typeof b === "object" && (b as Record<string, unknown>).public === true,
        ).length;
        storageNote = visibleBuckets === 0
          ? "0 storage buckets visible to anon."
          : `${visibleBuckets} storage bucket(s) visible to anon (${publicBuckets} public).`;
      }
    } else if (storageRes.status === 401 || storageRes.status === 403) {
      storageNote = "Storage bucket listing denied to anon.";
    }
  } catch {
    storageNote = "Storage bucket check timed out or refused.";
  }

  const readableCount = tableFindings.filter((t) => t.status === "READABLE").length;
  const nothingVisibleCount = tableFindings.filter((t) => t.status === "NOTHING_VISIBLE").length;
  const deniedCount = tableFindings.filter((t) => t.status === "DENIED").length;
  // Never call an empty scan GREEN: no tables probed = nothing proven.
  if (tableFindings.length === 0) {
    return jsonResponse({
      action: "scan", project_ref: guard.projectRef, verdict: "UNKNOWN",
      error: "No tables found to check. Re-run the proof SQL (it lists your public tables) or type table names.",
      auth: { open_signup: openSignup, anonymous_signin: anonymousSignIn, note: authNote },
      storage: { visible_buckets: visibleBuckets, public_buckets: publicBuckets, note: storageNote },
      removal_sql: REMOVAL_SQL,
    });
  }
  const verdict = readableCount > 0 ? "RED" : "GREEN";

  // Persist scan + findings (table names + counts + fix only — no row values, no key)
  const { data: scanRow, error: scanInsertErr } = await serviceClient
    .from("scans")
    .insert({
      owner: user.id,
      project_id: projectRow.id,
      project_ref: guard.projectRef,
      verdict,
      tables_scanned: tableFindings.length,
      leaks_found: readableCount,
    })
    .select("id")
    .single();

  if (!scanInsertErr && scanRow?.id) {
    const findingRows = tableFindings.map((f) => ({
      owner: user.id,
      scan_id: scanRow.id,
      kind: "table",
      target: f.table,
      status: f.status,
      row_count: f.row_count,
      severity: f.severity,
      fix_text: f.fix,
    }));

    if (findingRows.length > 0) {
      await serviceClient.from("findings").insert(findingRows);
    }
  }

  return jsonResponse({
    action: "scan",
    project_ref: guard.projectRef,
    verdict,
    openapi_available: openapiAvailable,
    summary: {
      total_tables: tableFindings.length,
      readable: readableCount,
      nothing_visible: nothingVisibleCount,
      denied: deniedCount,
    },
    tables: tableFindings,
    auth: {
      open_signup: openSignup,
      anonymous_signin: anonymousSignIn,
      note: authNote,
    },
    storage: {
      visible_buckets: visibleBuckets,
      public_buckets: publicBuckets,
      note: storageNote,
    },
    removal_sql: REMOVAL_SQL,
  });
});
