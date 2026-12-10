const SUPABASE_URL_RE = /^https:\/\/([a-z0-9]{20})\.supabase\.co\/?$/;
const TABLE_NAME_RE = /^[a-zA-Z_][a-zA-Z0-9_]*$/;

export interface GuardResult {
  ok: true;
  projectUrl: string;
  projectRef: string;
  anonKey: string;
  action: "issue" | "scan";
  tables: string[];
}

export interface GuardError {
  ok: false;
  reason: string;
}

/**
 * Validate and normalize a Supabase project URL against the strict SSRF allowlist.
 * Only https://<20-char lowercase alphanumeric>.supabase.co (with optional trailing slash) is permitted.
 */
export function validateProjectUrl(
  rawUrl: unknown,
): { ok: true; projectUrl: string; projectRef: string } | GuardError {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return { ok: false, reason: "project_url is required" };
  }

  const match = SUPABASE_URL_RE.exec(rawUrl);
  if (!match) {
    return {
      ok: false,
      reason:
        "Invalid project_url: must match https://<20-char-ref>.supabase.co",
    };
  }

  const projectRef = match[1];
  const projectUrl = `https://${projectRef}.supabase.co`;

  try {
    const parsed = new URL(projectUrl);
    if (
      parsed.protocol !== "https:" ||
      parsed.hostname !== `${projectRef}.supabase.co` ||
      parsed.port !== "" ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return { ok: false, reason: "Invalid project_url structure" };
    }
  } catch {
    return { ok: false, reason: "Malformed project_url" };
  }

  return { ok: true, projectUrl, projectRef };
}

/**
 * Decode a base64url string into UTF-8 text without external dependencies.
 */
function decodeBase64Url(segment: string): string | null {
  try {
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const padLength = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + "=".repeat(padLength);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Validate that the provided key is a publishable/anon key and NOT a secret or service_role key.
 * Never logs or echoes the key value.
 */
export function validateAnonKey(
  rawKey: unknown,
): { ok: true; anonKey: string } | GuardError {
  if (typeof rawKey !== "string" || rawKey.trim().length === 0) {
    return { ok: false, reason: "anon_key is required" };
  }

  const key = rawKey.trim();

  // ALLOWLIST, not a denylist: only a publishable key or an anon-role JWT gets through.
  // (A denylist on "sb_secret_" let "SB_SECRET_..." pass - found by tests/nearmiss_check.py.)
  if (key.toLowerCase().startsWith("sb_secret_")) {
    return { ok: false, reason: "Refused: secret keys (sb_secret_*) are not allowed" };
  }
  if (/^sb_publishable_[A-Za-z0-9_-]{10,}$/.test(key)) {
    return { ok: true, anonKey: key };
  }
  const parts = key.split(".");
  if (parts.length === 3) {
    const payloadText = decodeBase64Url(parts[1]);
    if (payloadText === null) {
      return { ok: false, reason: "Invalid JWT anon_key payload" };
    }
    try {
      const payload = JSON.parse(payloadText) as Record<string, unknown>;
      if (typeof payload.role === "string" && payload.role.toLowerCase() === "service_role") {
        return { ok: false, reason: "Refused: service_role JWTs are not allowed" };
      }
      if (payload.role === "anon") {
        return { ok: true, anonKey: key };
      }
    } catch {
      return { ok: false, reason: "Invalid JWT anon_key JSON" };
    }
  }
  return { ok: false, reason: "Only a publishable key (sb_publishable_...) or a legacy anon key is accepted" };
}

/**
 * Validate the full scan/issue request payload before any network call or DB write.
 */
export function validateRequestBody(body: unknown): GuardResult | GuardError {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, reason: "Request body must be a JSON object" };
  }

  const record = body as Record<string, unknown>;

  const urlCheck = validateProjectUrl(record.project_url);
  if (!urlCheck.ok) return urlCheck;

  const keyCheck = validateAnonKey(record.anon_key);
  if (!keyCheck.ok) return keyCheck;

  if (record.action !== "issue" && record.action !== "scan") {
    return { ok: false, reason: 'action must be "issue" or "scan"' };
  }

  const tables: string[] = [];
  if (record.tables !== undefined) {
    if (!Array.isArray(record.tables)) {
      return { ok: false, reason: "tables must be an array of table names" };
    }
    for (const item of record.tables) {
      if (typeof item !== "string") continue;
      const trimmed = item.trim();
      if (TABLE_NAME_RE.test(trimmed) && !tables.includes(trimmed)) {
        tables.push(trimmed);
      }
      if (tables.length >= 50) break;
    }
  }

  return {
    ok: true,
    projectUrl: urlCheck.projectUrl,
    projectRef: urlCheck.projectRef,
    anonKey: keyCheck.anonKey,
    action: record.action,
    tables,
  };
}
