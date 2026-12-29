import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

const rawEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.string().optional(),
  TRUST_PROXY: z.string().optional(),
  ALLOWED_FRAME_ANCESTORS: z.string().optional(),
  SUPABASE_URL: z.string().optional(),
  SUPABASE_SERVICE_ROLE_KEY: z.string().optional(),
  VITE_SUPABASE_URL: z.string().optional(),
  VITE_SUPABASE_ANON_KEY: z.string().optional(),
});

const parsed = rawEnvSchema.safeParse(process.env);
if (!parsed.success) {
  const details = parsed.error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`).join('; ');
  throw new Error(`Invalid environment configuration: ${details}`);
}

const raw = parsed.data;
const nodeEnv = raw.NODE_ENV;
const isProduction = nodeEnv === 'production';

function parsePort(value: string | undefined): number {
  if (!value || value.trim() === '') return 3000;
  const num = Number(value.trim());
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    console.warn(`Invalid PORT "${value}", falling back to 3000.`);
    return 3000;
  }
  return num;
}

export type TrustProxyValue = false | number | 'loopback' | 'linklocal' | 'uniquelocal';

/**
 * Parses TRUST_PROXY safely.
 * Unbounded `trust proxy: true` is rejected because it lets clients spoof X-Forwarded-For.
 * Validate the exact hop count on the target hosting environment.
 */
function parseTrustProxy(value: string | undefined, prod: boolean): TrustProxyValue {
  const fallback: TrustProxyValue = prod ? 1 : false;
  if (!value || value.trim() === '') {
    return fallback;
  }

  const normalized = value.trim().toLowerCase();
  if (normalized === 'false' || normalized === '0') {
    return false;
  }
  if (normalized === 'loopback' || normalized === 'linklocal' || normalized === 'uniquelocal') {
    return normalized;
  }
  if (normalized === 'true') {
    console.warn('TRUST_PROXY=true is disallowed for security reasons; using safe fallback.');
    return fallback;
  }

  const hops = Number(normalized);
  if (Number.isInteger(hops) && hops > 0 && hops <= 10) {
    return hops;
  }

  console.warn(`Invalid TRUST_PROXY "${value}", using safe fallback (${String(fallback)}).`);
  return fallback;
}

export const PROD_DEFAULT_FRAME_ANCESTORS = ["'self'"] as const;
export const DEV_DEFAULT_FRAME_ANCESTORS = ["'self'", 'https://aistudio.google.com'] as const;

const FRAME_ANCESTOR_ORIGIN_PATTERN = /^https?:\/\/(\*\.)?[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*(:\d{1,5})?$/;

function parseFrameAncestors(value: string | undefined, prod: boolean): string[] {
  if (!value || value.trim() === '') {
    return prod ? [...PROD_DEFAULT_FRAME_ANCESTORS] : [...DEV_DEFAULT_FRAME_ANCESTORS];
  }

  const entries = value
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);

  const allowed = new Set<string>(["'self'"]);
  for (const entry of entries) {
    if (entry === "'self'") {
      continue;
    }
    if (entry === '*') {
      console.warn('Wildcard "*" in ALLOWED_FRAME_ANCESTORS is ignored for security reasons.');
      continue;
    }
    if (FRAME_ANCESTOR_ORIGIN_PATTERN.test(entry)) {
      allowed.add(entry);
    } else {
      console.warn(`Ignoring invalid ALLOWED_FRAME_ANCESTORS entry "${entry}".`);
    }
  }

  return Array.from(allowed);
}

function normalizeHttpUrl(value: string | undefined): string | undefined {
  if (!value || value.trim() === '') return undefined;
  try {
    const url = new URL(value.trim());
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      return undefined;
    }
    return url.origin;
  } catch {
    return undefined;
  }
}

function toWebSocketOrigin(httpOrigin: string): string {
  const url = new URL(httpOrigin);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.origin;
}

function nonEmpty(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

const supabaseUrl = nonEmpty(raw.SUPABASE_URL);
const supabaseServiceRoleKey = nonEmpty(raw.SUPABASE_SERVICE_ROLE_KEY);
const viteSupabaseUrl = nonEmpty(raw.VITE_SUPABASE_URL);
const viteSupabaseAnonKey = nonEmpty(raw.VITE_SUPABASE_ANON_KEY);

const supabaseConnectSources = Array.from(
  new Set(
    [normalizeHttpUrl(supabaseUrl), normalizeHttpUrl(viteSupabaseUrl)]
      .filter((origin): origin is string => Boolean(origin))
      .flatMap((origin) => [origin, toWebSocketOrigin(origin)])
  )
);

export const env = {
  nodeEnv,
  isProduction,
  port: parsePort(raw.PORT),
  trustProxy: parseTrustProxy(raw.TRUST_PROXY, isProduction),
  frameAncestors: parseFrameAncestors(raw.ALLOWED_FRAME_ANCESTORS, isProduction),
  supabaseUrl,
  supabaseServiceRoleKey,
  viteSupabaseUrl,
  viteSupabaseAnonKey,
  supabaseConnectSources,
} as const;
