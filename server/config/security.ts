import helmet from 'helmet';
import { env } from './env.ts';

/**
 * Security headers tuned for iframe preview compatibility without opening CSP broadly.
 * - `frameguard` is disabled because X-Frame-Options cannot express origin allowlists.
 * - CSP `frame-ancestors` strictly controls which origins may embed the app.
 * - `connect-src` adds configured Supabase HTTP(S) and WS(S) origins dynamically.
 */
export function createSecurityMiddleware() {
  const scriptSrc = env.isProduction ? ["'self'"] : ["'self'", "'unsafe-inline'"];
  const connectSrc = ["'self'", ...env.supabaseConnectSources];

  return helmet({
    frameguard: false,
    crossOriginEmbedderPolicy: false,
    strictTransportSecurity: env.isProduction
      ? {
          maxAge: 31536000,
          includeSubDomains: true,
        }
      : false,
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: env.frameAncestors,
        scriptSrc,
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        fontSrc: ["'self'", 'data:'],
        connectSrc,
        upgradeInsecureRequests: null,
      },
    },
  });
}
