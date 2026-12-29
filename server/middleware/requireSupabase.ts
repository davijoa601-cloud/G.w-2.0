import type { NextFunction, Request, Response } from 'express';
import { isSupabaseAdminConfigured } from '../config/supabase.ts';

/**
 * Fail-closed guard for any future API route that depends on Supabase.
 * Always responds with 503 when server-side Supabase credentials are absent.
 */
export function requireSupabase(_req: Request, res: Response, next: NextFunction): void {
  if (!isSupabaseAdminConfigured()) {
    res.status(503).json({
      error: 'Service Unavailable',
      message: 'Supabase is not configured on this server.',
    });
    return;
  }

  next();
}
