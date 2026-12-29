import { Router } from 'express';
import { env } from '../config/env.ts';
import { isSupabaseAdminConfigured } from '../config/supabase.ts';

export const healthRouter = Router();

healthRouter.get('/health', (_req, res) => {
  res.status(200).json({
    status: 'ok',
    service: 'guild-work-api',
    environment: env.nodeEnv,
    supabaseConfigured: isSupabaseAdminConfigured(),
    timestamp: new Date().toISOString(),
  });
});
