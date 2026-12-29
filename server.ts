import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { env } from './server/config/env.ts';
import { createSecurityMiddleware } from './server/config/security.ts';
import { healthRouter } from './server/routes/health.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function bootstrapServer() {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', env.trustProxy);
  app.use(createSecurityMiddleware());
  app.use(express.json({ limit: '1mb' }));

  app.use('/api', healthRouter);

  // Unknown API routes must return JSON 404 instead of falling back to the SPA HTML.
  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'Not Found' });
  });

  if (env.isProduction) {
    const distDir = path.resolve(__dirname, 'dist');
    const indexHtmlPath = path.resolve(distDir, 'index.html');

    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      if (!fs.existsSync(indexHtmlPath)) {
        res.status(503).send('Application build not found.');
        return;
      }
      res.sendFile(indexHtmlPath);
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'custom',
    });

    app.use(vite.middlewares);

    app.get('*', async (req, res, next) => {
      try {
        const indexPath = path.resolve(__dirname, 'index.html');
        const template = fs.readFileSync(indexPath, 'utf-8');
        const html = await vite.transformIndexHtml(req.originalUrl, template);
        res.status(200).setHeader('Content-Type', 'text/html; charset=utf-8').end(html);
      } catch (err) {
        vite.ssrFixStacktrace(err as Error);
        next(err);
      }
    });
  }

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (!env.isProduction) {
      console.error(err);
    } else {
      console.error('Unhandled server error:', err instanceof Error ? err.message : 'unknown error');
    }
    if (res.headersSent) {
      return;
    }
    res.status(500).json({ error: 'Internal Server Error' });
  });

  app.listen(env.port, '0.0.0.0', () => {
    console.log(
      `G.W. server running on http://0.0.0.0:${env.port} (${env.nodeEnv})`
    );
  });
}

bootstrapServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
