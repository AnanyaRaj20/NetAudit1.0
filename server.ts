import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderJson, renderText } from './server/report.ts';
import { AppState, BusyError } from './server/state.ts';
import { ValidationError } from './server/validators.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

async function main(): Promise<void> {
  const app = express();
  const state = new AppState();

  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.use('/api', express.json({ limit: '4kb' }));

  app.use((err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (err instanceof SyntaxError) {
      res.status(400).json({ error: 'Invalid JSON' });
      return;
    }
    if (typeof err === 'object' && err !== null && 'type' in err && (err as { type?: string }).type === 'entity.too.large') {
      res.status(413).json({ error: 'Request body too large' });
      return;
    }
    next(err);
  });

  app.get('/api/state', (_req, res) => {
    res.json(state.snapshot());
  });

  app.post('/api/lab/start', async (_req, res) => {
    try {
      const lab = await state.startLab();
      res.json(lab);
    } catch {
      res.status(500).json({ error: 'Failed to start demo lab' });
    }
  });

  app.post('/api/reset', async (_req, res) => {
    try {
      await state.reset();
      res.json({ status: 'idle' });
    } catch (err) {
      if (err instanceof BusyError) {
        res.status(409).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to reset demo' });
    }
  });

  app.post('/api/scan', (req, res) => {
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      res.status(400).json({ error: 'JSON body must be an object' });
      return;
    }
    const { target, ports } = body as { target?: unknown; ports?: unknown };
    if (typeof target !== 'string' || typeof ports !== 'string') {
      res.status(400).json({ error: 'target and ports must be strings' });
      return;
    }
    try {
      state.startScan(target, ports);
      res.status(202).json({ status: 'running' });
    } catch (err) {
      if (err instanceof ValidationError) {
        res.status(400).json({ error: err.message });
        return;
      }
      if (err instanceof BusyError) {
        res.status(409).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to start scan' });
    }
  });

  app.get('/api/export.json', (_req, res) => {
    const report = state.currentReport();
    if (!report) {
      res.status(404).json({ error: 'No report yet - run a scan first' });
      return;
    }
    const payload = renderJson(report);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="netaudit-report.json"');
    res.send(payload);
  });

  app.get('/api/export.txt', (_req, res) => {
    const report = state.currentReport();
    if (!report) {
      res.status(404).json({ error: 'No report yet - run a scan first' });
      return;
    }
    const payload = renderText(report);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="netaudit-report.txt"');
    res.send(payload);
  });

  if (IS_PROD) {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`NetAudit server listening on http://0.0.0.0:${PORT}`);
  });

  const shutdown = async () => {
    await state.shutdown();
    server.close(() => {
      process.exit(0);
    });
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

void main();
