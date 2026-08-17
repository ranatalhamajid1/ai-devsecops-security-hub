import 'dotenv/config';
import cors from 'cors';
import express, { type Request, type Response, type NextFunction } from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { authRouter } from './routes/auth.js';
import { dashboardRouter } from './routes/dashboard.js';
import { repositoryRouter } from './routes/repositories.js';
import { scanRouter } from './routes/scans.js';
import { reportRouter } from './routes/reports.js';
import { adminRouter } from './routes/admin.js';
import { notificationRouter } from './routes/notifications.js';
import './services/queue.js';

const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 500,
    standardHeaders: 'draft-7',
    legacyHeaders: false
  })
);
app.use(cors({ origin: process.env.CLIENT_URL ?? 'http://localhost:5173' }));
app.use(express.json());

app.get('/health', async (_req: Request, res: Response) => {
  try {
    const { prisma } = await import('./lib/prisma.js');
    await prisma.$queryRaw`SELECT 1`;
    res.json({ status: 'ok', service: 'security-hub-api', database: 'ready' });
  } catch {
    res.status(503).json({ status: 'degraded', database: 'unavailable' });
  }
});

app.get('/metrics', async (_req: Request, res: Response) => {
  try {
    const { prisma } = await import('./lib/prisma.js');
    const [users, repositories, scans, vulnerabilities] = await Promise.all([
      prisma.user.count(),
      prisma.repository.count(),
      prisma.scan.count(),
      prisma.vulnerability.count()
    ]);
    res.type('text/plain').send(
      `# HELP security_hub_users_total Registered users\n# TYPE security_hub_users_total gauge\nsecurity_hub_users_total ${users}\n` +
      `security_hub_repositories_total ${repositories}\n` +
      `security_hub_scans_total ${scans}\n` +
      `security_hub_vulnerabilities_total ${vulnerabilities}\n`
    );
  } catch {
    res.status(500).send('# Metrics collection error\n');
  }
});

app.use('/api/auth', authRouter);
app.use('/api/dashboard', dashboardRouter);
app.use('/api/repositories', repositoryRouter);
app.use('/api/scans', scanRouter);
app.use('/api/reports', reportRouter);
app.use('/api/admin', adminRouter);
app.use('/api/notifications', notificationRouter);

// Centralized error handling middleware
app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
  console.error('Unhandled API Error:', err);
  const status = typeof err.status === 'number' ? err.status : 500;
  const message = err.message || 'Internal Server Error';
  res.status(status).json({ error: message });
});

const port = Number(process.env.PORT ?? 4000);
app.listen(port, () => console.log(`Security Hub API listening on :${port}`));
