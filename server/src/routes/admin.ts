import { Router, type Request, type Response } from 'express';
import { prisma } from '../lib/prisma.js';
import { requireAuth, requireRole } from '../middleware/auth.js';

export const adminRouter = Router();
adminRouter.use(requireAuth, requireRole('ADMIN'));

adminRouter.get('/overview', async (_req: Request, res: Response) => {
  const [users, repositories, scans, failedScans, findings] = await Promise.all([
    prisma.user.count(),
    prisma.repository.count(),
    prisma.scan.count(),
    prisma.scan.count({ where: { status: 'FAILED' } }),
    prisma.vulnerability.count()
  ]);
  res.json({ users, repositories, scans, failedScans, findings });
});

