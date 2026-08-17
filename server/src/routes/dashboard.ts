import { Router, type Request, type Response } from 'express';
import { prisma } from '../lib/prisma.js';
import { requireAuth } from '../middleware/auth.js';

export const dashboardRouter = Router();

dashboardRouter.get('/', requireAuth, async (req: Request, res: Response) => {
  const ownerId = req.user?.id;
  if (!ownerId) return res.status(401).json({ error: 'Unauthorized' });

  const [projects, scans, vulnerabilities, recentScans] = await Promise.all([
    prisma.repository.count({ where: { ownerId } }),
    prisma.scan.count({ where: { ownerId } }),
    prisma.vulnerability.findMany({ where: { scan: { ownerId }, severity: { in: ['HIGH', 'CRITICAL'] } } }),
    prisma.scan.findMany({ where: { ownerId }, include: { repository: true, vulnerabilities: true }, orderBy: { createdAt: 'desc' }, take: 6 })
  ]);
  const totalFindings = await prisma.vulnerability.count({ where: { scan: { ownerId } } });
  const score = totalFindings ? Math.max(0, Math.round(100 - (vulnerabilities.length / totalFindings) * 100)) : 100;

  res.json({
    metrics: {
      projects,
      scans,
      highCritical: vulnerabilities.length,
      securityScore: score
    },
    recentScans
  });
});

