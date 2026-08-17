import { Router, type Request, type Response } from 'express';
import { prisma } from '../lib/prisma.js';
import { requireAuth } from '../middleware/auth.js';

export const reportRouter = Router();
reportRouter.use(requireAuth);

reportRouter.get('/analytics/summary', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const scans = await prisma.scan.findMany({
    where: { ownerId: userId },
    select: {
      createdAt: true,
      securityScore: true,
      vulnerabilities: { select: { severity: true } }
    },
    orderBy: { createdAt: 'asc' }
  });

  const trend = scans.map(scan => ({
    date: scan.createdAt.toISOString().slice(0, 10),
    score: scan.securityScore ?? 0,
    findings: scan.vulnerabilities.length
  }));

  const severity = scans
    .flatMap(s => s.vulnerabilities)
    .reduce((acc: Record<string, number>, item) => {
      acc[item.severity] = (acc[item.severity] ?? 0) + 1;
      return acc;
    }, {});

  res.json({ trend, severity });
});

reportRouter.get('/:scanId', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const scanId = Array.isArray(req.params.scanId) ? req.params.scanId[0] : req.params.scanId;
  const scan = await prisma.scan.findFirst({
    where: { id: String(scanId), ownerId: userId },
    include: {
      repository: true,
      vulnerabilities: true,
      aiReports: true,
      logs: { orderBy: { createdAt: 'asc' } }
    }
  });

  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  const normalized = {
    ...scan,
    scanners: typeof scan.scanners === 'string' ? scan.scanners.split(',').filter(Boolean) : (scan.scanners || [])
  };
  res.json(normalized);
});


