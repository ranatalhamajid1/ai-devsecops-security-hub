import { Router, type Request, type Response } from 'express';
import { prisma } from '../lib/prisma.js';
import { requireAuth } from '../middleware/auth.js';
import { enqueueScan } from '../services/queue.js';

export const scanRouter = Router();
scanRouter.use(requireAuth);

scanRouter.get('/', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const scans = await prisma.scan.findMany({
    where: { ownerId: userId },
    include: { repository: true, vulnerabilities: true },
    orderBy: { createdAt: 'desc' }
  });

  const normalized = scans.map(s => ({
    ...s,
    scanners: typeof s.scanners === 'string' ? s.scanners.split(',').filter(Boolean) : s.scanners
  }));

  res.json(normalized);
});

scanRouter.post('/', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const { repositoryId, scanners: userScanners } = req.body;
  if (!repositoryId || typeof repositoryId !== 'string') {
    return res.status(400).json({ error: 'repositoryId is required' });
  }

  // Concurrency guard: max 3 active scans per user
  const activeScansCount = await prisma.scan.count({
    where: {
      ownerId: userId,
      status: { in: ['QUEUED', 'RUNNING'] }
    }
  });

  if (activeScansCount >= 3) {
    return res.status(429).json({
      error: 'Too many concurrent scans active. Please wait for current scans to finish.'
    });
  }

  const repo = await prisma.repository.findFirst({
    where: { id: repositoryId, ownerId: userId }
  });
  if (!repo) {
    return res.status(404).json({ error: 'Repository not found' });
  }

  const allowedScanners = ['semgrep', 'gitleaks', 'trivy', 'osv'];
  const scanners = Array.isArray(userScanners) && userScanners.length > 0
    ? userScanners.filter((s: unknown) => allowedScanners.includes(String(s)))
    : allowedScanners;

  const scan = await prisma.scan.create({
    data: {
      repositoryId: repo.id,
      ownerId: userId,
      scanners: scanners.join(','),
      status: 'QUEUED',
      progress: 0,
      logs: { create: { message: 'Scan queued for execution' } }
    },
    include: { repository: true }
  });

  await enqueueScan({
    scanId: scan.id,
    repositoryId: repo.id,
    ownerId: userId,
    url: repo.url,
    branch: repo.branch,
    scanners
  });

  res.status(202).json({
    ...scan,
    scanners
  });
});

scanRouter.delete('/:id', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const result = await prisma.scan.deleteMany({
    where: { id: String(id), ownerId: userId }
  });

  if (!result.count) {
    return res.status(404).json({ error: 'Scan not found' });
  }

  res.status(204).send();
});


