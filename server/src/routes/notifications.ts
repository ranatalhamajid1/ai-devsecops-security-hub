import { Router, type Request, type Response } from 'express';
import { prisma } from '../lib/prisma.js';
import { requireAuth } from '../middleware/auth.js';

export const notificationRouter = Router();
notificationRouter.use(requireAuth);

notificationRouter.get('/', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const notifications = await prisma.notification.findMany({
    where: { userId },
    orderBy: { createdAt: 'desc' },
    take: 20
  });
  res.json(notifications);
});

notificationRouter.patch('/:id/read', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  await prisma.notification.updateMany({
    where: { id: String(id), userId },
    data: { read: true }
  });
  res.status(200).json({ success: true });
});

notificationRouter.patch('/mark-all-read', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  await prisma.notification.updateMany({
    where: { userId, read: false },
    data: { read: true }
  });
  res.status(200).json({ success: true });
});
