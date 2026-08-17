import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { prisma } from '../lib/prisma.js';
import { requireAuth } from '../middleware/auth.js';
import { isSafeBranchName, isSupportedRepositoryUrl } from '../scanners/index.js';

export const repositoryRouter = Router();

const repoInput = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters'),
  url: z.string().trim().url().refine(isSupportedRepositoryUrl, {
    message: 'Only public HTTPS GitHub and GitLab repository URLs are supported (e.g., https://github.com/org/repo)'
  }),
  branch: z.string().trim().default('main').refine(isSafeBranchName, {
    message: 'Branch name must be alphanumeric (e.g., main, release/v1) and not start with special flags or hyphens'
  })
});

repositoryRouter.use(requireAuth);

repositoryRouter.get('/', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const repos = await prisma.repository.findMany({
    where: { ownerId: userId },
    orderBy: { updatedAt: 'desc' }
  });
  res.json(repos);
});

repositoryRouter.post('/', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const parsed = repoInput.safeParse(req.body);
  if (!parsed.success) {
    const errorMsg = parsed.error.issues.map(i => i.message).join('. ') || 'Invalid repository parameters';
    return res.status(400).json({ error: errorMsg });
  }
  const repo = await prisma.repository.create({
    data: {
      name: parsed.data.name,
      url: parsed.data.url,
      branch: parsed.data.branch,
      ownerId: userId
    }
  });
  res.status(201).json(repo);
});

repositoryRouter.delete('/:id', async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });

  const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const result = await prisma.repository.deleteMany({
    where: { id: String(id), ownerId: userId }
  });
  if (!result.count) {
    return res.status(404).json({ error: 'Repository not found' });
  }
  res.status(204).send();
});


