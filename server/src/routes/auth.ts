import { Router, type Request, type Response } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { prisma } from '../lib/prisma.js';
import { getJwtSecret, requireAuth } from '../middleware/auth.js';

export const authRouter = Router();
const credentials = z.object({
  name: z.string().min(2).optional(),
  email: z.string().email(),
  password: z.string().min(8)
});

const tokenFor = (user: { id: string; role: 'USER' | 'ADMIN' }) =>
  jwt.sign({ id: user.id, role: user.role }, getJwtSecret(), { expiresIn: '7d' });

authRouter.post('/register', async (req: Request, res: Response) => {
  const parsed = credentials.safeParse(req.body);
  if (!parsed.success || !parsed.data.name) {
    return res.status(400).json({ error: 'Name, email, and an 8+ character password are required' });
  }
  const existing = await prisma.user.findUnique({ where: { email: parsed.data.email.toLowerCase() } });
  if (existing) {
    return res.status(409).json({ error: 'An account with this email already exists' });
  }
  const user = await prisma.user.create({
    data: {
      name: parsed.data.name.trim(),
      email: parsed.data.email.toLowerCase().trim(),
      passwordHash: await bcrypt.hash(parsed.data.password, 12)
    }
  });
  res.status(201).json({
    token: tokenFor(user),
    user: { id: user.id, name: user.name, email: user.email, role: user.role }
  });
});

authRouter.post('/login', async (req: Request, res: Response) => {
  const parsed = credentials.omit({ name: true }).safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Valid email and password are required' });
  }
  const user = await prisma.user.findUnique({
    where: { email: parsed.data.email.toLowerCase().trim() }
  });
  if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }
  res.json({
    token: tokenFor(user),
    user: { id: user.id, name: user.name, email: user.email, role: user.role }
  });
});

authRouter.get('/me', requireAuth, async (req: Request, res: Response) => {
  const userId = req.user?.id;
  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { id: true, name: true, email: true, role: true, createdAt: true }
  });
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }
  res.json({ user });
});


