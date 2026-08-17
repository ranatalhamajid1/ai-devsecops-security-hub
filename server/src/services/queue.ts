import { Queue, Worker } from 'bullmq';
import { Redis } from 'ioredis';
import { prisma } from '../lib/prisma.js';
import { scanRepository } from '../scanners/index.js';
import { explainFinding } from './ai.js';

type JobData = {
  scanId: string;
  repositoryId: string;
  url: string;
  branch: string;
  ownerId: string;
  scanners: string[];
};

const connection = process.env.REDIS_URL
  ? new Redis(process.env.REDIS_URL, { maxRetriesPerRequest: null, lazyConnect: true })
  : null;

export const scanQueue = connection ? new Queue<JobData>('security-scans', { connection }) : null;

async function execute(data: JobData) {
  const writeLog = async (message: string, level = 'info') => {
    try {
      await prisma.scanLog.create({
        data: { scanId: data.scanId, message, level }
      });
    } catch (e) {
      console.error('Failed to write scan log:', e);
    }
  };

  try {
    await prisma.scan.update({
      where: { id: data.scanId },
      data: { status: 'RUNNING', startedAt: new Date(), progress: 5 }
    });

    await writeLog(`Initializing scan for ${data.url} (${data.branch}) with [${data.scanners.join(', ')}]`);

    const findings = await scanRepository(
      data.url,
      data.branch,
      data.scanners,
      writeLog,
      progress => prisma.scan.update({ where: { id: data.scanId }, data: { progress } }).then(() => undefined)
    );

    await prisma.vulnerability.deleteMany({ where: { scanId: data.scanId } });

    if (findings.length > 0) {
      await prisma.vulnerability.createMany({
        data: findings.map(f => ({ ...f, scanId: data.scanId }))
      });
    }

    // Generate AI explanations for findings (capped to 20 to preserve tokens/time)
    for (const finding of findings.slice(0, 20)) {
      try {
        const explanation = await explainFinding(finding);
        await prisma.aiReport.create({
          data: {
            scanId: data.scanId,
            explanation: explanation.explanation,
            impact: explanation.impact,
            recommendation: explanation.recommendation,
            secureExample: explanation.secureExample,
            estimatedFixTime: explanation.estimatedFixTime
          }
        });
      } catch (err: any) {
        await writeLog(`AI explanation generation note: ${err.message}`, 'warn');
      }
    }

    const severityWeights: Record<string, number> = { LOW: 1, MEDIUM: 4, HIGH: 12, CRITICAL: 25 };
    const scoreDeduction = findings.reduce((sum, f) => sum + (severityWeights[f.severity] ?? 2), 0);
    const score = Math.max(0, 100 - scoreDeduction);

    await prisma.scan.update({
      where: { id: data.scanId },
      data: {
        status: 'COMPLETED',
        progress: 100,
        securityScore: score,
        completedAt: new Date()
      }
    });

    await writeLog(`Scan finished successfully. Found ${findings.length} findings. Score: ${score}/100.`);

    // Record notification for user
    await prisma.notification.create({
      data: {
        userId: data.ownerId,
        title: 'Scan Completed',
        message: `Security scan for ${data.url} finished with score ${score}/100 (${findings.length} findings).`
      }
    }).catch(() => undefined);

  } catch (error: any) {
    console.error('Scan execution error:', error);
    await prisma.scan.update({
      where: { id: data.scanId },
      data: { status: 'FAILED', completedAt: new Date() }
    });
    await writeLog(`Scan failed: ${error.message}`, 'error');
    await prisma.notification.create({
      data: {
        userId: data.ownerId,
        title: 'Scan Failed',
        message: `Security scan for ${data.url} encountered an error: ${error.message}`
      }
    }).catch(() => undefined);
  }
}

if (connection) {
  new Worker<JobData>('security-scans', job => execute(job.data), { connection, concurrency: 2 });
}

export async function enqueueScan(data: JobData) {
  if (scanQueue) {
    await scanQueue.add('repository-scan', data, { removeOnComplete: 50, removeOnFail: 100 });
  } else {
    void execute(data);
  }
}

