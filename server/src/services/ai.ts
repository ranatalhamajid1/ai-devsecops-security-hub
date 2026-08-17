import type { Finding } from '../scanners/types.js';

export type Explanation = {
  explanation: string;
  impact: string;
  recommendation: string;
  secureExample: string;
  estimatedFixTime: string;
};

const fallback = (finding: Finding): Explanation => ({
  explanation: `${finding.title} was detected by ${finding.scanner}. ${finding.description ?? 'The scanner identified a pattern that may be exploitable or unsafe.'}`,
  impact: finding.severity === 'CRITICAL' || finding.severity === 'HIGH'
    ? 'An attacker may be able to access unauthorized data, execute unintended actions, or compromise the application integrity.'
    : 'This can increase attack surface and should be remediated during normal maintenance cycles.',
  recommendation: finding.recommendation ?? 'Validate untrusted input, use safe framework primitives, and add a regression test.',
  secureExample: '// Apply safe framework primitives, validate boundaries, and add security regression tests.',
  estimatedFixTime: finding.severity === 'CRITICAL' ? '15 minutes' : '30 minutes'
});

export async function explainFinding(finding: Finding): Promise<Explanation> {
  if (!process.env.OPENAI_API_KEY) {
    return fallback(finding);
  }

  try {
    const response = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: process.env.OPENAI_MODEL ?? 'gpt-4o-mini',
        temperature: 0.2,
        response_format: { type: 'json_object' },
        messages: [
          {
            role: 'system',
            content: 'You are a senior application security engineer. Return concise JSON with keys: explanation, impact, recommendation, secureExample, estimatedFixTime. Never invent CVEs.'
          },
          {
            role: 'user',
            content: JSON.stringify({
              title: finding.title,
              severity: finding.severity,
              scanner: finding.scanner,
              cveId: finding.cveId,
              filePath: finding.filePath,
              lineNumber: finding.lineNumber,
              description: finding.description
            })
          }
        ]
      })
    });

    if (!response.ok) return fallback(finding);
    const body: any = await response.json();
    const rawContent = body.choices?.[0]?.message?.content;
    if (!rawContent) return fallback(finding);

    const parsed = JSON.parse(rawContent);
    const base = fallback(finding);

    return {
      explanation: typeof parsed.explanation === 'string' ? parsed.explanation : base.explanation,
      impact: typeof parsed.impact === 'string' ? parsed.impact : base.impact,
      recommendation: typeof parsed.recommendation === 'string' ? parsed.recommendation : base.recommendation,
      secureExample: typeof parsed.secureExample === 'string' ? parsed.secureExample : base.secureExample,
      estimatedFixTime: typeof parsed.estimatedFixTime === 'string' ? parsed.estimatedFixTime : base.estimatedFixTime
    };
  } catch {
    return fallback(finding);
  }
}

