export type Finding = {
  title: string; severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'; cveId?: string;
  cwe?: string; owaspCategory?: string; filePath?: string; lineNumber?: number;
  description?: string; recommendation?: string; scanner: string; fingerprint?: string;
};
export type ScannerContext = { sourceDir: string; log: (message: string, level?: string) => Promise<void> };
export type Scanner = { name: string; run: (context: ScannerContext) => Promise<Finding[]> };
