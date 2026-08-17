# AI DevSecOps Security Hub

Scan. Analyse. Secure. Automate.

The completed platform is a TypeScript monorepo with:

- React + Vite client dashboard
- Express API with JWT authentication and user/admin roles
- Prisma data model for users, repositories, scans, vulnerabilities, logs, AI reports, and notifications
- PostgreSQL via Docker Compose
- Scanner service boundary ready for Semgrep, Gitleaks, Trivy, and OSV integrations
- BullMQ/Redis background execution with a safe local fallback
- AI remediation explanations with OpenAI integration and offline fallback
- Prometheus-compatible metrics, Docker images, CI security gates, and deployment configuration

## Quick start

```bash
cp .env.example .env
docker compose up -d
npm install
npm run db:generate
npm run db:migrate --workspace server -- --name init
npm run dev
```

Client: http://localhost:5173  
API health: http://localhost:4000/health

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for production deployment, scanner installation, security posture, and monitoring.

The first registered user is a normal user. Set `role` directly in the database when promoting an account to admin.
