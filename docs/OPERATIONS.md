# Operations runbook

## Local

```bash
cp .env.example .env
docker compose up -d
npm install
npm run db:generate
npm run db:migrate --workspace server -- --name init
npm run dev
```

Install Semgrep, Gitleaks, Trivy, OSV-Scanner, and Git on the worker host. If a binary is unavailable, the scan completes and the log records the skipped adapter.

## Production

Use managed PostgreSQL and Redis. Set a high-entropy `JWT_SECRET`, an allow-listed `CLIENT_URL`, and provider credentials as platform secrets. Run Prisma migrations during release:

```bash
npx prisma migrate deploy --schema server/prisma/schema.prisma
```

Expose `/health` for liveness and `/metrics` to Prometheus. Keep the API and queue worker in separate processes when scaling beyond one instance; the worker is enabled automatically when `REDIS_URL` is configured.

## Security posture

- Repository intake accepts only HTTPS GitHub/GitLab URLs and never interpolates URLs into a shell command.
- Passwords use bcrypt cost 12. Helmet, CORS, rate limiting, validation, ownership checks, and cascading deletion are enabled.
- AI explanations are advisory. Findings remain scanner-authored, and the fallback works without sending source code to an external provider.
- Never store provider keys or repository credentials in the database or client bundle.
