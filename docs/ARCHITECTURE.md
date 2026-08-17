# Architecture

```text
React/Vite -> Express API -> PostgreSQL
                    |
                    +-> Redis/BullMQ -> scan worker -> Git clone
                    |                         |
                    |                         +-> Semgrep
                    |                         +-> Gitleaks
                    |                         +-> Trivy
                    |                         +-> OSV Scanner
                    |
                    +-> optional OpenAI explanation service
                    +-> Prometheus /metrics -> Grafana
```

The API owns authentication, authorization boundaries, repository ownership, scan lifecycle, persistence, and reporting. Workers never receive client-side tokens; they receive an internal job payload and write status/logs through Prisma. Scanner output is normalized into the `Vulnerability` model so additional tools can be added without changing the UI contract.
