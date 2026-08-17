# Monitoring

Start Prometheus and Grafana with `docker compose up -d prometheus grafana`.

- Prometheus: http://localhost:9090
- Grafana: http://localhost:3000 (default first-login setup)
- API metrics: http://localhost:4000/metrics

Add Prometheus as a Grafana data source using `http://prometheus:9090`, then chart `security_hub_scans_total`, `security_hub_vulnerabilities_total`, and the user/repository gauges.
