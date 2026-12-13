# Hosting Proposal

Options for a first controlled public deployment of Phishing Guard, with
monthly cost estimates in US dollars and Saudi riyals (SAR = USD × 3.75, the
fixed peg). **Nothing here has been purchased or created.** Choosing a
provider, creating accounts and entering payment details are the owner's
decisions.

> **About the numbers.** They are planning ranges from the providers'
> published price levels, not quotes. Prices for Middle East regions were
> not verified line by line (written 2026-12-12). Before buying anything,
> price the exact configuration in the provider's calculator for the chosen
> region, and add tax (Saudi VAT is 15% where it applies).

## 1. What every option must provide

From [DEPLOYMENT.md](DEPLOYMENT.md): two containers (API and console), a
managed PostgreSQL 14+ with TLS, backups and point-in-time recovery, an HTTPS
endpoint with a certificate, a secret store, logs and basic monitoring.
Minimum useful size for a launch: API 1 vCPU / 1 GiB (2 Gunicorn workers),
console 0.25 vCPU / 128 MiB, database 1–2 vCPU / 2–4 GiB with 20 GiB storage.

**Saudi users:** a region inside the Kingdom gives the lowest latency
(typically under 20 ms) and keeps personal data in the country, which
simplifies compliance with the Personal Data Protection Law (PDPL).
Frankfurt or Bahrain add network distance (Gulf to Frankfurt is commonly
around 80–120 ms round trip; Bahrain far less). For an analysis API that is
noticeable but not disqualifying. Analyzed messages are personal data either
way; get advice on PDPL obligations before launch.

## 2. Options

### A. Small managed platform in Europe (lowest cost)

DigitalOcean App Platform (two containers) + Managed PostgreSQL, Frankfurt.

| Item | Mandatory | USD / month | SAR / month |
|---|---|---|---|
| API container (1 vCPU, 1–2 GiB) | yes | 12–25 | 45–94 |
| Console container (smallest) | yes | 5–12 | 19–45 |
| Managed PostgreSQL, 1 node, 1–2 GiB | yes | 15–30 | 56–113 |
| Standby node for high availability | recommended | +15–30 | +56–113 |
| Backups beyond the included 7 days / off-site copy | recommended | 1–5 | 4–19 |
| **Total, mandatory only** | | **≈ 32–67** | **≈ 120–250** |
| **Total with standby and off-site backups** | | **≈ 48–102** | **≈ 180–380** |

Trade-offs: simplest to operate; data outside the Kingdom; DigitalOcean
announced changes to its PostgreSQL plans from October–November 2026 (check
which plans still include a standby).

### B. In-Kingdom on Google Cloud, Dammam (me-central2) (recommended for Saudi users)

Cloud Run (API and console) + Cloud SQL for PostgreSQL + a global external
HTTPS load balancer with a Google-managed certificate + Secret Manager.

| Item | Mandatory | USD / month | SAR / month |
|---|---|---|---|
| Cloud Run, API with 1 minimum instance (avoids cold starts) | yes | 30–60 | 113–225 |
| Cloud Run, console | yes | 5–15 | 19–56 |
| Cloud SQL PostgreSQL, 1–2 vCPU, 3.75–7.5 GiB, 20 GiB SSD, backups + PITR | yes | 60–130 | 225–488 |
| Cloud SQL high availability (regional instance) | recommended | +60–130 | +225–488 |
| HTTPS load balancer (forwarding rule + traffic) | yes | 20–30 | 75–113 |
| Secret Manager, Cloud Logging at low volume | yes | 0–10 | 0–38 |
| **Total, mandatory only** | | **≈ 115–245** | **≈ 430–920** |
| **Total with high availability** | | **≈ 175–375** | **≈ 655–1,405** |

Trade-offs: data and compute in Saudi Arabia, low latency; more moving
parts (VPC connector or Cloud SQL connector for private database access).
The connector terminates TLS locally: set `DB_TLS_TERMINATED_LOCALLY=true`
only in that case ([ENCRYPTION.md](ENCRYPTION.md)).

### C. AWS (Bahrain today; the Saudi region when it is available)

ECS Fargate (two services) + RDS for PostgreSQL + Application Load Balancer
+ Secrets Manager. AWS has announced a Saudi Arabia region for December
2026; whether it is open, and which services it offers, must be checked at
the time of purchase.

| Item | Mandatory | USD / month | SAR / month |
|---|---|---|---|
| Fargate, API 1 vCPU / 2 GiB, always on | yes | 35–50 | 131–188 |
| Fargate, console 0.25 vCPU / 0.5 GiB | yes | 9–15 | 34–56 |
| RDS PostgreSQL db.t4g.small, 20 GiB gp3, 7-day backups | yes | 30–45 | 113–169 |
| RDS Multi-AZ | recommended | +30–45 | +113–169 |
| Application Load Balancer | yes | 20–30 | 75–113 |
| NAT gateway (only if the API calls the AI provider from private subnets) | conditional | 35–45 | 131–169 |
| Secrets Manager, CloudWatch at low volume | yes | 3–10 | 11–38 |
| **Total, mandatory only** | | **≈ 97–150** | **≈ 365–565** |
| **Total with Multi-AZ** | | **≈ 127–195** | **≈ 475–730** |

## 3. Costs common to every option

| Item | Mandatory | USD | SAR |
|---|---|---|---|
| Domain (.com) | yes | ≈ 10–20 / year | ≈ 38–75 / year |
| `.sa` domain (requires Saudi registration documents) | optional | check with SaudiNIC registrars | |
| TLS certificate | yes | 0 (provider-managed or Let's Encrypt) | 0 |
| Transactional email (password reset, verification) | optional | 0–20 / month | 0–75 / month |
| Uptime monitoring and alerting | recommended | 0–20 / month | 0–75 / month |
| External penetration test before launch | recommended | one-off, quote required | |
| AI layer (`ANTHROPIC_API_KEY`) | optional | usage-based, see below | |

**AI layer.** Cost per month ≈ calls × (input tokens × input price + output
tokens × output price), at the current published price of the configured
model (`claude-haiku-4-5-20251001`). The application's own ceiling is
`AI_MAX_CALLS_PER_DAY` calls per UTC day for the whole service (shared through
PostgreSQL, migration 0005), each with at most `AI_MAX_INPUT_CHARS` characters
of input and 600 output tokens, and no automatic retries. Set a monthly spend
limit in the provider's console as the hard cap, and leave the key unset
unless sending message text to the provider is acceptable to your users.

## 4. Recommendation

1. **Start with option B** (Google Cloud, Dammam), without high availability
   but with automated backups and point-in-time recovery: about
   **USD 115–245 (SAR 430–920) per month**. It keeps Saudi users' data in
   the Kingdom with the lowest latency.
2. Add database high availability once there are real users who depend on
   the service.
3. If the budget is the deciding factor and data residency is not required,
   option A runs the same images for about **USD 32–67 (SAR 120–250)**.
4. Do not rely on free tiers for a public product: they sleep, have no
   backups or SLA, and can change without notice.

Whatever is chosen, the steps after purchase are the same: DEPLOYMENT.md § 3,
then the launch checklist in DEPLOYMENT.md § 8.
