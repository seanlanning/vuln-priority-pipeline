# Live run results

## Data loaded

| Source | Rows | Detail |
|---|---|---|
| epss | 424895 | score_date 2026-12-10T12:00:21Z |
| kev | 1825 | catalog 2026.12.10 |
| nvd | 12243 | since 2026-12-04T04:12:44.046695+00:00 |

## Headline

- **12,214** CVEs scored
- **1,373** are rated CRITICAL by CVSS, but **526** of those have no exploitation signal (not in KEV, EPSS < 1%)
- **1,825** are confirmed exploited in the wild (CISA KEV) and land in P1

## Priority tiers

| Tier | Label | CVEs | % of all | Ransomware |
|---|---|---|---|---|
| P1 | Patch now | 1825 | 14.9 | 364 |
| P2 | Patch this week | 206 | 1.7 | 0 |
| P3 | Patch this month | 4560 | 37.3 | 0 |
| P4 | Backlog | 5623 | 46.0 | 0 |

## Top 10 to patch right now

| CVE | Vendor | Product | CVSS | EPSS % | Ransomware |
|---|---|---|---|---|---|
| CVE-2026-20131 | Cisco | Secure Firewall Management Center (FMC) | 10.0 | 94.5 | yes |
| CVE-2026-72898 | Metabase | Metabase | 10.0 | 99.1 | yes |
| CVE-2021-22205 | GitLab | Community and Enterprise Editions | 10.0 | 99.7 | yes |
| CVE-2025-55182 | Meta | React Server Components | 10.0 | 99.7 | yes |
| CVE-2024-3400 | Palo Alto Networks | PAN-OS | 10.0 | 100.0 | yes |
| CVE-2024-1709 | ConnectWise | ScreenConnect | 10.0 | 100.0 | yes |
| CVE-2019-11510 | Ivanti | Pulse Connect Secure | 10.0 | 100.0 | yes |
| CVE-2020-0796 | Microsoft | SMBv3 | 10.0 | 99.8 | yes |
| CVE-2021-44228 | Apache | Log4j2 | 10.0 | 100.0 | yes |
| CVE-2025-52691 | SmarterTools | SmarterMail | 10.0 | 86.6 | yes |

## Vendors with the most P1s

| Vendor | P1 patch now | Ransomware CVEs | Total CVEs |
|---|---|---|---|
| Microsoft | 395 | 118 | 694 |
| Cisco | 105 | 7 | 119 |
| Apple | 96 | 0 | 103 |
| Adobe | 83 | 11 | 174 |
| Google | 77 | 0 | 196 |
| Oracle | 46 | 13 | 103 |
| Apache | 43 | 8 | 89 |
| Ivanti | 38 | 12 | 38 |
| Linux | 33 | 2 | 107 |
| Fortinet | 33 | 14 | 60 |

## Most recent additions to CISA KEV

| CVE | Vendor | Product | Added |
|---|---|---|---|
| CVE-2026-0342 | Palo Alto Networks | PAN-OS | 2026-12-10 |
| CVE-2026-105519 | Microsoft | Windows | 2026-12-10 |
| CVE-2026-136858 | JetBrains | TeamCity | 2026-12-10 |
| CVE-2026-147577 | Fortinet | FortiAnalyzer and FortiManager | 2026-12-10 |
| CVE-2026-131530 | Cisco | Secure Email Gateway | 2026-12-09 |
| CVE-2026-142748 | Microsoft | .NET Framework | 2026-12-09 |
| CVE-2026-144435 | F5 | AI Guardrails and Red Team | 2026-12-09 |
| CVE-2026-145717 | F5 | BIG-IP APM | 2026-12-09 |
| CVE-2026-23871 | Meta Platforms | WhatsApp | 2026-12-09 |
| CVE-2026-52910 | Linux | Kernel | 2026-12-09 |
