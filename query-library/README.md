# Query Library

← [Back to main page](../README.md)

Detection and investigation queries I use for SOC triage, written with placeholders so they contain no real data. Each query lists its purpose, required log source, MITRE ATT&CK mapping, false positives and tuning notes.

> [!NOTE]
> Some queries are **investigation helpers** rather than detections. They speed up triage, so they have no ATT&CK technique and are marked "N/A".

## Platforms

| Platform | Queries | Page |
|---|---|---|
| Microsoft Sentinel / Defender (KQL) | 24 | [KQL queries](kql/README.md) |
| Rapid7 InsightIDR | 3 | [Rapid7 queries](rapid7/README.md) |
| CrowdStrike Falcon (LogScale) | 1 | [CrowdStrike queries](crowdstrike/README.md) |
| Splunk (SPL) | – | *Coming soon* |
| Sigma | – | *Coming soon* |

## KQL by category

| Category | Contents |
|---|---|
| [Identity and Sign-in](kql/README.md#identity-and-sign-in) | Sign-in search, multi-IP check, advanced sign-in check, device code, role changes, admin check |
| [Microsoft 365 and SharePoint](kql/README.md#microsoft-365-and-sharepoint) | File downloads, deletions, activity by user and IP |
| [Endpoint](kql/README.md#endpoint) | ClickFix, logon events, hash lookup for service installs |
| [Network and Perimeter](kql/README.md#network-and-perimeter) | Fortinet, SSL VPN, Syslog SNI, Azure diagnostics, Cloudflare |
| [Investigation Helpers](kql/README.md#investigation-helpers) | Table summary, time window, analytic rule health |

## Template

New queries follow the same layout: purpose, log source, ATT&CK, query, false positives and tuning, sample output.

## Conventions

- Placeholders are written as `<LIKE_THIS>`. Replace them before running.
- Lookback windows are included in each query. Adjust them to the investigation.
- No employer data, real IPs, usernames or hostnames appear anywhere in this repo.
