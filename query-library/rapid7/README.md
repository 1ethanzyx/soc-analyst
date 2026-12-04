# Rapid7 InsightIDR Queries

← [Back to Query Library](../README.md)

![Rapid7](https://img.shields.io/badge/platform-Rapid7_InsightIDR-orange)

Log Search queries for InsightIDR. Placeholders are written as `<LIKE_THIS>`.

> [!NOTE]
> Rapid7 is a tool I have limited exposure to, so these queries are simple and focused on sign-in and Office activity investigations.

## Contents

- [Impossible Travel and Sign-in Review](#impossible-travel-and-sign-in-review)
- [Sign-in Log Detail](#sign-in-log-detail)
- [Office Activity](#office-activity)

---

## Impossible Travel and Sign-in Review

| | |
|---|---|
| **Purpose** | Review sign-ins for a user from specific IPs, with country, app and device details, to support impossible travel checks. |
| **Log source** | Ingress Authentication log set (Entra ID sign-ins) |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

```
select("geoip_country_code", "source_json.properties.appDisplayName", "result", "source_ip",
       "source_json.properties.status.additionalDetails",
       "source_json.properties.deviceDetail.deviceId",
       "source_json.properties.deviceDetail.displayName",
       "source_json.properties.deviceDetail.trustType")
where("<USERNAME>" and ("source_ip" = "<IP_1>" or "source_ip" = "<IP_2>"))
limit(5000)
```

**False positives and tuning**
- GeoIP is approximate. VPNs, mobile carriers and cloud proxies cause false "impossible travel".
- Bracket the `or` conditions so the username filter applies to both IPs.
- A managed or compliant device ID that matches the user's usual device lowers the risk.

**Sample output:** *Redacted screenshot to be added*

---

## Sign-in Log Detail

| | |
|---|---|
| **Purpose** | Full sign-in detail for a user: country, ISP, result, app, user agent, device and session. |
| **Log source** | Ingress Authentication log set |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

> [!NOTE]
> Adapted from a query shared by a colleague.

```
select("timestamp", "user", "geoip_country_name", "geoip_organization", "result",
       "source_json.category", "source_json.properties.ipAddress",
       "source_json.properties.appDisplayName",
       "source_json.properties.status.additionalDetails",
       "source_json.properties.userAgent",
       "source_json.properties.deviceDetail.trustType",
       "source_json.properties.deviceDetail.operatingSystem",
       "source_json.properties.sessionId",
       "source_json.properties.deviceDetail.displayName")
where("<USERNAME>")
```

**False positives and tuning**
- Compare `geoip_organization` and `userAgent` against the user's normal pattern. Unusual hosting providers or scripted user agents are worth a closer look.
- Add a time range in the search window so the result set stays manageable.

**Sample output:** *Redacted screenshot to be added*

---

## Office Activity

| | |
|---|---|
| **Purpose** | See which files and objects a user touched in Microsoft 365, optionally limited to one IP. |
| **Log source** | Cloud Service Activity log set |
| **ATT&CK** | [T1213.002](https://attack.mitre.org/techniques/T1213/002/) Data from Information Repositories: SharePoint |

**User and IP**

```
select("action", "source_json.ObjectId")
where("<USERNAME>" and "source_ip" = "<IP_ADDRESS>")
```

**User only, grouped**

```
where("<USERNAME>")
groupby("action", "source_json.ObjectId")
```

> [!TIP]
> My notes say that wrapping a search term in regex slashes (`/term/i`) changes how case is handled. Confirm the exact behaviour in the Rapid7 documentation for your tenant before relying on it.

**False positives and tuning**
- High-volume actions from sync clients or normal collaboration look like bulk access. Compare against the user's baseline.
- Grouping by `ObjectId` quickly shows the most-touched files.

**Sample output:** *Redacted screenshot to be added*
