# CrowdStrike Falcon Queries

← [Back to Query Library](../README.md)

![CrowdStrike](https://img.shields.io/badge/platform-CrowdStrike_Falcon-red)

Event search queries for CrowdStrike Falcon (LogScale query syntax). Placeholders are written as `<LIKE_THIS>`.

## Contents

- [User Logons with Location](#user-logons-with-location)

---

## User Logons with Location

| | |
|---|---|
| **Purpose** | List user logon events with the source IP's country and city, to check for unusual locations. |
| **Log source** | Falcon endpoint telemetry, event `UserLogon` |
| **ATT&CK** | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |

```
#event_simpleName=UserLogon
| UserName = "<USERNAME>"
| ipLocation(aip)
| table([@timestamp, aid, UserName, aip, aip.country, aip.city])
```

> [!NOTE]
> The `aip` field is the host's external IP, so the location reflects where the **device** appears to be, not necessarily where the user is.

**False positives and tuning**
- Laptops on VPNs, mobile hotspots or travel produce unexpected locations. Compare with the user's normal pattern.
- Remove the `UserName` filter to see all logons, then narrow by time and host (`aid`).

**Sample output:** *Redacted screenshot to be added*
