# KQL Queries (Microsoft Sentinel and Defender)

← [Back to Query Library](../README.md)

![KQL](https://img.shields.io/badge/platform-KQL-blue)
![Sentinel](https://img.shields.io/badge/Microsoft-Sentinel-0078D4)
![Defender](https://img.shields.io/badge/Microsoft-Defender-0078D4)

Placeholders are written as `<LIKE_THIS>`. Replace them before running.

## Contents

| Category | Queries |
|---|---|
| [Identity and Sign-in](#identity-and-sign-in) | [Sign-in Log Search](#sign-in-log-search) · [Successful Sign-ins from Specific IPs](#successful-sign-ins-from-specific-ips) · [Advanced Sign-in Check](#advanced-sign-in-check) · [Device Code Sign-in Check](#device-code-sign-in-check) · [Privileged Role Assignments](#privileged-role-assignments) · [Admin Account Check](#admin-account-check) |
| [Microsoft 365 and SharePoint](#microsoft-365-and-sharepoint) | [SharePoint Downloads](#sharepoint-downloads) · [SharePoint Deletions](#sharepoint-deletions) · [Office Activity by User and IP](#office-activity-by-user-and-ip) |
| [Endpoint](#endpoint) | [ClickFix RunMRU Check](#clickfix-runmru-check) · [Defender Logon Attempts by IP](#defender-logon-attempts-by-ip) · [Windows Logon Events](#windows-logon-events) · [Hash Finder Multiple](#hash-finder-multiple) · [Hash Finder Unique](#hash-finder-unique) |
| [Network and Perimeter](#network-and-perimeter) | [Fortinet Action Summary](#fortinet-action-summary) · [CommonSecurityLog IP Lookup](#commonsecuritylog-ip-lookup) · [SSL VPN Event Summary](#ssl-vpn-event-summary) · [Syslog SNI Extraction](#syslog-sni-extraction) · [Azure Diagnostics Client Summary](#azure-diagnostics-client-summary) · [Azure Diagnostics Scanning Check](#azure-diagnostics-scanning-check) · [Cloudflare Website Access](#cloudflare-website-access) |
| [Investigation Helpers](#investigation-helpers) | [Table Summary](#table-summary) · [Time Window Search](#time-window-search) · [Analytic Rule Health](#analytic-rule-health) |

---

## Identity and Sign-in

### Sign-in Log Search

| | |
|---|---|
| **Purpose** | Easy-to-read view of all sign-ins matching a user or IP. |
| **Log source** | `SigninLogs` (Microsoft Entra ID) |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| search "<USER_UPN_OR_IP>"
| project TimeGenerated, Identity, DeviceDetail, AuthenticationDetails,
          Location, IPAddress, ResultSignature, ConditionalAccessStatus,
          AppDisplayName, Status, SessionId
```

**False positives and tuning**
- `search` scans every column, so a short term can match unrelated rows. Use a full UPN or IP.
- For large tenants, replace `search` with `where UserPrincipalName =~ "<USER_UPN>"` for speed.

**Sample output:** *Redacted screenshot to be added*

---

### Successful Sign-ins from Specific IPs

| | |
|---|---|
| **Purpose** | Confirm whether any successful sign-ins came from a list of suspect IPs. |
| **Log source** | `SigninLogs` |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts |

```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType == 0 // 0 = success
| where IPAddress in ("<IP_1>", "<IP_2>")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Location
```

**False positives and tuning**
- Corporate egress IPs and VPN ranges will match if included in the list.
- For a partial address or range, use `IPAddress startswith "<FIRST_THREE_OCTETS>."`.

**Sample output:** *Redacted screenshot to be added*

---

### Advanced Sign-in Check

| | |
|---|---|
| **Purpose** | At-a-glance view of a user's sign-ins with VPN and ASN hints, plus whether password and MFA passed. |
| **Log source** | `SigninLogs`, plus external IP lists (GeoLite2 ASN and a public VPN IP list) |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud Accounts · [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force |

> [!NOTE]
> Adapted from community Sentinel queries. The ASN list link below is a placeholder: paste the original source URL for the GeoLite2 ASN blocks list. VPN list credit: [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn).

```kql
let UPN = "<USER_UPN>";
let ASNlookup =
    externaldata (network: string, ASN: int, ASNorg: string)
    [@"<URL_TO_GEOLITE2_ASN_BLOCKS_IPV4_CSV>"]
    with (ignoreFirstRecord=true);
let SignInASNs = SigninLogs
    | where TimeGenerated > ago(30d)
    | where UserPrincipalName =~ UPN
    | evaluate ipv4_lookup(ASNlookup, IPAddress, network)
    | summarize by IPAddress, ASNorg;
let VPNIPS =
    externaldata (network: string)
    [@"https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"]
    with (ignoreFirstRecord=false);
let SignInVPN = SigninLogs
    | where TimeGenerated > ago(30d)
    | where UserPrincipalName =~ UPN
    | evaluate ipv4_lookup(VPNIPS, IPAddress, network)
    | extend IsVPN = 'True'
    | summarize by IPAddress, IsVPN;
SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName =~ UPN
| join kind=leftouter SignInASNs on IPAddress
| join kind=leftouter SignInVPN on IPAddress
| extend IsVPN = iff(IsVPN == 'True', '✅', '❌')
| extend d = parse_json(AuthenticationDetails)
| extend Password_Succeeded = iif(d[0].succeeded == true, '✅', '❌')
| extend MFA_Succeeded = iif(d[1].succeeded == 'true', '✅',
    iif(d[0].authenticationStepResultDetail has_any (
        'MFA requirement satisfied by claim in the token',
        'MFA successfully completed',
        'MFA completed in Azure AD'), '✅', 'N/A'))
| extend MFA_Succeeded = iif(Password_Succeeded == '❌', '❌', MFA_Succeeded)
| extend Login_Successful = iif(Status.errorCode == 0, '✅', '❌')
| extend Additional_Details = iif(Status.additionalDetails == '', 'None', Status.additionalDetails)
| extend Failure_Reason = iif(Status.failureReason == '', 'N/A', Status.failureReason)
| project TimeGenerated, UserPrincipalName,
          Country = tostring(LocationDetails.countryOrRegion),
          City = tostring(LocationDetails.city),
          IPAddress, Device = tostring(DeviceDetail.displayName),
          ASNorg, IsVPN, AuthenticationRequirement,
          Password_Succeeded, MFA_Succeeded, Login_Successful,
          Error_Code = Status.errorCode, Failure_Reason, AppDisplayName,
          MFA_Method = iif(tostring(MfaDetail.authMethod) == '', 'N/A', tostring(MfaDetail.authMethod)),
          OriginalRequestId, UserAgent, Additional_Details,
          ConditionalAccessStatus, ConditionalAccessPolicies, RiskState,
          AuthenticationDetails, NetworkLocationDetails,
          OperatingOS = DeviceDetail.operatingSystem,
          Browser = DeviceDetail.browser
| order by TimeGenerated
```

**False positives and tuning**
- A VPN flag does not mean malicious: many users run legitimate VPNs. Treat it as context, not a verdict.
- Commercial VPN lists lag behind new provider ranges, so a ❌ does not rule out a VPN.
- Reduce the 30-day window for very active accounts to keep the join fast.

**Sample output:** *Redacted screenshot to be added*

---

### Device Code Sign-in Check

| | |
|---|---|
| **Purpose** | Validate whether a suspicious sign-in used the device code flow, which is abused in phishing. |
| **Log source** | `SigninLogs` |
| **ATT&CK** | [T1528](https://attack.mitre.org/techniques/T1528/) Steal Application Access Token · [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

```kql
SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName =~ "<USER_UPN>"
| where AuthenticationProtocol == "deviceCode"
| extend DeviceName_ = tostring(DeviceDetail.displayName)
| extend TrustType_ = tostring(DeviceDetail.trustType)
| project TimeGenerated, UserPrincipalName, DeviceName_, TrustType_,
          AuthenticationProtocol, IPAddress, AppDisplayName
| order by TimeGenerated desc
```

**False positives and tuning**
- Legitimate device code use includes Azure CLI, input-constrained devices (TVs, IoT) and some admin tooling. Check the app and the user's role.
- If device code sign-ins are blocked by Conditional Access in your tenant, results here are blocked attempts, so check `ConditionalAccessStatus`.

**Sample output:** *Redacted screenshot to be added*

---

### Privileged Role Assignments

| | |
|---|---|
| **Purpose** | Find accounts recently added to sensitive roles when the alert doesn't show it clearly. |
| **Log source** | `AuditLogs` (Microsoft Entra ID) |
| **ATT&CK** | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles |

```kql
AuditLogs
| where TimeGenerated > ago(6h)
| where Category =~ "RoleManagement"
| where OperationName has "Add"
| search "Global Administrator" or "Privileged Role Administrator" or "User Administrator"
```

**False positives and tuning**
- Planned admin onboarding and Privileged Identity Management (PIM) activations create the same events. Cross-check against change tickets.
- Widen the window beyond 6 hours when investigating historic activity.

**Sample output:** *Redacted screenshot to be added*

---

### Admin Account Check

| | |
|---|---|
| **Purpose** | Quickly tell whether a user is likely an admin, and whether the account is newly created. |
| **Log source** | `IdentityInfo` (requires UEBA enabled in Sentinel) |
| **ATT&CK** | N/A: investigation helper (context for [T1078](https://attack.mitre.org/techniques/T1078/)) |

```kql
IdentityInfo
| where TimeGenerated >= ago(90d)
| where AccountUPN =~ "<USER_UPN>"
| extend IsAdminFlag =
    tolower(tostring(AssignedRoles)) has "admin"
    or tolower(tostring(AssignedRoles)) has "administrator"
    or tolower(Department) has_any ("it", "information technology", "security", "infrastructure", "systems", "engineering")
    or tolower(JobTitle) has_any ("it", "administrator", "engineer", "analyst", "technician", "security")
| extend IsAdmin = iff(IsAdminFlag, "✅", "❌")
| extend RecentlyCreated = iff(AccountCreationTime >= ago(7d), "✅", "❌")
| project AccountUPN, AccountName, IsAdmin, AccountCreationTime, RecentlyCreated,
          AssignedRoles, Department, JobTitle, IsAccountEnabled, AccountSID,
          TimeGenerated, GivenName, Surname
```

**False positives and tuning**
- The department and job title checks are broad, so IT and security staff without admin roles will show ✅. Treat ✅ as "worth a closer look" and confirm in the role assignments.
- `IdentityInfo` can have several rows per user. Add `| summarize arg_max(TimeGenerated, *) by AccountUPN` for the latest only.

**Sample output:** *Redacted screenshot to be added*

---

## Microsoft 365 and SharePoint

### SharePoint Downloads

| | |
|---|---|
| **Purpose** | List files a user downloaded from SharePoint or OneDrive. |
| **Log source** | `OfficeActivity` (Office 365 connector) |
| **ATT&CK** | [T1213.002](https://attack.mitre.org/techniques/T1213/002/) Data from Information Repositories: SharePoint |

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where UserId =~ "<USER_UPN>"
| where Operation == "FileDownloaded"
| project-reorder TimeGenerated, RecordType, Operation, UserId, ClientIP,
                  Site_Url, SourceRelativeUrl
```

**False positives and tuning**
- Sync clients and normal working patterns generate many downloads. Look for volume spikes, unusual IPs and sensitive sites.
- Add `| summarize count() by bin(TimeGenerated, 1h)` to spot mass downloads.

**Sample output:** *Redacted screenshot to be added*

---

### SharePoint Deletions

| | |
|---|---|
| **Purpose** | Show file deletions and recycle-bin activity by a user. |
| **Log source** | `OfficeActivity` |
| **ATT&CK** | [T1485](https://attack.mitre.org/techniques/T1485/) Data Destruction |

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where UserId =~ "<USER_UPN>"
| where Operation contains "Delete" or Operation contains "Recycle"
| project-reorder TimeGenerated, RecordType, Operation, UserId, ClientIP,
                  Site_Url, SourceRelativeUrl
```

**False positives and tuning**
- Routine housekeeping and automated retention policies delete files. Compare volume against the user's normal baseline.
- Distinguish recycle (recoverable) from permanent deletion when scoping impact.

**Sample output:** *Redacted screenshot to be added*

---

### Office Activity by User and IP

| | |
|---|---|
| **Purpose** | Easy-read view of all Office 365 operations tied to a user and an IP. |
| **Log source** | `OfficeActivity` |
| **ATT&CK** | [T1213.002](https://attack.mitre.org/techniques/T1213/002/) · [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| search "<USER_UPN>" and "<IP_ADDRESS>"
| project-reorder TimeGenerated, RecordType, Operation, UserId, ClientIP,
                  OfficeObjectId, Site_Url, SourceRelativeUrl, SourceFileName
```

**False positives and tuning**
- Use full values for both terms to avoid broad matches.
- To reduce noise, replace `search` with `where UserId =~ "<USER_UPN>" and ClientIP has "<IP_ADDRESS>"`.

**Sample output:** *Redacted screenshot to be added*

---

## Endpoint

### ClickFix RunMRU Check

| | |
|---|---|
| **Purpose** | Detect commands pasted into the Windows Run dialog, a ClickFix social-engineering pattern. |
| **Log source** | `DeviceRegistryEvent` (Microsoft Defender for Endpoint) |
| **ATT&CK** | [T1204.004](https://attack.mitre.org/techniques/T1204/004/) User Execution: Malicious Copy and Paste |

```kql
DeviceRegistryEvent
| where Timestamp > datetime(<START_TIME>)
| where DeviceName startswith "<DEVICE_NAME>"
| where RegistryKey has @"Explorer\RunMRU"
| project Timestamp, ActionType, RegistryValueName, RegistryValueData,
          InitiatingProcessFileName
| order by Timestamp asc
```

**False positives and tuning**
- Admins and IT staff legitimately use the Run dialog. Look for `powershell`, `mshta`, `curl`, base64 strings or long pasted commands in `RegistryValueData`.
- Pivot to `DeviceProcessEvents` for the child processes launched at the same time.

**Sample output:** *Redacted screenshot to be added*

---

### Defender Logon Attempts by IP

| | |
|---|---|
| **Purpose** | Summarise logon attempt outcomes involving a specific IP address. |
| **Log source** | `DeviceLogonEvents` (Defender for Endpoint) |
| **ATT&CK** | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force · [T1078](https://attack.mitre.org/techniques/T1078/) |

```kql
DeviceLogonEvents
| where Timestamp > ago(7d)
| search "<IP_ADDRESS>"
| summarize count() by ActionType
```

**False positives and tuning**
- A mix of `LogonFailed` followed by `LogonSuccess` from one IP is the pattern to escalate.
- Internal vulnerability scanners and misconfigured services also produce failed logons.

**Sample output:** *Redacted screenshot to be added*

---

### Windows Logon Events

| | |
|---|---|
| **Purpose** | Review successful (4624) or failed (4625) Windows logons, optionally filtered by user or device. |
| **Log source** | `SecurityEvent` (Windows Security log) |
| **ATT&CK** | [T1078](https://attack.mitre.org/techniques/T1078/) · [T1110](https://attack.mitre.org/techniques/T1110/) |

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4624 // use 4625 for failed logons
// | where Account contains "<USERNAME>"
// | where Computer contains "<DEVICE>"
| project-reorder TimeGenerated, Account, Computer, EventID, IpAddress,
                  LogonType, LogonTypeName
```

**False positives and tuning**
- Machine accounts (ending in `$`) and service logons (types 3 and 5) create a lot of noise. Filter by `LogonType` such as 10 (RemoteInteractive) when hunting remote access.

**Sample output:** *Redacted screenshot to be added*

---

### Hash Finder Multiple

| | |
|---|---|
| **Purpose** | Find hashes for several executables at once, useful when alerts show rare service installs without hashes. |
| **Log source** | `SecurityEvent` with Sysmon-style `EventData` (requires hash logging to be ingested) |
| **ATT&CK** | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) Create or Modify System Process: Windows Service |

```kql
let Executables = dynamic([
    "<EXECUTABLE_1>.exe",
    "<EXECUTABLE_2>.exe",
    "<EXECUTABLE_3>.exe"
]);
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventData has_any (Executables)
| where EventData has_any ("Hashes", "MD5", "SHA")
| project TimeGenerated, Computer, EventID, EventData
```

**False positives and tuning**
- **Check the host.** Confirm the results come from the same host as the alert, or you may validate the wrong file.
- Legitimate software installs create services too. Compare hashes against VirusTotal or a known-good source.

**Sample output:** *Redacted screenshot to be added*

---

### Hash Finder Unique

| | |
|---|---|
| **Purpose** | Extract the image path and hash for specific executables, one row per unique hash. Sometimes more accurate than the multi version. |
| **Log source** | `SecurityEvent` with Sysmon-style `EventData` |
| **ATT&CK** | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) |

```kql
let Executables = dynamic(["<EXECUTABLE_1>.exe", "<EXECUTABLE_2>.exe"]);
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventData has_any (Executables)
| where EventData has_any ("Hashes", "MD5", "SHA")
| extend Image = extract(@"Name=""Image"">([^<]+)<", 1, EventData)
| extend Hashes = extract(@"Name=""Hashes"">([^<]+)<", 1, EventData)
| summarize arg_max(TimeGenerated, *) by Hashes
| project TimeGenerated, Computer, Image, Hashes
```

**False positives and tuning**
- The regex depends on the `EventData` XML format. If your logs differ, `Image` and `Hashes` will be empty.
- Because it keeps one row per hash, it won't show every host that ran the file. Use the multi version for scoping.

**Sample output:** *Redacted screenshot to be added*

---

## Network and Perimeter

### Fortinet Action Summary

| | |
|---|---|
| **Purpose** | Summarise firewall actions (allow, deny, close) for a specific IP. |
| **Log source** | `CommonSecurityLog` (Fortinet via CEF) |
| **ATT&CK** | N/A: investigation helper |

```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DeviceVendor == "Fortinet"
| search "<IP_ADDRESS>"
| summarize count() by DeviceAction, SourceIP
```

**False positives and tuning**
- `search` matches the IP in any field, so results can include traffic where it is the destination. Filter on `SourceIP` or `DestinationIP` to be specific.

**Sample output:** *Redacted screenshot to be added*

---

### CommonSecurityLog IP Lookup

| | |
|---|---|
| **Purpose** | Pivot from a threat intelligence IP match to the related firewall events. |
| **Log source** | `CommonSecurityLog` |
| **ATT&CK** | N/A: investigation helper |

```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where SourceIP == "<IP_ADDRESS>"
```

**False positives and tuning**
- TI feeds can flag shared infrastructure (CDNs, cloud hosting). Check context before treating a match as malicious.

**Sample output:** *Redacted screenshot to be added*

---

### SSL VPN Event Summary

| | |
|---|---|
| **Purpose** | Summarise what happened in SSL VPN events tied to suspicious IPs. |
| **Log source** | `CommonSecurityLog` (including the `MaliciousIP` TI field) |
| **ATT&CK** | [T1133](https://attack.mitre.org/techniques/T1133/) External Remote Services · [T1110](https://attack.mitre.org/techniques/T1110/) |

**Multiple IPs**

```kql
let SuspiciousIPs = dynamic([
    "<IP_1>",
    "<IP_2>",
    "<IP_3>"
]);
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where MaliciousIP in (SuspiciousIPs)
| summarize EventCount = count() by Message
| order by EventCount desc
```

**Single IP**

```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| search "<IP_ADDRESS>"
| summarize EventCount = count() by Message
| order by EventCount desc
```

**False positives and tuning**
- Failed logins from internet scanners are constant background noise. Prioritise IPs with a successful login or a following connection.

**Sample output:** *Redacted screenshot to be added*

---

### Syslog SNI Extraction

| | |
|---|---|
| **Purpose** | Extract the destination hostname (SNI or `dstname`) from syslog when the traffic goes to a CDN and TI has flagged the IP, so you can see which site it actually was. |
| **Log source** | `Syslog` (firewall logs with `sni=` or `dstname=` fields) |
| **ATT&CK** | N/A: investigation helper |

```kql
Syslog
| where TimeGenerated > ago(7d)
| search "<IP_ADDRESS>"
| extend SNI = extract(@"sni=""([^""]+)""", 1, SyslogMessage)
| extend dstname = extract(@"dstname=""([^""]+)""", 1, SyslogMessage)
| where isnotempty(SNI) or isnotempty(dstname)
| distinct SNI, dstname
```

**False positives and tuning**
- Field names vary by vendor. Adjust the regex to match your firewall's log format.
- Shared CDN IPs mean a TI hit on the IP says little. The hostname is what matters.

**Sample output:** *Redacted screenshot to be added*

---

### Azure Diagnostics Client Summary

| | |
|---|---|
| **Purpose** | Summarise HTTP methods and response codes from one client IP against Azure-hosted services (for example Application Gateway or WAF), to spot odd behaviour. |
| **Log source** | `AzureDiagnostics` |
| **ATT&CK** | [T1595](https://attack.mitre.org/techniques/T1595/) Active Scanning |

```kql
AzureDiagnostics
| where TimeGenerated > ago(7d)
| where clientIP_s == "<IP_ADDRESS>"
| summarize count() by clientIP_s, httpMethod_s, httpStatus_d
// To check for malformed or multiple user agents, add userAgent_s to the
// summarize if your log schema includes it.
```

**False positives and tuning**
- Monitoring tools and uptime checkers produce repetitive requests from one IP.

**Sample output:** *Redacted screenshot to be added*

---

### Azure Diagnostics Scanning Check

| | |
|---|---|
| **Purpose** | Show requests from an IP that did **not** return 403 or 404, to see whether a scanner got any real responses. |
| **Log source** | `AzureDiagnostics` |
| **ATT&CK** | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning · [T1190](https://attack.mitre.org/techniques/T1190/) |

```kql
AzureDiagnostics
| where TimeGenerated > ago(7d)
| where clientIP_s == "<IP_ADDRESS>"
| where httpStatus_d !in (403, 404)
```

> [!TIP]
> Writing `!= 404 or 403` looks right but isn't: each side of `or` must be a full condition, so it can't exclude both codes. Use `!in (403, 404)` instead.

**False positives and tuning**
- Any 200 response to a scanner means it reached a real resource. Check which paths were hit.
- Redirects (301 and 302) are common for normal browsing, so exclude them if they drown out the signal.

**Sample output:** *Redacted screenshot to be added*

---

### Cloudflare Website Access

| | |
|---|---|
| **Purpose** | See which hostnames and paths an IP accessed through Cloudflare, and the response codes. |
| **Log source** | `Cloudflare_CL` (custom log table from the Cloudflare connector) |
| **ATT&CK** | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application · [T1595](https://attack.mitre.org/techniques/T1595/) |

```kql
Cloudflare_CL
| where TimeGenerated > ago(7d)
| search "<IP_ADDRESS>"
| summarize Count = count() by ClientRequestHost_s, ClientRequestPath_s, EdgeResponseStatus_d
// Row-level detail:
// | project-reorder TimeGenerated, ClientIP_s, ClientRequestHost_s,
//                   ClientRequestMethod_s, ClientRequestPath_s, EdgeResponseStatus_d
```

**False positives and tuning**
- Column names depend on how your connector ingests Cloudflare logs. Adjust if yours differ.
- Search-engine crawlers and uptime monitors can look like scanning. Check the user agent.

**Sample output:** *Redacted screenshot to be added*

---

## Investigation Helpers

### Table Summary

| | |
|---|---|
| **Purpose** | See which tables an entity (IP, username, hostname) appears in, to find where to look next. |
| **Log source** | All ingested tables |
| **ATT&CK** | N/A: investigation helper |

```kql
search "<IP_OR_USERNAME>"
| summarize Count = count() by $table
| sort by Count desc
```

**False positives and tuning**
- `search` across all tables is expensive. Always set a time range in the query window and avoid short or common terms.

**Sample output:** *Redacted screenshot to be added*

---

### Time Window Search

| | |
|---|---|
| **Purpose** | Look at events 5 minutes either side of an alert time. |
| **Log source** | Any table |
| **ATT&CK** | N/A: investigation helper |

```kql
let target = datetime(<ALERT_TIME_UTC>); // copy from the alert, e.g. 2026-01-01T12:00:00Z
<TABLE_NAME>
| search "<SEARCH_TERM>"
| where TimeGenerated between (target - 5m .. target + 5m)
```

**False positives and tuning**
- Widen the window (10 to 30 minutes) when looking for lead-up or follow-on activity.
- Check whether the alert time is UTC or local before using it.

**Sample output:** *Redacted screenshot to be added*

---

### Analytic Rule Health

| | |
|---|---|
| **Purpose** | Check whether an analytic rule is running successfully or failing. Useful for data source and detection health monitoring. |
| **Log source** | `SentinelHealth` (requires health monitoring enabled) |
| **ATT&CK** | N/A: detection engineering health |

```kql
set maxoutputcolumns = 4000;
SentinelHealth
| where TimeGenerated > ago(7d)
| where SentinelResourceName contains "<RULE_NAME>"
| summarize count() by Status
```

**False positives and tuning**
- Occasional failures can be transient. Look for repeated failures or a rule that has stopped running.

**Sample output:** *Redacted screenshot to be added*
