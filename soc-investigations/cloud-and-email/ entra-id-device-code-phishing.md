# Incident Investigation: Entra ID Device Code Phishing & OAuth Token Theft

**Category:** Cloud & Email Security (`cloud-and-email`)  
**Track:** 2026 Phishing: Beyond the Inbox  
**Verdict:** True Positive  
**Severity:** High  
**Compromised Identity:** `kate.henderson@arlowick-fs.com`  

---

## 1. Executive Summary

An external threat actor targeted employee **Kate Henderson** (`kate.henderson@arlowick-fs.com`) using a spearphishing email sent from a lookalike domain (`ms-teams-notify[.]io`). Instead of harvesting credentials through a fake login page, the adversary abused the **OAuth 2.0 Device Authorization Grant (`deviceCode`)** flow via a rogue application (`f2a9c817-3b4e-4d91-a7c0-8f1d2e3b5a6c`) originating from `185.125.0[.]44`.

Once the victim entered the attacker-generated device code on a legitimate Microsoft verification portal, Entra ID issued valid OAuth access and refresh tokens directly to the attacker (`T1528`), bypassing Multi-Factor Authentication (MFA). The threat actor then used **Microsoft Graph API** to silently enumerate the victim's inbox messages without needing malware or direct workstation access.

---

## 2. Attack Timeline & Investigation Walkthrough

### Stage 1: Initial Access — Phishing Delivery
* **Log Source:** Email Security Gateway / Mail Headers
* **Findings:** `kate.henderson@arlowick-fs.com` received a deceptive Microsoft Teams notification lure originating from `ms-teams-notify[.]io`.
* **Header Analysis:** Email authentication checks confirmed both **SPF** and **DMARC** failures, indicating an unauthenticated external sender spoofing Microsoft branding.

### Stage 2: Credential Access — OAuth Device Code Abuse (`T1528`)
* **Log Source:** Microsoft Entra ID Sign-In Logs
* **Findings:** Immediately following email delivery, sign-in logs recorded an anomalous session for `kate.henderson@arlowick-fs.com` from external IP **`185.125.0[.]44`**.
* **Protocol Anomaly:** Unlike baseline user sessions (interactive browser sign-ins from corporate egress IPs), this event used the **`deviceCode`** authentication protocol.
* **Rogue Application:** The `requestParameters` field revealed that the authorization request was initiated by an unrecognized third-party OAuth Client ID: **`f2a9c817-3b4e-4d91-a7c0-8f1d2e3b5a6c`**.

### Stage 3: Collection — Microsoft Graph API Mailbox Enumeration (`T1114.002`)
* **Log Source:** Microsoft Graph API / Cloud Audit Trail
* **Technical Context:** Microsoft Graph API acts as the unified REST gateway (`https://microsoft.com`) for Microsoft 365 cloud data. Because Graph API authenticates requests using OAuth bearer tokens rather than interactive passwords, the stolen token allowed the attacker to query cloud resources directly from `185.125.0[.]44`.
* **Data Accessed:** The attacker's primary enumeration call targeted the victim's inbox folder via the following Graph API endpoint:
  ```http
  GET /v1.0/users/kate.henderson@://arlowick-fs.com
  ```

---

## 3. Indicators of Compromise (IOCs)

| Indicator Type | Value (Defanged) | Role / Context |
| :--- | :--- | :--- |
| **Sender Domain** | `ms-teams-notify[.]io` | Phishing lure domain (failed SPF and DMARC) |
| **Source IP** | `185.125.0[.]44` | Attacker IP completing `deviceCode` flow and querying Graph API |
| **OAuth Client ID** | `f2a9c817-3b4e-4d91-a7c0-8f1d2e3b5a6c` | Rogue OAuth application used to solicit token authorization |
| **User Principal Name** | `kate.henderson@arlowick-fs.com` | Compromised Entra ID account |
| **Graph API Path** | `/v1.0/users/kate.henderson@://arlowick-fs.com` | First API endpoint enumerated post-compromise |

---

## 4. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Investigation Evidence |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1566.002` | Phishing: Spearphishing Link | Deceptive Teams notification from `ms-teams-notify[.]io` |
| **Credential Access** | `T1528` | Steal Application Access Token | Abusing OAuth `deviceCode` flow via rogue client `f2a9c817-3b4e-4d91-a7c0-8f1d2e3b5a6c` |
| **Defense Evasion** | `T1550.001` | Use Alternate Authentication Material: Application Access Token | Authenticating to Microsoft Graph API with stolen bearer token from `185.125.0[.]44` |
| **Collection** | `T1114.002` | Email Collection: Remote Email Collection | Enumerating inbox messages via `/v1.0/users/kate.henderson@://arlowick-fs.com` |

---

## 5. Containment, Eradication & Remediation

### Containment
* **Revoke Active Sessions:** Invalidated all active refresh tokens and sessions for `kate.henderson@arlowick-fs.com` (`Revoke-MgUserSignInSession`) to immediately terminate the attacker's Graph API access.
* **Block Attacker Infrastructure:** Blocked source IP `185.125.0[.]44` in Entra ID Named Locations and added `ms-teams-notify[.]io` to the Secure Email Gateway blocklist.

### Eradication & Recovery
* **Remove Rogue Application Grant:** Revoked OAuth permissions and deleted any enterprise application consent tied to Client ID `f2a9c817-3b4e-4d91-a7c0-8f1d2e3b5a6c`.
* **Purge Phishing Emails:** Searched mail logs across the tenant for messages from `ms-teams-notify[.]io` and purged matching emails from recipient mailboxes.
* **Account Hygiene Audit:** Performed a precautionary password reset and audited Kate's mailbox for malicious inbox forwarding rules or persistence mechanisms.
---

## 6. Detection Engineering (Microsoft Sentinel KQL)

To proactively detect future OAuth 2.0 Device Code phishing attempts and post-compromise Graph API mailbox enumeration, a custom KQL detection rule has been developed for this scenario:

* **Detection Rule:** [`detect-entra-device-code-phishing.kql`](./sentinel-kql/detect-entra-device-code-phishing.kql)
* **Log Sources:** `SigninLogs` (`AuthenticationProtocol == "deviceCode"`), `MicrosoftGraphActivityLogs`


### Long-Term Hardening
* **Block Device Code Flow:** Configure an Entra ID Conditional Access policy blocking the **Device code flow** authentication flow for all users except explicitly excluded, managed conference room/IoT devices.
* **Restrict User App Consent:** Disable unrestricted user consent to unverified third-party OAuth applications in Entra ID Enterprise Application settings.
* **Enforce DMARC Reject/Quarantine:** Update inbound mail filtering policies to reject or quarantine external messages failing both SPF and DMARC checks.
