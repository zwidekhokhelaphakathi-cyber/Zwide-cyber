# 🛡️ Zwide-cyber | SOC, Cloud & Network Security Labs

Welcome to my cybersecurity lab repository. Here I document hands-on incident investigations, KQL detection engineering rules, and defensive hardening strategies.

---

## 🔐 Core Focus Areas

* **SOC Operations & Threat Detection:** Alert triage, multi-source log analysis, IOC enrichment, and end-to-end incident response reporting.
* **Cloud Security & SIEM:** Microsoft Sentinel KQL detection rules, Entra ID identity protection, and Microsoft Graph API abuse analysis.
* **Endpoint Forensics & Enterprise Networking:** Active Directory intrusion triage, malware/steganography analysis, and CCNA-level network defense.

---

## 📁 Repository Structure

* `/soc-investigations/cloud-and-email` – Cloud identity, OAuth token theft, vishing, and email security investigations
* `/soc-investigations/cloud-and-email/sentinel-kql` – Custom Microsoft Sentinel KQL detection and threat-hunting rules
* `/soc-investigations/endpoint-and-ad` – Endpoint forensics, disk image triage, and Active Directory intrusion write-ups

---

## 🔍 Incident Investigations & Detections Index

### Cloud & Email Security (`cloud-and-email`)

| Investigation | Attack Vector | MITRE ATT&CK | Detection Rule |
| :--- | :--- | :--- | :--- |
| [Entra ID Device Code Phishing & OAuth Token Theft](./soc-investigations/cloud-and-email/entra-id-device-code-phishing.md) | OAuth 2.0 `deviceCode` Flow & Graph API Enumeration | `T1528`, `T1114.002` | [`detect-entra-device-code-phishing.kql`](./soc-investigations/cloud-and-email/sentinel-kql/detect-entra-device-code-phishing.kql) |
| [Help-Desk Vishing & Rogue MFA Registration](./soc-investigations/cloud-and-email/passkey-vishing-rogue-mfa-investigation.md) | Voice Phishing, Passkey Enrollment & SharePoint Exfil | `T1556.006` | — |
| [Phishing Compensation Email Investigation](./soc-investigations/cloud-and-email/phishing-compensation-email-investigation.md) | Spearphishing Link / Credential Harvesting | `T1566.002` | — |
| [TeamFiltration Password Spraying Campaign](./soc-investigations/cloud-and-email/teamfiltration-password-spraying.md) | Cloud Password Spraying via Teams API | `T1110.003` | — |

### Endpoint & Active Directory (`endpoint-and-ad`)

| Investigation | Attack Vector | MITRE ATT&CK | Status |
| :--- | :--- | :--- | :--- |
| [AD Intrusion & Disk Image Lateral Movement](./soc-investigations/endpoint-and-ad/ad-intrusion-disk-image-to-lateral-movement.md) | Active Directory Compromise & Lateral Movement | `T1021`, `T1078` | Completed |
| [Steganographic PNG & Python Payload Analysis](./soc-investigations/endpoint-and-ad/steganographic-png-python-reverse-shell.md) | Steganography Delivery & Python Reverse Shell | `T1027.003`, `T1059.006` | Completed |

---

## 📜 Certifications

* **EC-Council Certified SOC Analyst (CSA)**
* **Fortinet FortiGate 7.4 Administrator**
* **Cisco Certified Network Associate (CCNA)**
* **Microsoft Certified: Azure Security Engineer Associate**

---

📫 **Connect:** [LinkedIn - Zwide Phakathi](https://www.linkedin.com/in/zwide-phakathi-4a1815a1/)
