# 🛡️ Zwide Phakathi | SOC Analyst & Cloud Security Portfolio

Welcome to my cybersecurity portfolio. With **10+ years of enterprise IT, systems, and network infrastructure experience**, I use this repository to document hands-on SOC incident investigations, custom SIEM detection rules, and practical defense strategies.

📫 **Connect with me:** [LinkedIn – Zwide Phakathi](https://linkedin.com)

---

## 🎯 What I Bring to a Security Team

* **Incident Triage & Response:** Investigating multi-stage attacks across cloud identities, corporate email, and Windows endpoints from initial alert to full containment.
* **SIEM & Detection Engineering:** Writing custom **Microsoft Sentinel (KQL)** queries to catch OAuth token theft, MFA bypasses, and suspicious API activity before data is stolen.
* **Infrastructure-First Defense:** Combining hands-on networking and firewall administration (Cisco & FortiGate) with cloud security controls (Entra ID & Azure) to stop threats at the perimeter and identity layer.

---

## 🔍 Hands-On Incident Investigations & Detections

Click any investigation below to read the full technical report, indicators of compromise (IOCs), MITRE ATT&CK mapping, and remediation steps.

### ☁️ Cloud Identity & Email Security

| Investigation | Summary of Attack | MITRE ATT&CK | Detection Query |
| :--- | :--- | :--- | :--- |
| [**Entra ID Device Code Phishing**](./soc-investigations/cloud-and-email/entra-id-device-code-phishing.md) | Tricked a user into authorizing a rogue OAuth app to bypass MFA and read emails via Graph API | `T1528`, `T1114.002` | [View KQL Rule](./soc-investigations/cloud-and-email/sentinel-kql/detect-entra-device-code-phishing.kql) |
| [**Help-Desk Vishing & Rogue MFA**](./soc-investigations/cloud-and-email/passkey-vishing-rogue-mfa-investigation.md) | Social engineering phone call used to register a rogue passkey and download SharePoint files | `T1556.006` | — |
| [**Phishing Compensation Lure**](./soc-investigations/cloud-and-email/phishing-compensation-email-investigation.md) | Targeted credential-harvesting email analyzed through headers, sender spoofing, and payload triage | `T1566.002` | — |
| [**TeamFiltration Password Spraying**](./soc-investigations/cloud-and-email/teamfiltration-password-spraying.md) | Automated cloud password-spraying campaign targeting corporate accounts via Microsoft Teams APIs | `T1110.003` | — |

### 🖥️ Endpoint Forensics & Active Directory

| Investigation | Summary of Attack | MITRE ATT&CK | Status |
| :--- | :--- | :--- | :--- |
| [**AD Intrusion & Disk Image Triage**](./soc-investigations/endpoint-and-ad/ad-intrusion-disk-image-to-lateral-movement.md) | Traced a rogue virtual disk mount, Active Directory enumeration, and lateral movement across hosts | `T1021`, `T1078` | Completed |
| [**Steganographic PNG & Python Shell**](./soc-investigations/endpoint-and-ad/steganographic-png-python-reverse-shell.md) | Uncovered malicious code hidden inside an image file that launched a Python reverse shell | `T1027.003`, `T1059.006` | Completed |

---

## 📜 Certifications

* **EC-Council Certified SOC Analyst (CSA)**
* **Fortinet FortiGate 7.4 Administrator**
* **Cisco Certified Network Associate (CCNA)**
* **Microsoft Certified: Azure Security Engineer Associate**

---

## 📂 Quick Folder Guide

* `soc-investigations/cloud-and-email/` – Cloud identity, OAuth abuse, and phishing incident reports
* `soc-investigations/cloud-and-email/sentinel-kql/` – Ready-to-use Microsoft Sentinel KQL detection queries
* `soc-investigations/endpoint-and-ad/` – Endpoint forensics and Active Directory intrusion reports
