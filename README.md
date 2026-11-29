# SIEM Deployment, Detection Engineering & Incident Investigation Lab (Wazuh)

## 📌 Project Overview
This project demonstrates the end-to-end deployment of a containerized **Wazuh SIEM** stack (`Manager`, `Indexer`, and `Dashboard`), Windows endpoint telemetry collection, **File Integrity Monitoring (FIM)**, custom XML detection rule engineering, and simulated intrusion investigation mapped to the **MITRE ATT&CK** framework.

Rather than stopping at basic tool installation, this lab focuses on the full detection engineering lifecycle: **Raw Endpoint Telemetry → Log Parsing & Normalization → Custom Rule Correlation → Alert Triage & Forensic Analysis**.

---

## 🏗️ Lab Architecture
* **SIEM Stack:** Wazuh v4.14.10 deployed via Docker Compose (`wazuh.manager`, `wazuh.indexer`, `wazuh.dashboard`) on Windows 11 (WSL 2 backend).
* **Monitored Endpoint:** Windows host (`WazuhSvc` agent) forwarding Windows Event Logs (`Security`, `System`, `Application`) and real-time `syscheck` file integrity telemetry over encrypted agent-manager channels.
* **Frameworks Applied:** MITRE ATT&CK (`T1552` Unsecured Credentials, `T1110` Brute Force), NIST SP 800-61 Incident Handling Lifecycle.

```text
+-----------------------+        TLS/1514         +-----------------------------------+

|   Windows Endpoint    | ----------------------> |        Wazuh Manager (Docker)     |
| - Wazuh Agent         |                         | - Log Collector & Decoders        |
| - Windows Event Logs  |                         | - Analysis Engine & local_rules   |
| - Real-Time FIM       |                         +-----------------+-----------------+
+-----------------------+                                           |
                                                                    v
+-----------------------+        HTTPS/443        +-----------------------------------+

|    Analyst Browser    | <---------------------- |   Wazuh Dashboard & Indexer       |
| - Threat Hunting UI   |                         | - OpenSearch Indexing             |
| - Alert Triage & JSON |                         | - MITRE ATT&CK Visualization      |
+-----------------------+                         +-----------------------------------+
```

---

## 🛠️ Phase 1: File Integrity Monitoring (FIM) & Custom Detection Engineering

### Objective
Detect unauthorized creation, modification, or deletion of sensitive credential files in real time and escalate high-risk changes above baseline informational noise.

### Configuration (`ossec.conf`)
Configured the Windows agent's `<syscheck>` module with `realtime="yes"` and `check_all="yes"` (tracking MD5/SHA-1/SHA-256 hashes, file size, owner, and permissions) on a monitored directory (`C:\lab_watch`).

### Custom Detection Rule (`local_rules.xml`)
By default, Wazuh classifies standard file additions and modifications as low-to-medium severity events (`Rule 550`, `Rule 553`, `Rule 554`, Level `5–7`). To prioritize potential credential harvesting or tampering, I authored a custom child rule (`100001`) using PCRE2 regex matching and mapped it to **MITRE ATT&CK T1552**:

```xml
<group name="local,syscheck,custom_fim,">
  <rule id="100001" level="12">
    <if_sid>550,553,554</if_sid>
    <match type="pcre2">(?i)lab_watch.*(password|secret|credential)</match>
    <description>CRITICAL: Sensitive credential file tampered with in lab_watch</description>
    <mitre>
      <id>T1552</id>
    </mitre>
  </rule>
</group>
```

### Validation & Tuning Insights
* **Syntax Verification:** Validated rule syntax prior to service reload using `/var/ossec/bin/wazuh-analysisd -t` to prevent XML parsing failures from blocking the analysis daemon.
* **Baseline Scan Behavior:** Verified that real-time directory monitoring (`realtime="yes"`) activates only after the agent completes its initial baseline `syscheck` inventory scan.
* **Forensic Artifacts Captured:** Confirmed alert JSON documents captured before/after SHA-256 hashes (`syscheck.sha256_after`), exact file path, timestamp, and modifying user context.

---

## 🔍 Phase 2: Simulated Intrusion & Log Analysis (Brute-Force Attack)

### Objective
Simulate a network-based credential brute-force attack against a Windows host and analyze how the SIEM correlates individual authentication failures into a high-severity incident alert.

### Attack Simulation
Executed a localized PowerShell script generating 8 rapid failed SMB authentication attempts against a non-existent user account (`lab_attacker`) over `127.0.0.1\IPC$` to generate authentic **Windows Security Event ID `4625`** logs without triggering local account lockouts:

```powershell
1..8 | ForEach-Object {
    net use \\127.0.0.1\IPC\$ /user:lab_attacker "WrongPass\(_!" 2>\)null
    Start-Sleep -Milliseconds 300
}
```

### Investigation & Forensic Findings
1. **Initial Alert Trigger (`Rule 60122`, Level 5):** Each individual `Event ID 4625` triggered Wazuh's Windows authentication failure rule (*Logon Failure - Unknown user or bad password*).
2. **Stateful Correlation (`Rule 60204`, Level 10):** Upon reaching the frequency threshold within a short time window, Wazuh's correlation engine escalated the activity to a Level 10 alert (*Multiple Windows Logon Failures*) mapped to **MITRE ATT&CK T1110 (Brute Force)**.
3. **Key Event Fields Analyzed:**
   * `data.win.eventdata.targetUserName`: `lab_attacker` (confirmed targeted account enumeration).
   * `data.win.eventdata.logonType`: `3` (Network logon via SMB, distinguishing remote/network authentication attempts from interactive console logons).
   * `data.win.eventdata.subStatus`: `0xc0000064` (Windows status code indicating the username does not exist, differentiating account enumeration from password spraying against valid accounts `0xc000006a`).
   * `data.win.eventdata.ipAddress`: `127.0.0.1` (identified source IP for containment/blocking).

---

## 🛡️ Remediation & Defense-in-Depth Recommendations
Based on the findings from both scenarios, recommended defensive controls include:
1. **Access Control & Least Privilege:** Restrict NTFS permissions on directories storing configuration or credential artifacts and eliminate plaintext secrets in favor of managed secrets vaults.
2. **Authentication Hardening:** Enforce account lockout thresholds, disable legacy SMBv1/anonymous IPC$ enumeration, and restrict inbound SMB (`TCP/445`) via host-based firewall rules.
3. **Automated Active Response:** Configure Wazuh Active Response (or SOAR playbooks) to temporarily block source IPs exceeding `Rule 60204` thresholds at the host firewall.

---

## 🎯 Key Skills Demonstrated
* **SIEM Deployment & Troubleshooting:** Docker Compose multi-container orchestration, WSL 2 memory tuning (`vm.max_map_count`), agent-manager TLS registration, and daemon diagnostics.
* **Detection Engineering:** Custom XML rule authoring, parent-child rule chaining (`<if_sid>`), PCRE2 regex matching, and MITRE ATT&CK mapping.
* **SOC Triage & Log Analysis:** Windows Event ID `4625` forensic analysis (`LogonType`, `SubStatus`), FIM hash verification, and false-positive reduction.
