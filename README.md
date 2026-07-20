# Splunk SIEM Lab Series — Windows Log Monitoring, Malware Detection & Endpoint Threat Detection

This repository documents a series of hands-on cybersecurity labs built around **Splunk Enterprise** as a central SIEM, with Windows endpoints instrumented via the **Splunk Universal Forwarder** and **Sysmon**. Together, the labs progress from basic log ingestion to real-world threat detection: authentication monitoring, brute-force alerting, USB device monitoring, and full malware behavioral analysis.

## Lab Environment (common to all labs)

| Component | Role | Details |
|---|---|---|
| Ubuntu VM | Splunk SIEM / Indexer | Splunk Enterprise, receives and indexes logs on port 9997 |
| Windows VM | Forwarder / Endpoint | Splunk Universal Forwarder ships logs to the Ubuntu indexer |
| Sysmon | Endpoint telemetry | Extends Windows logging with process, file, network, and registry visibility |
| Network | VirtualBox NATNetwork | Both VMs placed on the same NATNetwork adapter for TCP connectivity |

**Tools used across the series:** Splunk Enterprise 10.4.0, Splunk Universal Forwarder 10.4.0, Sysmon (Sysinternals), Windows Event Viewer, Windows Local Security Policy.

---

## Repository Contents

### 1. Windows Log Monitoring with Splunk Enterprise
**File:** `Windows_Log_Monitoring_Report.docx`

Foundational lab establishing the SIEM pipeline from scratch.

- Installed Splunk Enterprise on Ubuntu and the Universal Forwarder on a Windows VM
- Configured `inputs.conf` to forward Application, Security, and System event logs
- Resolved a TCP connectivity failure by aligning both VMs to the same NATNetwork adapter
- Verified forwarding with `ss -tnp | grep 9997` and confirmed 1,492 total events indexed across 3 sourcetypes (Security: 988, System: 344, Application: 168)
- Detected successful logons (EventCode 4624 — 199 events) and simulated/detected failed logons (EventCode 4625)
- Built SPL queries to count failed logons by `Account_Name` and flag accounts exceeding a 5-attempt threshold

**Key SPL:**
```spl
index=* sourcetype=WinEventLog:Security EventCode=4625
| stats count by Account_Name | sort -_time
```

### 2. Brute Force Attack Detection & USB Device Monitoring
**File:** `Brute_Force_and_USB_Monitoring_Lab_Report.docx`

Builds on the base pipeline with two applied detection use cases.

**Task 1 — Brute Force Detection:**
- Simulated repeated failed logons (Event ID 4625) against a Windows endpoint
- Built and saved a Splunk **alert** that triggers when failed-logon results exceed 5 within the search window
- Configured a complementary host-based control: Windows Account Lockout Policy (5-attempt threshold)
- Validated the full pipeline end-to-end — lockout engaged on the endpoint and the Splunk alert fired correctly

**Task 2 — USB Device Monitoring:**
- Installed and configured Sysmon with a custom XML config for process/file/removable-media logging
- Inserted a USB drive and created a test file to generate device and file-creation events
- Updated the Universal Forwarder's `inputs.conf` to forward the `Microsoft-Windows-Sysmon/Operational` channel
- Confirmed USB insertion and file-creation activity were indexed and searchable in Splunk

### 3. Agent Tesla Malware Detonation & Detection Lab
**File:** `Agent_Tesla_Splunk_Lab_Report.docx`

An isolated malware analysis exercise detecting a real Agent Tesla sample purely through Sysmon → Splunk telemetry (no reliance on the VM's visible desktop).

- Sample sourced from MalwareBazaar and detonated on a network-isolated VM with a clean pre-detonation snapshot
- Validated the Sysmon → Splunk pipeline before analysis to confirm telemetry integrity
- **EventCode 2 (timestomping):** identified ~82 files with randomized names/extensions and altered creation timestamps — a classic anti-forensic technique
- **EventCode 11 (file creation):** traced PowerShell staging in Temp, matched `.lnk`/`.ps1` pairs dropped into the Startup folder, and an NSIS self-extracting installer artifact (`nsXXXX.tmp\System.dll`)
- **Persistence:** identified Startup-folder shortcuts masquerading as "SystemUpdate," each pointing to a dropped PowerShell script — ensuring re-execution on every logon
- **EventCode 1:** recovered the actual PowerShell command line used to launch the payload

**Indicators of Compromise (IOCs):**

| Artifact Type | Indicator | Sysmon Event |
|---|---|---|
| Persistence (Startup .lnk) | `SystemUpdate_ps_<random>.lnk` in Startup folder | EventCode 11 |
| Dropped PowerShell script | `C:\Temp\ps_<random>.ps1` | EventCode 11 |
| Timestomped files | Randomized filenames/extensions (`.edu`, `.str`, `.boo`) | EventCode 2 |
| Packer artifact | `C:\Users\...\Temp\nsXXXX.tmp\System.dll` (NSIS unpack) | EventCode 11 |
| Process lineage | Short-lived (~2s) initial sample process | EventCode 1 / 5 |

**Mapped MITRE ATT&CK techniques:** T1547.001 (Startup Folder Persistence), T1070.006 (Timestomp), T1059.001 (PowerShell).

---

## SPL Query Reference (across all labs)

| Purpose | SPL Query |
|---|---|
| All Windows events | `index=*` |
| Sourcetype breakdown | `index=* \| stats count by sourcetype` |
| Security logs only | `index=* sourcetype=WinEventLog:Security` |
| Successful logons | `index=* sourcetype=WinEventLog:Security EventCode=4624` |
| Failed logons | `index=* sourcetype=WinEventLog:Security EventCode=4625` |
| Failures by account | `... \| stats count by Account_Name \| sort -_time` |
| Brute-force alert threshold | `... \| stats count by Account_Name \| where count>=5` |
| Sysmon process creation | `sourcetype=WinEventLog:Sysmon EventCode=1` |
| Sysmon timestomping | `sourcetype=WinEventLog:Sysmon EventCode=2` |
| Sysmon file creation | `sourcetype=WinEventLog:Sysmon EventCode=11` |

---

## Skills Demonstrated

- End-to-end SIEM deployment: Splunk Enterprise + Universal Forwarder architecture
- Windows Event Log and Sysmon telemetry configuration (`inputs.conf`, Sysmon XML config)
- Network troubleshooting in a virtualized lab environment (VirtualBox NATNetwork)
- SPL (Search Processing Language) for detection engineering
- Threshold-based alerting for brute-force detection
- Removable-media (USB) activity monitoring
- Malware behavioral analysis using log telemetry alone (no live desktop interaction)
- Indicator of Compromise (IOC) extraction and MITRE ATT&CK mapping

## Notes

- All labs were performed in isolated/host-only virtual lab environments; the Agent Tesla sample was handled on a network-isolated VM with a clean pre-detonation snapshot.
- Full walkthroughs, screenshots, and additional query detail are available in each linked `.docx` report.
