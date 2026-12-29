# SOC Analyst Portfolio — Aiden Chau
Blue-team write-ups from hands-on detection, triage and forensic work.
Each of the four cases below is a complete incident report: what was observed, what the
evidence showed, how I reached a verdict, and what I would change in the detection.
**Hong Kong-based SOC L1 candidate** · **Available immediately for 24/7 rotating shifts**

**Certifications:** CompTIA Security+ (in progress); TryHackMe SOC Level 1 (completed) 

**Languages:** Cantonese (native) · Mandarin (fluent) · English (high-intermediate) 

**Target roles:** SOC Analyst L1 · Security Operations Analyst · MSSP SOC Analyst · Incident Response 

**Location:** Hong Kong (primary) · Taiwan / Macau (open to relocation) ·  

**Email:** [icesk538@gmail.com](mailto:icesk538@gmail.com)

---
## At a glance
| # | Case | Verdict | Severity | Core skills | ATT&CK |
|---|------|---------|----------|-------------|--------|
| 01 | [SMB Exfiltration & DPAPI Credential Recovery](SOC-Case01-SMB-Exfiltration-and-DPAPI-Forensics.pdf) | True positive | High | Wireshark, dnSpy, CyberChef, Mimikatz, John, Python | T1021.002 · T1560 · T1555.003 · T1110.002 |
| 02 | [Malware Triage & Alert Correlation](SOC-Case02-Malware-Triage-and-Alert-Correlation.pdf) | True positive | High | PEStudio, strings, CyberChef, alert correlation | T1204.002 · T1059.001 · T1027 · T1105 |
| 03 | [C2 Alert Triage: bitsadmin, Pastebin and a Benign Artifact](SOC-Case03-C2-Alert-False-Positive-Triage.pdf) | False positive | Informational | Kibana/Elastic, HTTP log analysis, rule tuning | T1197 · T1105 † |
| 04 | [From a Malicious Document to Local Administrator](SOC-Case04-Malicious-Document-to-Local-Administrator.pdf) | True positive | Critical | EvtxECmd, Brim, CyberChef, WinRM, PrintSpoofer | T1204.002 · T1203 · T1059.001 · T1547.001 · T1543.003 |

<sub> Case 03 is a false positive: no adversary behaviour occurred, so nothing is attributed to an
actor. These are the rule's ATT&CK tags *under evaluation* — the report tests whether the telemetry
justifies them, and finds that it does while the rule's specificity does not.</sub>

**Where to start:** 

Case 04 for the widest chain, Case 01 for the deepest pivot, 
Case 03 forfalse-positive triage and rule tuning.

---
## The cases
### 01 · SMB Exfiltration & DPAPI Credential Recovery
*Network forensics → reverse engineering → endpoint credential recovery*
A host pushed a 75 MB encrypted archive to an internal SMB share, and the binary that built it
was still in the capture. dnSpy showed the AES key and IV hardcoded in `Main`; decrypting the
archive exposed a Chrome profile and DPAPI artifacts. The master key was cracked offline to
recover the logon password, which then unlocked the browser credential database.
[Open report](SOC-Case01-SMB-Exfiltration-and-DPAPI-Forensics.pdf)
### 02 · Malware Triage & Alert Correlation
*Static analysis + correlating alerts into one chain*
`windows-update.exe`, found on a user's Desktop, imported `urlmon`, `WININET`, `WS2_32` and
`CreateProcessA` — the capability set of a downloader. A Base64 PowerShell cradle and a
`String.fromCharCode` browser download both resolved to the same domain family. True positive;
second-stage execution was inferred rather than observed, which is why confidence is medium.
[Open report](SOC-Case02-Malware-Triage-and-Alert-Correlation.pdf)
### 03 · C2 Alert Triage: bitsadmin, Pastebin and a Benign Artifact
*False positive triage and rule tuning*
An IDS alert fired on `bitsadmin` pulling a file from Pastebin. Of 500 sampled events, 0.4% —
two records — came from the outlier source, and all of them used the same tool and destination.
The artifact was a text file. The behaviour was genuinely suspicious; it simply had no payload.
The report closes it as a false positive at the alert layer and specifies the tuning.
[Open report](SOC-Case03-C2-Alert-False-Positive-Triage.pdf)
### 04 · From a Malicious Document to Local Administrator
*Initial access → C2 → credential theft → privilege escalation → persistence*

`free_magicules.doc` triggered the MSDT handler with an encoded PowerShell parameter
(CVE-2022-30190, Follina). That pulled a Nim-compiled downloader, which beaconed to a
base64-encoded HTTP C2, returned the contents of a local script holding credentials, and fetched
Chisel. WinRM, then PrintSpoofer, then two new accounts and two auto-start services.
True positive, critical.
[Open report](SOC-Case04-Malicious-Document-to-Local-Administrator.pdf)

---
## Skills, and where they are evidenced
| Domain | What I actually did | Case |
|---|---|---|
| Log & alert triage | Triaged 1,482 HTTP events in Kibana, isolated a 0.4% outlier (2 of 500 sampled), closed as a false positive with a tuning proposal | 03 |
| Endpoint log analysis | Exported Sysmon and Windows event logs with EvtxECmd and pivoted on process creation, parent command lines and event IDs | 04 |
| Network forensics | Reconstructed a 75 MB SMB transfer in Wireshark; analysed base64 C2 payloads in Brim HTTP logs | 01, 04 |
| Malware triage | PEStudio imports/strings, base64 and `String.fromCharCode` decoding, VirusTotal hash triage | 01, 02, 04 |
| Endpoint / DFIR | DPAPI master key recovery from `Protect\SID`, Chrome `Login Data` / `Local State` decryption | 01 |
| Windows internals | WinRM process lineage, `SeImpersonatePrivilege` abuse via PrintSpoofer, service creation for persistence | 04 |
| Scripting | Ported a Linux-targeted Python credential extractor to Windows and validated the output against the DPAPI chain | 01 |
| ATT&CK mapping | Mapped observed behaviour to techniques and turned each into a detection or response action | 01, 02, 04 |
---
## How these were produced
- **Environment:** TryHackMe rooms and local VMs. No employer, client or third-party data appears in any report.
- **Timeline:** each report's investigation window is my working session; the period the log data itself covers is stated separately.
- **Redaction:** indicators are defanged (`hxxp`, `[.]`); passwords and account identifiers that matter are redacted.
- **Authoring:** all analysis and conclusions are mine. The only AI assistance used was troubleshooting a Python environment issue in Case 01, recorded in that report's Appendix B.
Reports are PDFs and open directly in GitHub's viewer.
---
## Currently working on
- One Sigma rule per case, mapped to the technique it detects
- Next write-ups: phishing email triage, Sysmon process-tree hunting, M365 sign-in investigation
---
## Contact
Open to SOC Analyst and security operations roles in Hong Kong.
[Email](mailto:icesk538@gmail.com)
