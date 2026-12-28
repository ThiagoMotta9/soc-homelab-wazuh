# SOC-HL-003 — Investigating changes to a financial report

[Back to the homelab](../../README.md) · 28 December 2026 · Windows 11 · Wazuh 5.0 · Sysmon 15.31 · São Paulo time (UTC−03)

**Question.** Can an analyst identify the account and process that modified and deleted a file?

**Result.** Wazuh reported all three operations in each of two controlled runs. The first run showed file ownership. After enabling Who-data, all three findings also identified the acting account, executable and PID. This comparison covers one synthetic document on one endpoint.

## Reproducing the comparison

I backed up the agent configuration and checked the copy against the original with SHA-256. I added <code>C:\SOC-Lab\FIM</code> inside the existing <code>syscheck</code> section of <code>ossec.conf</code> and restarted the agent.

[View the realtime XML fragment](configurations/fim-realtime.xml).

I used Windows PowerShell 5.1 to create `financial-report.txt`, changed its version and approval status, then deleted the modified copy. I backed up the working configuration and replaced the entry with the Who-data fragment. Use one entry at a time for this directory.

[View the whodata XML fragment](configurations/fim-whodata.xml).

After the agent restart, log entry 6019 appeared at 12:49. Windows file system auditing changed from disabled to success auditing. The directory SACL showed an audit entry for successful operations. I repeated the same three operations and verified that both file versions matched their counterparts from the first run.

[Agent startup, audit policy and SACL](evidence/whodata-validation.webp)

## Findings

In File Integrity Monitoring → Findings, I used the following DQL filter for both runs.

```text
wazuh.agent.name: "WIN-LAB-A" AND file.name: "financial-report.txt"
```

| Action | Realtime | Who-data | Severity | Last known size |
|---|---|---|---|---|
| Created | 12:05:34 | 12:52:33 | Low | 131 B |
| Modified | 12:21:26 | 12:56:32 | Medium | 148 B |
| Deleted | 12:26:47 | 12:59:47 | Medium | 148 B |

![Six findings with process and account fields populated only for the second run](evidence/fim-before-after.webp)

Black bars hide account names. Dashes mark missing values. Times use event.created, rounded down to seconds. The dashboard displays @timestamp separately. [PowerShell](evidence/hash-comparison.webp) and Wazuh agreed on both SHA-256 values.

| Version | SHA-256 |
|---|---|
| Original | `97de0261f0ea7fc3198eeca2996bfb819defa0be19dbff9cc7123f46c9f712fe` |
| Modified | `4e6ac694e0f7ec3a6699cc57a5b658f0702357b266c0a3aa8e124d4b510bd7ae` |

The synthetic report changed from version 1.0 (Approved) to 1.1 (Modified without approval). To reproduce these hashes, use UTF-8 with a BOM, LF between lines and a final CRLF.

```text
SOC HOMELAB - FINANCIAL REPORT
Document ID: FIN-001
Department: Finance
Classification: Internal
Version: 1.0
Status: Approved
```

For the second version, replace the final two lines with `Version: 1.1` and `Status: Modified without approval`.

The deletion finding retained the modified hash. The hashes establish a content change. The controlled input provides the exact edits. For the modification, event.reason listed attribute changes while the raw audit record identified Who-data mode. Filtering only on event.reason equal to whodata would miss that finding.

## Process correlation and limits

The local Sysmon log returned no matching events for the report under IDs 11, 23 and 26 during the initial investigation. The displayed FileCreate filters did not cover this path or extension. A nearby event concerned a temporary PowerShell script. Checking TargetFilename prevented a mistaken correlation.

In Discover I queried wazuh-events-v5* for the PID supplied by Who-data.

```text
wazuh.agent.name: "WIN-LAB-A" AND event.dataset: "sysmon" AND process.pid: 10552 AND (event.code: "1" OR event.code: "5")
```

[Sysmon showed one process start](evidence/sysmon-correlation.webp) with explorer.exe (7372) as parent. Local inspection after the second run confirmed powershell.exe (10552) had been running since 12:05:27. The three Who-data records linked the same account and process to the operations. The startup command line did not capture later interactive commands. The first run lacks direct attribution. The correlation uses the endpoint, process lifetime, PID and executable. The Sysmon process identifier is masked in the screenshot.

**Negative control.** PowerShell confirmed creation and a changed hash for C:\SOC-Lab\Control\negative-control-03.txt. The equivalent filename query returned no FIM findings in the 15-minute window. This is consistent with the configured scope.

## Triage decision

The deletion finding had Medium severity. The rule mapped it to File Deletion (T1070.004) and Data Destruction (T1485). Those labels alone do not establish deliberate destruction or concealment.

**Authorized lab.** Close as a benign positive. The findings match the planned activity and file versions.

**Business exercise.** Pending Finance confirmation, keep the case open at Medium and verify the change request, session and affected files. If Finance denies approval, escalate promptly to Tier 2, preserve the original logs, assess ongoing activity and coordinate recovery of a verified approved copy. Confirmed unauthorized deletion warrants escalation even when the account is known. The operator’s intent remains undetermined.
