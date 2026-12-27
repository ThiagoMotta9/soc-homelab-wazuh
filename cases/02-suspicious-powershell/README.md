# SOC-HL-002 — Encoded PowerShell execution

[Back to the homelab](../../README.md) · 27 December 2026 · Windows 11 · Sysmon · Wazuh 5.0

**Question.** Can the monitor distinguish an encoded PowerShell invocation from a conventional one, and what can it miss?

**Result.** The filter selected the encoded test and excluded the conventional test. A separate authorized execution produced a Medium alert. I classified it as a **benign positive** because the command matched the planned validation. During the investigation I also found a long command visible in Discover that a text search could not match.

## Controlled comparison

Both processes ran on `WIN-LAB-A` with `powershell.exe` as their parent. Both printed a lab marker. Times below use São Paulo time (UTC−03).

| Time | PID | Test | Expected | Observed |
|---|---:|---|---|---|
| 12:40:43 | 25392 | Conventional command, SOC-HL-002-NEGATIVE | Exclude | Excluded |
| 12:40:53 | 23376 | Encoded command, SOC-HL-002-POSITIVE | Select | Selected |

The [baseline search](evidence/baseline.webp) returned both processes. The [filtered search](evidence/filtered.webp) returned only PID 23376. The extraction query preview also returned PID 23376. The screenshots omit the local username.

## Monitor configuration

| Setting | Value |
|---|---|
| Monitor | SOC - Encoded PowerShell Execution |
| Type and schedule | Per query, every minute |
| Data source | `wazuh-events-v5*` across monitored endpoints |
| Window | Previous five minutes by `@timestamp` |
| Trigger | Encoded PowerShell Execution Detected · 3 (Medium) |
| Condition | `ctx.results[0].hits.total.value > 0` |
| External actions | None configured |

Use the [extraction query](configurations/extraction-query.json) in the query editor and the [trigger script](configurations/trigger-condition.json) in the condition editor. These are configuration fragments. The query checks Sysmon Event ID 1 for `powershell.exe` and matches the literal string `-EncodedCommand` anywhere in the indexed command line, ignoring case. It does not parse arguments or cover every PowerShell executable or argument form.

## Alert triage

At **12:48:55**, Discover recorded another PowerShell child process, PID **24816**. Its encoded argument matched the authorized test that printed `SOC-HL-002-ALERT-VALIDATION`. The alert started at **12:49** and the panel showed an update at **12:50**. The timestamp and command support the correlation. The alert summary did not identify a specific PID.

![Medium trigger with one active alert at 12:49 and no acknowledgment timestamp](evidence/alert.webp)

**Disposition.** The controlled test accounted for the observed behavior. I recommended closing the exercise without isolation or escalation. The last observed alert state was **Active**. The alert was absent from a later search. Manual acknowledgment was not performed and the final dashboard state remains unconfirmed. The panel displayed one hour while the extraction query specified five minutes. The reason for this difference remains unresolved.

For an unexpected match, verify the initiating account and parent process, inspect the decoded text without executing it, and correlate child processes, network activity and file changes. Escalate unexplained behavior or evidence of impact. An earlier event from a desktop application appeared consistent with audio playback based on a partial decode. That observation alone would not justify excluding the parent application.

## Coverage gap

A search for common PowerShell parameters missed PID 23748 even though Discover displayed the parameters. The [sanitized diagnostic result](evidence/coverage.json) shows a 7,399-character command in the source document. The keyword mapping used `ignore_above: 4096` and the document had no indexed value for that field. A separate document with the same PID had no command text. The PID alone could not distinguish them.

This DQL search recovered the process creation event for review:

```text
event.dataset: "sysmon" AND event.code: "1" AND process.name: "powershell.exe" AND NOT process.command_line: *
```

The search also matches missing values. Inspect the source before attributing a result to length. This remains a manual coverage check. The automated monitor still depends on an indexed command line. Earlier ingestion gaps also limit conclusions about historical frequency.

**Behavior mapping.** [MITRE ATT&CK T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) describes the interpreter involved. The exercise established no malicious intent. See also [OpenSearch ignore_above](https://docs.opensearch.org/latest/mappings/mapping-parameters/ignore-above/).
