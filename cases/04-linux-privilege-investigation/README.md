# SOC-HL-004 — Investigating sudo failures followed by root execution

[Back to the homelab](../../README.md) · 29 December 2026 · Linux Mint 27 · Wazuh 5.0 · São Paulo time (UTC−03)

**Question.** Did the same account on the same host record at least three failed sudo authentications in the ten minutes before a successful sudo command as root?

**Result.** The seven-day sample contained one failure and 30 successful commands. No sequence matched. A scheduled copy of the monitor produced one **Active** alert against four synthetic documents in a separate index. The test demonstrates alert generation. It provides no evidence of a compromised laptop.

## From journal entries to commands

I compared the [Linux collection baseline](../../documentation/linux-endpoint/README.md) with a controlled run of `sudo /usr/bin/id`. The terminal returned UID 0. At 12:28:42 the journal recorded three messages for sudo PID 6247. The same three events appeared in Discover under this filter:

```text
wazuh.agent.name: "LINUX-LAB-B" AND process.pid: 6247
```

| Action | Account shown (anonymized) | Effective identity | Count as a command? |
|---|---|---|---|
| session-started | lab-user | root | No |
| sudo | lab-user | root | Yes, /usr/bin/id |
| session-ended | root | root | No |

Counting successful sudo process records would triple this command count. A separate PAM failure on 25 December had effective ID 0 but no recorded command. Requiring an effective name of root on failures would drop that evidence. I applied the root filter only to successful commands.

## Detection and deployment

Use a **Per query** monitor on `wazuh-events-v5*` every minute. Paste the [extraction query](configurations/extraction-query.json) into the extraction editor. For the severity 3 trigger, use the [condition](configurations/trigger-condition.json) string under `script.source`. No external actions were configured.

1. Select the last 45 minutes by `@timestamp` for the Linux agent, dataset `system-auth` and process `sudo`. Require an account and event start time.
2. Keep authentication failures and successful sudo commands as root. Group by endpoint and requesting account. Separate PIDs can belong to the same sequence.
3. For each success, count failures where `0 < success − failure ≤ 600,000 ms` using `event.start`. The exact ten-minute boundary qualifies. Equal timestamps do not establish order.
4. Trigger if any returned group qualifies. A query-level alert can cover multiple groups. Inspect the underlying events before assigning an account.

The longer search window accommodates some timestamp differences. For one historical command the two fields differed by about 20 minutes. The cause was unresolved. The live preview returned 13 successes and zero failures. [The condition evaluated to false](evidence/condition.webp).

## Validation

| Check | Observation |
|---|---|
| Seven-day query | lab-user had 29 successes and one failure. Root had one cache refresh. Neither group matched. |
| Synthetic logic tests | [Eight cases](tests/correlation-tests.json) passed in OpenSearch. [Recorded results](tests/validation-results.json) show two positives, including the boundary case. |
| Scheduled test | A separate monitor read only `soc-lab-validation-004`. Four successful document inserts produced one alert at 13:29. |

Run `python3 tests/check.py` from this directory for an independent [offline check](tests/check.py) of the time comparisons. It does not execute Painless or test collection.

### Synthetic timeline

All four documents represented account `lab_user_c` on `LINUX-LAB-B`. These are simulated event times, earlier than the bulk insert.

| Local time | PID | Recorded outcome |
|---|---:|---|
| 13:22:51.976 | 9001 | Authentication failed |
| 13:23:51.976 | 9002 | Authentication failed |
| 13:24:51.976 | 9003 | Authentication failed |
| 13:25:51.976 | 9004 | sudo succeeded as root for /usr/bin/id |

![Active validation alert with severity, source index and trigger condition](evidence/alert.webp)

The three-minute sequence met the threshold. The simulated timestamps cannot measure detection latency. To replay, use a separate index with keyword identity and action fields, date timestamps and a copy of the monitor pointed only at that index. Shift the four timestamps together into the current search window and preserve their order.

## Analyst decision

For an unknown origin, retain **Medium** pending verification. Check the login session, terminal, source address, approved maintenance and commands that followed. Confirm the request through a trusted channel. Escalate promptly if the user denies the activity and an unfamiliar SSH session or a change to sudo permissions supports that concern. Follow the response playbook for containment.

The command can check identity during maintenance or support [System Owner/User Discovery (T1033)](https://attack.mitre.org/techniques/T1033/). Investigate [Sudo and Sudo Caching (T1548.003)](https://attack.mitre.org/techniques/T1548/003/) if evidence suggests abuse. These events alone establish neither intent nor a persistent root session.

## Limits and cleanup

- The query reads the first 100 composite groups and counts documents without deduplication. Repeated records can inflate counts. Shared accounts can combine unrelated sessions.
- The alert disappeared from the list. The completed-alert lookup returned no records and history searches targeted zero shards. The final state and end time remain unverified.
- The [final monitor list](evidence/monitors.webp) shows all three permanent monitors enabled and no temporary monitor. A subsequent lookup returned HTTP 404 for the test index. The permanent monitor still reads the live Wazuh events stream.
