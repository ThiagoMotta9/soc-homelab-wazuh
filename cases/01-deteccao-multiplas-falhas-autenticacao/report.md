# SOC-HL-001 · Failed Windows logons

[Case notes](README.md) · [Detection logic](configurations/extraction-query.json) · [Notification tests](../../documentation/shuffle-slack/README.md)

| Investigation record | Assessment |
|---|---|
| Scope | One Windows endpoint in a personal lab, 22 December 2026 |
| Signal | Three authentication-failure findings within 30 minutes for one endpoint, account and source IP |
| Monitor priority | High (2) |
| Analyst disposition | Authorized test activity. Close the exercise without containment. |
| Confidence | High for the observed failures. The dashboard did not identify the group responsible for the alert. |

## Decision

The repeated failures match a documented local test. The source was IPv6 loopback (`::1`), and the account was designated for validation. There is insufficient evidence to conclude that an external actor attempted password guessing or obtained access. The monitor priority determines the review queue. The analyst still needs context to decide whether to escalate.

## Timeline and evidence

All times are local to São Paulo (UTC−03). Names are pseudonyms.

| Time | Evidence | Analyst interpretation |
|---|---|---|
| 13:00–13:30 | [Aggregation results](evidence/07-aggregation-results.png) | An earlier query returned a three-finding group. These findings are outside the evening test window. |
| 18:00:17–18:00:37 | [Repeat test](evidence/08-repeat-test-findings.png) | Three failures for `lab_user_b` on `WIN-LAB-A` shared one source. |
| 18:02 | [Alert summary](evidence/09a-generated-alert.png) and [details](evidence/09b-alert-details.png) | One High alert was active. The timing is consistent with the repeat test, but the panel omitted the group keys. |
| After review | [Acknowledgment](evidence/09c-alert-acknowledged.png) | One alert was acknowledged. This records review only. |

A separate historical query covering **17:31–18:01** counted two failures for `lab_user_a` and three for `lab_user_b`. Combining the accounts would have produced a misleading total of five. Only the second group met the threshold.

## Handoff if this pattern is unexpected

1. Compare the source Windows 4625 records with the indexed findings. Check logon type, status, source and account, and look for repeated ingestion of the same event.
2. Check for a subsequent 4624 logon tied to the same identity and session context. The evidence here does not establish whether a later logon succeeded.
3. Verify the activity with the account owner. Escalate an unexplained successful logon, an unfamiliar source or activity the owner denies. Preserve the timeline and supporting records before any containment decision.

## Delivery verification

The January notification tests occurred after this investigation. A scheduled lab monitor delivered synthetic findings to Slack through Shuffle. A manual historical replay verified parsing of `::1`. The next verification step is to match a new finding group from the original monitor with the corresponding webhook run and Slack message.
