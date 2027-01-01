# SOC-HL-001 — Detection of Multiple Failed Windows Logons

[Read the analyst report](report.md) · [Follow the alert through Shuffle and Slack](../../documentation/shuffle-slack/README.md)

## 1. Executive summary

This case demonstrates an end-to-end SOC workflow: generating controlled authentication failures, collecting Windows Security events, interpreting normalized telemetry, examining Wazuh findings and implementing an aggregation-based alert.

| Attribute                | Value                                                   |
|--------------------------|---------------------------------------------------------|
| Case ID                  | SOC-HL-001                                              |
| Detection category       | Authentication monitoring                               |
| Event of interest        | Windows Security Event ID 4625                          |
| Threshold                | At least three matching findings                        |
| Time window              | Rolling 30 minutes                                      |
| Grouping                 | Endpoint, target account and source IP                  |
| Alert severity           | 2 (High), as configured in the monitor                  |
| Status                   | Implemented; alert observed and generic query validated |
| Potential ATT&CK mapping | T1110 / T1110.001 — Brute Force / Password Guessing     |

## 2. Threat context and detection objective

Repeated failed authentication attempts can indicate password guessing. They can also arise from legitimate mistakes, outdated stored credentials or service misconfiguration.

The objective is to identify repeated failures affecting the same endpoint and account from the same source address. The threshold is intentionally low for learning purposes. An alert initiates investigation; it does not establish malicious intent.

## 3. Environment

| Component              | Configuration                |
|------------------------|------------------------------|
| SIEM                   | Wazuh 5.0.0                  |
| Endpoint               | WIN-LAB-A          |
| Agent ID               | 001                          |
| Operating system       | Windows 11 Education         |
| Event source           | Windows Security             |
| Event index pattern    | `wazuh-events-v5*`           |
| Findings index pattern | `wazuh-findings-v5-*`        |
| Test accounts          | `lab_user_a`, `lab_user_b` |
| Source IP              | `::1` (IPv6 loopback)        |

The endpoint is the Windows host. Both test accounts are local lab accounts. The source address establishes that these exercises were local, not remote intrusion simulations.

## 4. Audit configuration and controlled testing

The existing Logon audit policy was checked and already recorded success and failure. Credential Validation auditing was initially disabled and was enabled using elevated PowerShell on the Portuguese-language Windows installation:

```powershell
auditpol /set /subcategory:"Validação de Credenciais" /success:enable /failure:enable
auditpol /get /subcategory:"Validação de Credenciais"
```

The policy subsequently reported success and failure auditing enabled.

A local test account was created interactively, without exposing its actual password:

```powershell
net user lab_user_a * /add
```

Initial `runas` attempts could not obtain the password and were not treated as successful test generation. The following local network authentication test, using an intentionally incorrect placeholder password, produced Windows error 1326 and a Security 4625 event:

```powershell
net use \\localhost\IPC$ /user:".\lab_user_a" senha_incorreta
```

Three controlled failures were subsequently generated separately. On December 21, 2026, the observed events occurred at 11:43:27, 11:43:47 and 11:43:57 (local time, UTC-03). The first-to-last interval was 30 seconds. Further tests were conducted on December 22.

## 5. Event collection and investigation

The Windows agent forwarded telemetry to Wazuh. Discover was used to locate failed logons and narrow the investigation by account and source.

```text
event.code: "4625"
event.code: "4625" AND user.target.name: "lab_user_a"
event.code: "4625" AND source.ip: "::1"
```

### Observed event fields

| Field                              | Observed value           | Interpretation                   |
|------------------------------------|--------------------------|----------------------------------|
| `event.code`                       | `4625`                   | Failed Windows logon             |
| `event.dataset`                    | `security`               | Windows Security dataset         |
| `event.action`                     | `authentication-failure` | Normalized authentication action |
| `event.outcome`                    | `failure`                | Failed authentication            |
| `event.category`                   | `authentication`         | Event category                   |
| `user.target.name`                 | `lab_user_a`              | Target account in the first test |
| `source.ip`                        | `::1`                    | IPv6 loopback                    |
| `error.code`                       | `0xc000006a`             | Incorrect password substatus     |
| `wazuh.agent.name`                 | `WIN-LAB-A`    | Reporting endpoint               |
| Original LogonType                 | `3`                      | Network logon                    |
| Original Status                    | `0xc000006d`             | Generic logon failure            |
| Original AuthenticationPackageName | `NTLM`                   | Authentication package           |

The original Windows event XML and normalized fields were examined. The combination of the incorrect-password substatus, network logon type and loopback source was consistent with the controlled local test.

## 6. Wazuh findings and rule analysis

The enabled standard rule `Logon failed - {{user.target.name}}` was identified in Ruleset Management.

| Rule property    | Value                                                                                      |
|------------------|--------------------------------------------------------------------------------------------|
| Rule ID          | `3d0ef19c-dec0-5aea-a5e0-3bd6b30f1d4b`                                                     |
| Rule level       | Low                                                                                        |
| Source selection | Security Event ID 4625                                                                     |
| Action selection | `authentication-failure`                                                                   |
| Exclusions       | Desktop virtual accounts, OpenSSH virtual accounts and selected well-known system accounts |

The individual rule identifies failed logons. It does not itself implement the repeated-failure threshold used in this case.

Multiple types of findings were observed during testing, including NTLM authentication and explicit credential usage. To focus on the relevant failed-authentication findings, the following filter was used:

```text
event.action: "authentication-failure" AND user.target.name: "lab_user_a"
```

This returned three relevant findings in the validation window. Counting all related findings without filtering could overstate the number of failed authentication attempts.

## 7. Detection engineering

A Per bucket monitor was selected because the requirement was to count failures separately for each endpoint/account/source combination.

| Monitor property | Configuration                                       |
|------------------|-----------------------------------------------------|
| Name             | SOC - Multiple Failed Logons       |
| Type             | Per bucket monitor                                  |
| Data source      | `wazuh-findings-v5-*`                               |
| Schedule         | Every minute                                        |
| Lookback         | 30 minutes                                          |
| Aggregation      | Composite, `by_source`                              |
| Grouping fields  | `wazuh.agent.name`, `user.target.name`, `source.ip` |
| Trigger          | `params.failures >= 3`                              |
| Trigger name     | 3 or more failed logons per account                 |
| Severity         | 2 (High)                                            |

A 30-minute lookback was selected after shorter windows failed to return the expected historical findings. Processing delays and event age must be considered when testing a scheduled monitor.

### Configuration files

[Monitor template](configurations/monitor.json) · [Extraction query](configurations/extraction-query.json) · [Trigger condition](configurations/trigger-condition.json)

The lab monitor ran every minute. The portable template starts disabled to prevent duplicate alerts. It was reconstructed from the documented settings, omits local IDs and UI metadata, and has no notification actions. Import compatibility has not been tested. The standalone trigger file contains only the condition.

### Extraction query

```json
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        {
          "term": {
            "event.action": "authentication-failure"
          }
        },
        {
          "range": {
            "@timestamp": {
              "gte": "{{period_end}}||-30m",
              "lte": "{{period_end}}",
              "format": "epoch_millis"
            }
          }
        }
      ]
    }
  },
  "aggs": {
    "by_source": {
      "composite": {
        "size": 10,
        "sources": [
          {
            "agent": {
              "terms": {
                "field": "wazuh.agent.name"
              }
            }
          },
          {
            "account": {
              "terms": {
                "field": "user.target.name"
              }
            }
          },
          {
            "source_ip": {
              "terms": {
                "field": "source.ip"
              }
            }
          }
        ]
      }
    }
  }
}
```

The query returns no individual search hits (`size: 0`) because the monitor uses aggregation results. The timestamp range defines the rolling window. The composite aggregation groups matching findings by endpoint, account and source IP.

The initial query included a filter for `lab_user_a`. That filter was removed after testing so that the monitor could evaluate other accounts.

### Trigger condition

```json
{
  "buckets_path": {
    "failures": "_count"
  },
  "parent_bucket_path": "by_source",
  "script": {
    "source": "params.failures >= 3",
    "lang": "painless"
  },
  "gap_policy": "skip"
}
```

The trigger evaluates the document count for each aggregation bucket. It fires when the count reaches three or more. This counts matching findings, not independently deduplicated Windows event records.

## 8. Validation and results

| Test                     | Account         | Matching findings | Observed result                |
|--------------------------|-----------------|------------------:|--------------------------------|
| Initial detection        | `lab_user_a`     |                 3 | Threshold met; alert observed  |
| Generic query validation | `lab_user_b` |                 3 | Threshold met in query preview |

Example observed aggregation result for the second account:

```json
{
  "doc_count": 3,
  "key": {
    "agent": "WIN-LAB-A",
    "account": "lab_user_b",
    "source_ip": "::1"
  }
}
```

The second account confirms that the extraction query is not restricted to the original account. The repeat test produced three new findings at 18:00. The monitor reported a High alert at 18:02. The alert summary omitted the bucket keys, so attribution to `lab_user_b` remains unconfirmed.

### December 22, 2026 · São Paulo time (UTC−03)

| Time | Evidence | Observation |
| --- | --- | --- |
| 13:00–13:30 | 01, 04, 07 | A historical Dev Tools query returned three findings in one bucket for `lab_user_b`, `WIN-LAB-A` and `::1`. |
| 18:00:17–18:00:37 | 08 | Three new failed-logon findings appeared for the same account, host and source. |
| 18:02 | 09A, 09B | The enabled monitor reported one active High (2) alert and zero errors. |
| After review | 09C | The active count dropped to zero and the acknowledged count rose to one. |

The historical query and the repeat test cover separate time periods. Acknowledgment records analyst review. Incident resolution remains a separate decision.

## 9. MITRE ATT&CK mapping

| Technique                                                                       | Relevance                                                                         |
|---------------------------------------------------------------------------------|-----------------------------------------------------------------------------------|
| [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/)               | Repeated authentication failures may be associated with brute-force behavior      |
| [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | More specific potential mapping when evidence supports repeated password guessing |

This is a behavioral mapping, not confirmation that an adversary executed either technique. The controlled tests used incorrect credentials locally. Password spraying across multiple accounts and distributed guessing are not specifically detected by this grouping strategy.

## 10. SOC analyst triage procedure

The following is a proposed investigation workflow for future alerts, not a claim that every step was executed during this case.

1.  Confirm the alert threshold, time window and affected aggregation bucket.
2.  Review the underlying 4625 events and verify the account, endpoint, source and failure codes.
3.  Search for successful logons (4624) before and after the failures.
4.  Assess source reputation and whether the activity is expected for the account and endpoint.
5.  Correlate with Sysmon process creation, remote access and other available telemetry.
6.  Consider benign explanations such as mistyped or outdated credentials.
7.  Record the timeline, supporting evidence, assessment and recommended next action.
8.  Escalate according to the applicable incident-response procedure if warranted.

Do not automatically block an account or source solely on the basis of this learning threshold.

## 11. Evidence index

The 14 screenshots below are grouped by investigation stage. Expand a section to inspect the original lab captures.

<details>
<summary>Windows logon evidence</summary>

**01 Failed Logon Events**

![01 Failed Logon Events](evidence/01-failed-logon-events.png)

**02 Event Details**

![02 Event Details](evidence/02-event-details.png)

</details>

<details>
<summary>Wazuh rule and findings</summary>

**03A Wazuh Rule Overview**

![03A Wazuh Rule Overview](evidence/03a-wazuh-rule-overview.png)

**03B Wazuh Rule Logic**

![03B Wazuh Rule Logic](evidence/03b-wazuh-rule-logic.png)

**03C Wazuh Rule Mitre**

![03C Wazuh Rule Mitre](evidence/03c-wazuh-rule-mitre.png)

**04 Authentication Findings**

![04 Authentication Findings](evidence/04-authentication-findings.png)

</details>

<details>
<summary>Monitor, threshold and historical validation</summary>

**05 Monitor Configuration**

![05 Monitor Configuration](evidence/05-monitor-configuration.png)

**06A Extraction Query Filters**

![06A Extraction Query Filters](evidence/06a-extraction-query-filters.png)

**06B Aggregation And Trigger**

![06B Aggregation And Trigger](evidence/06b-aggregation-and-trigger.png)

**07 Aggregation Results**

![07 Aggregation Results](evidence/07-aggregation-results.png)

</details>

<details>
<summary>Alert and acknowledgment</summary>

**08 Repeat test findings**

The three Windows 4625 findings share the same agent, account and source IP. Their timestamps span approximately 20 seconds.

![08 Repeat test findings](evidence/08-repeat-test-findings.png)

**09A Generated Alert**

![09A Generated Alert](evidence/09a-generated-alert.png)

**09B Alert Details**

![09B Alert Details](evidence/09b-alert-details.png)

**09C Alert Acknowledged**

![09C Alert Acknowledged](evidence/09c-alert-acknowledged.png)

</details>

## 12. Limitations and future improvements

- The source was local IPv6 loopback; external attack behavior has not been validated.
- The threshold and severity are lab choices, not production recommendations.
- The 30-minute window may include unrelated failures; overlapping executions can continue to match the same activity.
- The monitor counts findings with `event.action=authentication-failure` across integrations. For a Windows-only variant, verify that `event.code` and `event.dataset` are populated in findings, then test filters for `4625` and `security` against both matching and unrelated events.
- Findings processing delays affect alert timing.
- Multiple matching findings for one underlying event could inflate counts; deduplication has not been validated.
- Missing grouping fields may exclude documents from the composite aggregation.
- The composite query requests ten buckets per page; behavior at higher cardinality and pagination has not been validated.
- Grouping by account and source does not directly detect password spraying or distributed guessing.
- The default alert summary did not expose all bucket details and displayed a one-hour range despite the extraction query specifying 30 minutes. This UI discrepancy remains to be investigated.
- The synthetic monitor did not fire at two findings and fired at three. The original monitor now routes new alerts to Shuffle. Verification with fresh Windows events remains open.
- Containment decisions remain with the analyst.

### Notification update · 1 January 2027

I replaced the direct Slack action with a single Shuffle webhook. The detection query, grouping keys, schedule and severity stayed unchanged. The [integration guide](../../documentation/shuffle-slack/README.md) includes the message template, five redacted screenshots and the results of the scheduled synthetic test and manual historical replay.

## 13. Conclusion and lessons learned

The lab demonstrated collection and interpretation of Windows authentication telemetry, analysis of Wazuh findings, aggregation-based detection design and alert generation. Testing with a second account validated the generic extraction query.

Key lessons include distinguishing raw events from findings, interpreting authentication context, choosing appropriate aggregation keys and separating a detection signal from a confirmed incident. The next steps are to expand test coverage and develop additional detection and response workflows.

## References

- [Microsoft — Event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Microsoft — Event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Wazuh documentation](https://documentation.wazuh.com/)
- [OpenSearch documentation](https://docs.opensearch.org/)
- [MITRE ATT&CK — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
