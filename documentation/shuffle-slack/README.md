# From failed logons to a Slack alert

[Project](../../README.md) · [Case 01](../../cases/01-deteccao-multiplas-falhas-autenticacao/README.md) · [Wazuh message template](message.mustache)

On 1 January 2027, a scheduled Wazuh lab monitor grouped three synthetic authentication failures into one alert. Shuffle Cloud received the webhook, extracted the affected endpoint, account and source IP, then delivered a priority notification to a private Slack channel.

I subsequently switched the original monitor to the same workflow. A manual replay verified the handling of historical Windows data. Automatic delivery from a fresh Windows event group remains to be observed.

## Routing and responsibilities

```mermaid
flowchart TD
  A[Wazuh findings] --> B[Group by agent, account and IP]
  B --> C{At least 3 in 30 minutes?}
  C -->|No| D[No alert]
  C -->|Yes, new alert| E[Shuffle webhook]
  E --> F[Parse fields]
  F --> G{Trigger severity}
  G -->|1 or 2| H[Priority message]
  G -->|3 to 5| I[Standard message]
  H --> J[Private Slack channel]
  I --> J
```

Wazuh checks the last 30 minutes every minute. The original monitor uses severity **2** and follows the priority path. The standard path was exercised with a separate severity 3 test. Shuffle formats investigation steps for a human analyst. It does not block an IP or disable an account.

## How the integration works

1. In the original monitor I replaced the direct Slack action with one Shuffle notification. The action runs per alert for **New** only. The [portable monitor](../../cases/01-deteccao-multiplas-falhas-autenticacao/configurations/monitor.json) remains disabled and has no external destination.
2. The [Mustache template](message.mustache) sends one JSON message per new alert. Sample documents were empty during testing, so I used the composite bucket keys in their configured order. The timestamp is the end of the monitor execution period. The threshold is a configured minimum, not an observed count.
3. In Shuffle, `Receive Wazuh Alert` passes through `$exec`. The `Parse Alert Fields` action uses `{{ "$exec.bucket_keys" | split: "," }}`. Positions `#0`, `#1` and `#2` hold the endpoint, account and IP respectively.
4. Each branch sends a JSON POST to Slack. The notification includes the detection, severity, investigation fields, time window and suggested analyst checks. Webhook URLs and authentication headers are omitted from this repository.

## What the tests established

| Test | Observed result |
|---|---|
| Two synthetic findings for one group | No qualifying bucket and no action |
| Third matching finding | One qualifying bucket. The scheduled lab run reached Shuffle at 11:34:40 São Paulo time and finished at 11:34:41 |
| Repeated checks during the observation period | No second notification was observed for the same active alert |
| Historical query on 22 December 2026, 20:31–21:01 UTC | Two accounts on the same host and IP produced separate counts of two and three. Only the second met the threshold |
| Manual replay of the qualifying group | The parser preserved IPv6 loopback, Slack returned HTTP 200 with body `ok`, and the message arrived |
| Original monitor after migration | Configuration saved and dry run completed with zero matching findings |

### Scheduled test with synthetic findings

The execution source is **webhook**. Compare the test identifiers in the incoming payload with those in the delivered alert.

[![Scheduled Shuffle webhook execution](evidence/05-webhook.png)](evidence/05-webhook.png)

[![Slack priority notification for the synthetic group](evidence/04-slack-webhook.png)](evidence/04-slack-webhook.png)

### Manual replay with historical values

The label **Historical Replay** distinguishes this message from a new incident. The screenshots retain the loopback value and hide local identifiers.

| Parsed fields | Slack response | Delivered replay |
|---|---|---|
| [![Three fields including IPv6 loopback](evidence/10-parser.png)](evidence/10-parser.png) | [![HTTP 200 and ok](evidence/11-response.png)](evidence/11-response.png) | [![Historical replay in Slack](evidence/12-slack-replay.png)](evidence/12-slack-replay.png) |

## Analyst checks and limitations

- Review Windows Security 4625 events and look for subsequent successful logons. Verify the account and source with the owner before escalating. Loopback alone does not establish a remote origin.
- Missing grouping fields exclude a finding. Commas within a field can shift positions. The current parser assumes exactly three comma-separated values.
- The two numeric comparisons assume integer severities 1–5. Validate the range and payload structure before accepting other sources.
- The fixed case ID identifies the detection use case. Correlate individual runs by time and group. A quiet observation period does not establish exactly-once delivery.
- To close the remaining test, correlate a fresh qualifying group on the original monitor with a webhook-sourced run and a matching Slack message. Record the times and check for repeats before publishing redacted evidence.
