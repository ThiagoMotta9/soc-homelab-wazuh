# Active Wazuh agents with missing events

[Homelab](../../README.md) · [Linux connectivity history](../linux-endpoint/README.md) · 27 December 2026

**Impact** Both agents appeared active, yet Discover showed no recent events for either endpoint. This created a monitoring gap. The available evidence cannot establish how many records were delayed or lost.

## Investigation

After correcting the laptop connection, I cleared the Discover query and expanded the time window to seven days. Historical records appeared. I then queried the latest event per agent directly in the indexer.

| Endpoint | Latest indexed timestamp before recovery (UTC) | Documents returned by the agent aggregation |
|---|---|---:|
| Windows | 25 Dec 23:47:12 | 33,427 |
| Linux Mint | 25 Dec 23:28:02 | 1,500 |

The Windows agent uses the host-only network. The Linux agent reaches the VM through a Wi-Fi port forward. Missing recent records on both paths shifted the investigation to their shared processing components.

| Observation | Interpretation |
|---|---|
| Cluster green, 129 active shards, zero unassigned, 24% disk usage | Historical data remained searchable. Cluster health alone could not confirm new writes. |
| Manager, indexer and dashboard services active | Service status did not establish that internal event delivery worked. |
| Manager forwarder repeatedly logged `connect_failed` and HTTP 503 from 12:46 through 13:09 UTC | The forwarder could not connect to the engine event ingress during those attempts. |
| Ingress socket file present, no matching named listener visible in the filtered socket listing | Consistent with the connection errors. The listing alone could not establish why the connection failed. |

![Manager log excerpt showing repeated engine event ingress failures and HTTP 503](evidence/ingress-503.webp)

## Recovery evidence

On 27 December, I repeated the searches in `wazuh-events-v5*` using separate five-minute windows. Times below are dashboard times in São Paulo (UTC−03).

| Query | Result | Evidence |
|---|---|---|
| `wazuh.agent.name: "LINUX-LAB-B" AND event.action: "sudo"` | 3 matches, latest visible at 10:19:58 | [Linux results](evidence/linux.webp) |
| `wazuh.agent.name: "WIN-LAB-A"` | 1,695 matches, 500 displayed, latest visible at 10:22:34 | [Windows results](evidence/windows.webp) |

Some Linux messages carried earlier source times. These searches confirm that records became searchable again. They do not establish normal delivery latency or complete replay of the gap.

**Conclusion** The logs localize a failure to the manager-to-engine handoff. The underlying cause and the exact action that restored ingestion were not captured. The earlier power outage is context only.

## Follow-up

After a restart, compare agent status with the newest indexed timestamp for each endpoint. If both endpoints go quiet, preserve the manager logs and socket listing before changing services. A future freshness monitor should account for endpoints intentionally powered off.
