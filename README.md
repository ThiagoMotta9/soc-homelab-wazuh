![SOC Homelab — Detection engineering and incident triage](assets/soc-lab.svg)

![SIEM Wazuh](https://img.shields.io/badge/SIEM-Wazuh-155DA1?style=flat-square)
![SOAR Shuffle](https://img.shields.io/badge/SOAR-Shuffle-086555?style=flat-square)
![Notifications Slack](https://img.shields.io/badge/Notifications-Slack-63356B?style=flat-square)
![Telemetry Sysmon](https://img.shields.io/badge/Telemetry-Sysmon-155DA1?style=flat-square)
![Traffic Wireshark](https://img.shields.io/badge/Traffic-Wireshark-086555?style=flat-square)

# SOC Homelab — Wazuh

I built a two-endpoint lab to investigate alerts on Windows and Linux. Across **five cases**, I tested which events a rule catches, which records it misses and when an analyst has enough evidence to escalate.

**[Read an analyst report](cases/01-deteccao-multiplas-falhas-autenticacao/report.md)** · [Five investigations](#detection-portfolio) · [Architecture](#logical-architecture) · [Shuffle and Slack](documentation/shuffle-slack/README.md)

| Question | Result |
|---|---|
| Can I attribute a file change to a process? | [Who-data identified the account and process in 3 of 3 test operations](cases/03-file-integrity-monitoring/README.md). |
| Can I distinguish failed sudo attempts before and after a success? | [All 8 reference tests passed](cases/04-linux-privilege-investigation/README.md), including the ten-minute boundary. |
| What happened on the network? | [188 frames across 3 captures](cases/05-network-traffic-analysis/README.md) showed why an ICMP filter returned no packets in one file. |
| Can a finding reach an analyst? | [A scheduled synthetic test delivered a Slack alert](documentation/shuffle-slack/README.md). A fresh Windows alert through the original monitor is still pending. |

<details>
<summary><b>Project objectives and environment</b></summary>

## Project objectives

- Deploy and maintain a centralized security monitoring environment.
- Collect and interpret Windows Security, Sysmon and Linux journal events.
- Investigate authentication, process creation and DNS activity.
- Develop reusable detection logic and validate alert behavior with controlled tests.
- Document technical decisions, evidence, limitations and analyst triage procedures.
- Expand the environment with additional virtual machines and security automation.

## Architecture and infrastructure

| Component          | Configuration                         | Purpose                                      |
|--------------------|---------------------------------------|----------------------------------------------|
| Windows hypervisor         | Oracle VirtualBox                     | Virtualized lab infrastructure               |
| SOC server         | Ubuntu Server 24.04.5 LTS             | Central monitoring server                    |
| Server resources   | 4 vCPU, 8 GB RAM, 120 GB dynamic disk | Lab workload                                 |
| Wazuh              | 5.0.0, all-in-one                     | Security event analysis and monitoring       |
| Wazuh Manager      | Installed and running                 | Agent communication and security analysis    |
| Wazuh Indexer      | Installed and running                 | Event indexing and search                    |
| Wazuh Dashboard    | Installed and running                 | Investigation and alert management           |
| Windows endpoint   | Windows 11 Education                  | Monitored workstation                        |
| Linux endpoint | Linux Mint 27 Xfce on a dedicated laptop | Journal, firewall and authentication telemetry |
| Lab guest | Kali Linux on QEMU/KVM (Mint laptop) | Isolated traffic analysis with Wireshark |
| Wazuh Agent        | 5.0.0                                 | Endpoint telemetry collection                |
| Sysmon             | SwiftOnSecurity configuration         | Detailed Windows activity telemetry          |
| Virtual networking | NAT and Host-only                     | Internet access and host-to-VM communication |
| SOAR | Shuffle Cloud | Parse alert fields and route by trigger severity |
| Notifications | Slack | Deliver investigation context to a private channel |

</details>

## Logical architecture

```mermaid
flowchart TD
    subgraph Laptop["Linux Mint laptop"]
        L["Mint Wazuh agent"]
        K["Kali VM"] -->|virtio| N["soc-isolated · virbr10"]
    end
    L -->|Wi-Fi · TCP 1517| F
    subgraph Host["Windows host"]
        F["Windows Firewall and VirtualBox NAT forwarding"]
        S["Windows Security logs"]
        Y["Sysmon"]
        A["Wazuh Agent"]
        S --> A
        Y --> A
        W["File integrity monitoring with Who-data"] --> A
    end
    subgraph VM["Ubuntu Server VM"]
        M["Wazuh Manager"]
        I["Wazuh Indexer"]
        D["Wazuh Dashboard"]
        M --> I
        I --> D
    end
    A -->|Host-only network| M
    F -->|TCP 1517| M
    I --> B["Case 01 monitor"]
    B -->|New alert via webhook| C["Shuffle Cloud"]
    C -->|Priority or standard| P["Private Slack channel"]
    N --> T["Wireshark on Mint"]
```

The Windows workstation hosts the Ubuntu VM and runs its own agent. The laptop reaches the manager through a port forward on the Windows Wi-Fi address. The dashboard remains accessible from the desktop over the host-only adapter.

The isolated packet captures support Case 05. Only the Case 01 notification route is shown. The analyst decides whether to escalate.

## Implemented capabilities

- All three Wazuh server components deployed and verified as running.
- Linux agent enrolled and verified through journal events in Discover.
- Windows agent enrolled and verified as active.
- Sysmon installed, configured and integrated with Wazuh.
- Windows Security and Sysmon events collected and investigated using Discover.
- Authentication-failure findings examined and correlated using OpenSearch aggregations.
- A per-bucket monitor configured to identify repeated failed logons.
- Detection logic validated using two distinct local test accounts.
- File ownership compared with Who-data attribution and Sysmon process history.
- Linux sudo failures correlated with later root execution by host and user.
- Wireshark and TShark used to inspect ARP, DNS, ICMP and TCP/HTTP captures.
- Shuffle parsed Wazuh findings and sent severity-specific messages to Slack during controlled validation.

## Security investigations

| Investigation            | Telemetry                      | Outcome                                                   |
|--------------------------|--------------------------------|-----------------------------------------------------------|
| DNS activity             | Sysmon Event ID 22             | Observed a domain consistent with Steam activity          |
| Process creation         | Sysmon Event ID 1              | Examined service-related svchost execution                |
| Security policy activity | Sysmon Event ID 1              | Traced SecEdit execution to Wazuh-related policy checking |
| Failed authentication    | Windows Security Event ID 4625 | Investigated failed network logons and developed an alert |
| Linux privilege use | sudo and PAM | Confirmed two whoami invocations and distinguished an unrelated cache refresh |
| Linux authentication | PAM and AppArmor | Isolated one failed sudo authentication from two access denials |

[See the Linux queries, evidence and connectivity troubleshooting](documentation/linux-endpoint/README.md). These checks validate telemetry collection. Case 04 extends these checks with a scheduled sudo correlation monitor and an isolated alert test.

### Infrastructure investigations

- [Kali VM baseline and networking](documentation/kali-linux/README.md) covers guest integration, the powered-off snapshot and the original NAT configuration before Case 05.
- [Wazuh ingestion incident](documentation/wazuh-ingestion-incident/README.md) traces missing events across both agents to HTTP 503 errors and documents recovery checks.

## Detection portfolio

| Case                                                                                             | Detection                                                                                                  | Status                                                  |
|--------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|---------------------------------------------------------|
| [SOC-HL-001 — Multiple failed logons](cases/01-deteccao-multiplas-falhas-autenticacao/README.md) | Three or more authentication-failure findings grouped by endpoint, account and source IP within 30 minutes | Alert generated and acknowledged |
| [SOC-HL-002 — Encoded PowerShell](cases/02-suspicious-powershell/README.md) | Sysmon process creation, command-line indexing gap and controlled alert validation | Alert generated and triaged |
| [SOC-HL-003 — File integrity and attribution](cases/03-file-integrity-monitoring/README.md) | Compared Wazuh FIM modes and correlated the PowerShell process with Sysmon | Who-data identified the account and process in 3/3 operations |
| [SOC-HL-004 — Linux privilege investigation](cases/04-linux-privilege-investigation/README.md) | Three sudo failures before root execution within ten minutes, grouped by host and account | 8/8 logic tests passed and one synthetic alert fired |
| [SOC-HL-005 — Network traffic analysis](cases/05-network-traffic-analysis/README.md) | ICMP, ARP, DNS and TCP/HTTP on an isolated KVM network | 188 frames across three captures, including a complete HTTP exchange |

[Review the validation timeline](cases/01-deteccao-multiplas-falhas-autenticacao/README.md#8-validation-and-results) · [Inspect the monitor template](cases/01-deteccao-multiplas-falhas-autenticacao/configurations/monitor.json)

## Alert automation

[Case 01 automated triage and Slack evidence](documentation/shuffle-slack/README.md) documents how Shuffle Cloud extracts the endpoint, account and IP from a Wazuh alert and routes it by severity. A scheduled test delivered a synthetic alert. A separate manual replay confirmed IPv6 handling with historical Windows data.

## Repository organization

```text
soc-homelab-wazuh/
├── README.md
├── assets/
├── cases/
│   ├── 01-deteccao-multiplas-falhas-autenticacao/
│   │   ├── configurations/
│   │   ├── evidence/
│   │   ├── report.md
│   │   └── README.md
│   ├── 02-suspicious-powershell/
│   │   ├── configurations/
│   │   ├── evidence/
│   │   └── README.md
│   ├── 03-file-integrity-monitoring/
│   │   ├── configurations/
│   │   ├── evidence/
│   │   └── README.md
│   ├── 04-linux-privilege-investigation/
│   │   ├── configurations/
│   │   ├── evidence/
│   │   ├── tests/
│   │   └── README.md
│   └── 05-network-traffic-analysis/
│       ├── evidence/
│       ├── images/
│       ├── queries/
│       └── README.md
└── documentation/
    ├── shuffle-slack/
    │   ├── README.md
    │   ├── message.mustache
    │   └── evidence/
    ├── linux-endpoint/
    │   ├── README.md
    │   └── evidence/
    ├── kali-linux/
    │   ├── README.md
    │   └── evidence/
    └── wazuh-ingestion-incident/
        ├── README.md
        └── evidence/
```

## Skills developed

| Domain                | Practical experience                                                            |
|-----------------------|---------------------------------------------------------------------------------|
| Infrastructure        | Ubuntu administration, SSH, virtualization and virtual networking               |
| Endpoint security     | Agent deployment, Windows auditing and Sysmon configuration                     |
| SIEM operations       | Event search, filtering, field interpretation and findings analysis             |
| Detection engineering | Composite aggregations, Painless time correlation and scheduled alert testing        |
| SOAR | Webhooks, Mustache templates, severity routing and Slack delivery checks |
| SOC investigation     | Authentication analysis, process ancestry, contextual assessment and triage     |
| Documentation         | Reproducible procedures, evidence planning, limitations and Git version control |

## Roadmap

- [x] Deploy Ubuntu and Wazuh infrastructure.
- [x] Enroll the Windows endpoint and integrate Sysmon.
- [x] Investigate initial process, DNS and authentication events.
- [x] Implement and validate the first authentication-failure detection.
- [x] Document Case 01 with 14 screenshots and three JSON files.
- [x] Integrate Linux Mint and validate sudo success and authentication failure events.
- [x] Reserve both Wi-Fi addresses and correct the Linux agent connection.
- [x] Investigate HTTP 503 errors and verify renewed event visibility for both agents.
- [x] Verify Windows time synchronization during the 29 December session.
- [x] Deploy Kali Linux on QEMU/KVM and capture a clean snapshot.
- [ ] Test snapshot restoration.
- [x] Validate encoded PowerShell detection and investigate command-line coverage.
- [x] Case 03 — File integrity monitoring and attribution.
- [x] Case 04 — Linux authentication and privilege investigation.
- [x] Case 05 — Analyze traffic on an isolated libvirt network.
- [ ] Multi-source investigation and automated triage.
- [x] Route Case 01 alerts through Shuffle Cloud and validate Slack delivery with synthetic findings.
- [ ] Confirm automatic delivery from a fresh group of Windows findings on the original monitor.
- [ ] Document response workflows and expand architecture documentation.

## Scope and ethics

All exercises are intended for authorized defensive learning in a personal lab. Test activity is deliberately generated. Detection alerts are indicators requiring investigation, not proof of compromise. No passwords, enrollment tokens or other secrets should be published.

## References

- [Wazuh documentation](https://documentation.wazuh.com/)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [OpenSearch documentation](https://docs.opensearch.org/)
- [MITRE ATT&CK](https://attack.mitre.org/)

> Privacy note — Host and account names, network addresses and selected screenshot regions have been anonymized. Adapt filters and configuration examples to your own lab.
