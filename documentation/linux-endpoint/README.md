# Linux endpoint integration and authentication analysis

[Back to the SOC homelab](../../README.md) · 25 December 2026

**Question.** Can the SOC distinguish a failed local sudo authentication from other Linux access failures?

**Result.** A five-minute search returned three failures. One was the controlled sudo test and two were AppArmor denials. A second search using the authentication action isolated the test in a wider 30-minute window. This exercise validates collection and manual triage in Discover. An automated Linux alert remains future work.

## Deployment

The Windows 11 host runs VirtualBox and agent 001. A separate Linux Mint 27 Xfce laptop runs agent 002. Both agents reported version 5.0.0 and appeared as active in the default group. The screenshot records the original enrollment, before the laptop changed addresses.

![Wazuh Summary showing two active agents](evidence/agents.webp)

| Connection | Configuration at validation |
|---|---|
| Windows agent and dashboard access | Ubuntu VM on the VirtualBox host-only network |
| Linux agent | Laptop Wi-Fi to the Windows Wi-Fi address on TCP 1517 |
| Windows firewall | Inbound allowance limited to the laptop IPv4 address, local Wi-Fi address, public profile and TCP 1517 |
| VirtualBox NAT | Forward TCP 1517 on the Windows Wi-Fi address to TCP 1517 on the VM's NAT adapter |
| Manager identity | The laptop resolves soc-server-01 through /etc/hosts to the Windows forwarding address |

The dashboard rejected the desktop IP as an enrollment address because the manager certificate did not list it. Selecting the existing certificate name `soc-server-01` allowed enrollment with certificate verification enabled. The Linux DEB amd64 package was installed using a temporary enrollment token. The token and installation command are excluded from this repository.

### Host controls

- Verified LUKS encryption of the root filesystem and an active 8.3 GiB swap file. The boot partitions are separate.
- Enabled UFW with inbound traffic denied by default, outbound traffic allowed and low-level logging. Verified internet connectivity afterwards.
- Disabled unused printing and Bluetooth services. Confirmed CUPS no longer listened on TCP 631.
- Checked AppArmor status and enabled automatic package and Flatpak updates.

## Validation in Discover

Use the `wazuh-events-v5*` data view. For a new test, select a window covering the activity. For the original evidence, use the date above and the dashboard times shown below. Display `event.original` as a column. Searching that field directly returned an indexing error in this deployment.

### Successful privilege use

The local user ran `sudo -k` followed by `sudo whoami`. The terminal returned `root`. The following DQL search also surfaced a cache refresh, illustrating why the command itself matters during triage.

```text
wazuh.agent.name: "LINUX-ENDPOINT-01" AND event.action: "sudo"
```

| Dashboard time | User | Command | sudo PID | Outcome |
|---|---|---|---|---|
| 19:12:13 | thiago | /usr/bin/whoami | 6628 | success |
| 19:13:44 | thiago | /usr/bin/mint-refresh-cache | 6664 | success |
| 19:19:44 | thiago | /usr/bin/whoami | 6885 | success |

![Three successful sudo records with the command, working directory and PID](evidence/sudo.webp)

For PID 6885, the original record showed `USER=root` and the structured fields identified the caller, command and working directory. The broader event view showed session opening and closing records for the same PID. Correlate by endpoint, time and PID together because Linux can reuse PIDs.

### Failed authentication

The tester entered one incorrect password at the local sudo prompt and cancelled the retry. The initial filter used only the endpoint and `event.outcome: "failure"`. Two results showed AppArmor denials with action `accessed`. Counting all three as password failures would overstate the attempt count.

```text
wazuh.agent.name: "LINUX-ENDPOINT-01" AND event.action: "authentication-failure" AND event.outcome: "failure"
```

![One authentication failure with a sudo PAM record and PID 7546](evidence/failure.webp)

The single match at 19:28:34 identified user `thiago`, PID 7546 and `pam_unix(sudo:auth)`. The command-line field was empty. The record supports a failed authentication attempt. It does not establish that the requested command ran. The filter selects authentication failures across services, so check the process or PAM record before attributing a match to sudo.

**Triage decision.** The event matched the planned test. For an unexpected occurrence, check repeated attempts for the same account and endpoint, the terminal or remote origin where available, and any subsequent successful privileged commands.

## Connectivity incident after restart

The agent service remained active locally while the dashboard showed a disconnect. The desktop still listened on TCP 1517 and the manager name resolved correctly. The laptop address had changed from an address ending in .115 to .100 while the firewall rule still allowed .115.

1. Checked the service, address and TCP connectivity on Linux.
2. Checked the desktop's Wi-Fi address, listener and firewall scope.
3. Updated the existing rule's remote address to the laptop's new address, keeping the single-host restriction.
4. Retested connectivity and restarted the agent. The operator confirmed recovery.

Useful read-only checks on the laptop:

```bash
systemctl is-active wazuh-agent
ip -br -4 addr
getent hosts soc-server-01
nc -vz -w 5 soc-server-01 1517
```

On the Windows host, use PowerShell:

```powershell
Get-NetIPAddress -InterfaceAlias "Wi-Fi" -AddressFamily IPv4
Get-NetTCPConnection -LocalPort 1517 -State Listen
Get-NetFirewallRule -DisplayName "SOC Lab - Wazuh Linux Agent" | Get-NetFirewallAddressFilter
```

TCP reachability is only the first check. Confirm agent status and a recent event from the laptop in Discover.

## Operational limitations

- **Address stability.** DHCP reservations for the desktop and laptop remain pending. If the desktop address changes, review the NAT binding, firewall local address and laptop hosts entry.
- **Time correlation.** Ubuntu reported UTC and Mint reported UTC−03. Both reported synchronized clocks. Windows used UTC−03 but W32Time reported Local CMOS Clock and no successful synchronization after a resync attempt. The failed authentication record showed 22:28:28 in the message and 19:28:34 in Discover. The message lacks an explicit offset. A UTC interpretation explains the three-hour component, but the remaining seconds cannot be attributed reliably. Verify Windows synchronization and timestamp handling before relying on second-level cross-host ordering.
