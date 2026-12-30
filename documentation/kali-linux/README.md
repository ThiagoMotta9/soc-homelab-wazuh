# Kali Linux VM on the Linux Mint laptop

[Homelab](../../README.md) · [Monitored Linux host](../linux-endpoint/README.md) · 26–27 December 2026

The laptop runs the monitored Mint endpoint and a separate Kali guest for future lab exercises. Wazuh agent 002 belongs to Mint. The guest has no documented Wazuh enrollment.

| Component | Verified configuration |
|---|---|
| Virtualization | QEMU/KVM managed through virt-manager and system libvirt |
| Guest | VM-LAB-C, Kali Linux 2026.4, Xfce, 2 vCPUs, approximately 3 GiB RAM |
| Network | One virtio interface on the default libvirt NAT network |
| Guest integration | QEMU Guest Agent and SPICE daemon running, SPICE session process present |

## Baseline and recovery point

After updating the guest, I checked the running kernel, package status and failed systemd units. The kernel was `7.3.7+kali.3-amd64`. The package check reported no pending updates and systemd listed no failed units. I also verified both virtio channels and time synchronization.

I shut down the guest and created the external snapshot `01-kali-clean-install` in virt-manager. The screenshot confirms the snapshot entry and powered-off state. A restore test remains pending.

![Virt-manager showing the clean installation snapshot and guest state](evidence/snapshot.webp)

## Initial network boundary

On Mint, I checked the guest attachment and the network definition with:

```bash
virsh -c qemu:///system domiflist VM-LAB-C
virsh -c qemu:///system net-dumpxml default
```

The default network uses NAT and starts automatically. The Mint firewall denies inbound and routed traffic by default. These checks do not establish guest isolation from the home network. The initial snapshot predates the switch to the isolated network. [Case 05](../../cases/05-network-traffic-analysis/README.md) documents the later setup and packet captures.
