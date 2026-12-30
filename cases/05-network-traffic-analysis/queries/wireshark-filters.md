# Wireshark display filters

Open the matching capture before applying each filter. Counts refer to this lab only.

| File | Filter | Check |
|---|---|---|
| 01 | `icmp.type == 8` | Five requests |
| 01 | `ip.src == 192.0.2.1 && ip.dst == 192.0.2.103 && icmp.type == 0` | Five replies |
| 02 | `arp.opcode == 2` | Three replies |
| 02 | `dns.flags.response == 0` | 80 queries |
| 02 | `dns.flags.response == 1 && dns.flags.rcode == 5` | 80 refusals |
| 02 | `frame.number == 139 || frame.number == 141` | One transaction |
| 03 | `tcp.stream eq 0` | Complete session |
| 03 | `tcp.flags.syn == 1` | SYN and SYN/ACK only. Frame 3 completes the handshake |
| 03 | `http.request || http.response` | GET and reassembled response |
| 03 | `tcp.flags.fin == 1` | Frames 10 and 11 |

For the body, select frame 4 and choose Follow → TCP Stream → ASCII.

## Offline protocol inventory

From the local evidence directory, read the capture through standard input.

```bash
tshark -r - -n -q -z io,phs < SOC-HL-005-02-arp-dns-baseline.pcapng
```

DNS frames also appear under UDP and IPv4. Count each frame once.
