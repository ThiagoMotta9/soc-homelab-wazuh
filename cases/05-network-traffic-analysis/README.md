# SOC-HL-005 — Network traffic analysis with Wireshark

[Back to the homelab](../../README.md) · 29–30 December 2026 · São Paulo time (UTC−03) · Wireshark and TShark 4.6.4

**Question.** Why did the first capture show no ping replies, and what could the analyst verify from the packets alone?

**Finding.** The first file contained 160 DNS frames and six ARP frames. Applying an ICMP display filter correctly returned zero rows. A separate capture recorded five complete echo exchanges. A controlled HTTP request then demonstrated a full TCP connection and readable application data.

[Display filters](queries/wireshark-filters.md) · [SHA-256 reference](evidence/SHA256SUMS.txt)

## Lab and collection

The Kali VM used a single virtio adapter on the isolated libvirt network `soc-isolated`. DHCP assigned 192.0.2.103. The Mint host owned 192.0.2.1 on bridge `virbr10`, the capture point. The VM had no default route. Route lookups for the home gateway and a public IPv4 address failed during setup.

| File suffix | Frames | Time span | Collection scope |
|---|---:|---:|---|
| 01-icmp-baseline | 10 | 4.076 s | ICMP between the two addresses |
| 02-arp-dns-baseline | 166 | 35.675 s | Earlier bridge capture, relabeled after protocol inspection |
| 03-tcp-http-baseline | 12 | 8.277 ms | TCP port 8080 involving the VM |

The 188 frames span three separate windows. The filtered files cannot establish what other traffic occurred at the same time.

## Investigative findings

**ICMP.** Capture started before the recorded ping test. Each type 8 request had a type 0 reply with reversed endpoints, identifier `0xb105` and matching sequence number (1–5). Each 98-byte frame included 14 Ethernet, 20 IPv4, 8 ICMP and 56 payload bytes.

**ARP.** Frames 81–82, 163–164 and 165–166 formed three request/reply pairs. The VM consistently used `02:00:00:00:00:01` and the bridge used `02:00:00:00:00:02`. No conflicting mapping appeared in this sample.

**DNS.** The VM sent 80 queries to the host, split evenly between A and AAAA. Each of the four names from `0.debian.pool.ntp.org` through `3.debian.pool.ntp.org` appeared 20 times. All 80 responses carried REFUSED (5). Frame 141 answered frame 139 in 127.660 µs with the same ID (`0x923e`), question and reversed UDP ports (58448 and 53). The resolver replied without an address. The capture establishes neither the refusal policy nor a successful NTP exchange. Process attribution would require endpoint logs.

## Controlled HTTP transaction

A temporary Python server served a dedicated test directory on 192.0.2.1 port 8080. A UFW rule allowed the VM on virbr10. With capture running, the VM requested the root page using curl.

![Twelve frames from SYN through the final ACK](images/tcp.webp)

| Frames | Observation |
|---|---|
| 1–3 | Client port 33368 sent SYN, server replied SYN/ACK, client acknowledged |
| 4–5 | Client sent GET / HTTP/1.1 and the server acknowledged it |
| 6–9 | Wireshark reassembled the response in frame 8. The client acknowledged both data segments |
| 10–12 | Server initiated closure, client replied FIN/ACK and server sent the last ACK |

![Reassembled request and HTTP 200 response](images/http.webp)

Follow TCP Stream showed 309 application bytes. The 86-byte request and 223-byte response included the readable 38-byte test body. The HTTP/1.0 200 OK response matched curl output. The final checks showed an active UFW firewall with no listed temporary rule and no listener on port 8080.

## Disposition and evidence

The observations are consistent with controlled lab traffic. Repeated DNS refusals alone do not establish compromise. This case evaluates packet interpretation. No SIEM detection was tested.

The original PCAPNG files remain local. The lab-generated manifest verified all three files during evidence review. The bundled reference was transcribed from terminal output. The local manifest remains the authoritative copy.

![Local checksum verification for three files](images/check.webp)
