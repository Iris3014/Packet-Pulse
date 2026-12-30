# PacketPulse

PacketPulse is a local Go-based PCAP analyzer with a browser dashboard for packet inspection and evidence-based traffic findings.

## Features

- Read classic PCAP captures locally (maximum dashboard upload: 25 MiB).
- Decode common Ethernet/IP, TCP, UDP, DNS and ICMP packet fields using gopacket.
- Inspect packet timestamps, IP addresses, ports, TCP flags, DNS query names, lengths and decoder warnings.
- Explore packets in a searchable table with protocol filters, finding-only filter and sorting by packet number, timestamp or length.
- Review traffic distribution and findings with severity, packet reference and supporting evidence.
- Flag selected noteworthy patterns, including TCP resets, decoder errors, unusually large captured frames and repeated ACK patterns.

## Run the dashboard

Install Go 1.21 or later, then from the repository root:

```bash
go mod tidy
go test ./...
go run ./cmd/web
```

Open http://localhost:8080 and upload a classic `.pcap` capture. The Go server processes the file locally and removes its temporary upload after analysis.

Health endpoint: `GET /api/health`

Analysis endpoint: `POST /api/analyze` using multipart form field `capture`.

## Finding interpretation and limitations

Findings are heuristics to help an engineer investigate traffic; they are not proof of a network defect. For example, TCP RST packets can be legitimate, repeated ACK patterns need surrounding-flow context, and frames larger than 1500 bytes may be valid jumbo frames or reflect capture/link-layer differences. Always review the packet evidence and surrounding conversation before concluding there is a fault.

This version does not yet perform full TCP stream reassembly, definitive retransmission/loss diagnosis, TLS decryption, full GTP-U/PFCP message decoding, PCAPNG parsing, or application-layer security verdicts. Encrypted payloads cannot be interpreted without the appropriate keys and protocol context.

## Privacy

Capture files may contain private addresses, identifiers and payload data. PacketPulse processes uploads on the local machine; do not expose the local server to untrusted networks or publish sensitive PCAPs.
