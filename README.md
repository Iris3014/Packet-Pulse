# PacketPulse

PacketPulse is a local Go-based PCAP analyzer with a browser dashboard for packet inspection, traffic statistics and evidence-based findings.

## Features

- Read classic PCAP capture files locally.
- Decode common Ethernet/IP, TCP, UDP, DNS and ICMP packet fields using gopacket.
- Inspect packet timestamps, source/destination IP addresses, transport ports, TCP flags, DNS query names, packet lengths and decoder warnings.
- Summarize TCP, UDP, ICMP and other protocol counts, source/destination IP counts and captured bytes.
- Identify traffic using the standard GTP-U (UDP port 2152) and PFCP (UDP port 8805) ports. This is port-based identification, not full message decoding.
- Explore packets in a searchable dashboard with protocol, severity, source IP, destination IP, port and packet-size filters.
- Sort packet results and inspect packet details and findings with supporting evidence.
- Flag selected patterns such as TCP resets, decoder warnings, unusually large captured frames, overlapping TCP payload sequence ranges (possible retransmissions) and repeated ACK sequences (possible duplicate ACKs).\n- Retain TCP sequence number, acknowledgment number, advertised window and payload length for packet-level inspection.

## Run the dashboard

Install Go 1.21 or later. From the repository root:

```bash
go mod tidy
go test ./...
go run ./cmd/web
```

Open http://localhost:8080 and upload a classic `.pcap` capture. Dashboard uploads are limited to 25 MiB. The Go server processes the capture locally and removes its temporary upload after analysis.

- Health endpoint: `GET /api/health`
- Analysis endpoint: `POST /api/analyze` using multipart form field `capture`

## Run the command-line analyzer

```bash
go run ./cmd testdata/your-capture.pcap
```

Replace `your-capture.pcap` with the path to your own classic PCAP file.

## Finding interpretation and limitations

Findings are investigative heuristics, not proof of a network defect. TCP resets can be legitimate, repeated ACK patterns need surrounding-flow context, and frames larger than 1500 bytes may be valid jumbo frames or reflect capture/link-layer differences. Review the packet evidence and surrounding conversation before concluding there is a fault.

TCP retransmission and duplicate-ACK findings are conservative capture-based heuristics. Sequence wraparound, stream reassembly, selective acknowledgments, advertised-window changes and capture loss can affect interpretation; findings are not definitive loss diagnosis. This version does not perform full TCP stream reassembly, TLS decryption, full GTP-U/PFCP message decoding, PCAPNG parsing or application-layer security verdicts. Encrypted payloads cannot be interpreted without appropriate keys and protocol context.

## Privacy

Capture files may contain private addresses, identifiers and payload data. PacketPulse processes captures on the local machine. Do not expose the local server to untrusted networks or publish sensitive PCAP files.
