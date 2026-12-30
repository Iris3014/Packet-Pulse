# PacketPulse

A Go-based network packet analyzer for inspecting Wireshark PCAP capture files.

## Project goals

- Read packet capture files in PCAP format.
- Identify common network protocols such as TCP, UDP, ICMP, DNS and SCTP.
- Summarize source and destination IP addresses and transport ports.
- Generate readable network traffic reports.
- Add a Jenkins CI pipeline for automated formatting, testing and builds.

## Technology

- Go
- [gopacket](https://github.com/google/gopacket)
- Wireshark
- Jenkins (planned)
- Git and GitHub

## Project structure

```text
Packet-Pulse/
├── cmd/
│   └── main.go
├── analyzer/
├── reports/
├── testdata/
├── .gitignore
├── go.mod
└── README.md
```

## Getting started

Install Go, then run:

```bash
go mod tidy
go run ./cmd
```

## Status

Phase 1: Initial project setup.

PCAP parsing, protocol statistics, report generation and Jenkins automation are planned for subsequent phases.


## Local web dashboard

Start the dashboard from the repository root:

```bash
go run ./cmd/web
```

Then open http://localhost:8080 in your browser and upload a classic `.pcap` file (up to 25 MiB).

The dashboard provides packet totals, captured bytes, unique source/destination IP counts, protocol distribution and a packet details table. The Go server processes the uploaded capture locally and removes its temporary upload after analysis.

Health endpoint: `GET /api/health`

Analysis endpoint: `POST /api/analyze` using multipart form field `capture`.

This UI branch is based on `main`; it currently displays the Phase 2 packet fields. Phase 3 port and GTP-U/PFCP details can be integrated after the Phase 3 PR is merged.


## Wireshark verification

The web dashboard includes a **Download for Wireshark** action. Select a PCAP file and download the original capture, then open that downloaded file in Wireshark. A browser page cannot directly launch a desktop application such as Wireshark.

Useful Wireshark display filters:

- `udp.port == 2152` — inspect UDP traffic on the commonly used GTP-U port.
- `udp.port == 8805` — inspect UDP traffic on the commonly used PFCP port.
- `dns` — show DNS packets.
- `tcp` — show TCP packets.

The GTP-U and PFCP filters are port-based inspection aids; PacketPulse does not yet decode the full protocol messages. Keep captures local and avoid publishing PCAP files that may contain private IP addresses or sensitive traffic.
