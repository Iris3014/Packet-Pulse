# PacketPulse

A Go-based network packet analyzer for inspecting Wireshark PCAP capture files.

## Features

- Read classic PCAP files.
- Extract timestamps, source/destination IP addresses, transport protocols and ports.
- Summarize TCP, UDP, ICMP and other protocol counts.
- Count traffic by source and destination IP.
- Identify traffic using the standard GTP-U (UDP port 2152) and PFCP (UDP port 8805) ports.
- Report total captured packet bytes.

> Telecom protocol detection in this phase is port-based identification. It does not decode or validate GTP-U or PFCP message contents.

## Technology

- Go
- [gopacket](https://github.com/google/gopacket)
- Wireshark
- Jenkins (planned)

## Project structure

```text
Packet-Pulse/
├── analyzer/
│   ├── reader.go
│   ├── stats.go
│   └── stats_test.go
├── cmd/
│   └── main.go
├── reports/
├── testdata/
├── .gitignore
├── go.mod
└── README.md
```

## Run

From the project root:

```bash
go mod tidy
go test ./...
go run ./cmd testdata/your-capture.pcap
```

Replace `your-capture.pcap` with the name of your PCAP file.

## Current status

- Phase 1: Project setup.
- Phase 2: PCAP parsing.
- Phase 3: Protocol and IP statistics, transport port extraction, and port-based GTP-U/PFCP identification.
- Future: JSON/report export and Jenkins CI.
