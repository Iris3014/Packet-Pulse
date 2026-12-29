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
