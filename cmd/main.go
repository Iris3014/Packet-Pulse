package main

import (
	"fmt"
	"os"
	"sort"

	"github.com/Iris3014/Packet-Pulse/analyzer"
)

func main() {
	fmt.Println("================================")
	fmt.Println("       Welcome to PacketPulse")
	fmt.Println("================================")

	if len(os.Args) < 2 {
		fmt.Println("Usage: go run ./cmd <pcap-file>")
		return
	}

	packets, err := analyzer.ReadPCAP(os.Args[1])
	if err != nil {
		fmt.Println("Error reading PCAP file:", err)
		os.Exit(1)
	}

	fmt.Println("\nPCAP Analysis Results")
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf("%-5s %-10s %-18s %-18s %-8s %-7s %-7s %-10s %-6s\n",
		"No.", "Timestamp", "Source IP", "Destination IP", "Protocol", "SrcPort", "DstPort", "App Proto", "Length")

	for _, packet := range packets {
		appProtocol := packet.ApplicationProtocol
		if appProtocol == "" {
			appProtocol = "-"
		}
		fmt.Printf("%-5d %-10s %-18s %-18s %-8s %-7d %-7d %-10s %-6d\n",
			packet.Number,
			packet.Timestamp.Format("15:04:05"),
			packet.SourceIP,
			packet.DestinationIP,
			packet.Protocol,
			packet.SourcePort,
			packet.DestinationPort,
			appProtocol,
			packet.Length,
		)
	}

	stats := analyzer.AnalyzePackets(packets)
	fmt.Println("\nTraffic Statistics")
	fmt.Println("--------------------------------")
	fmt.Println("Total Packets:", stats.TotalPackets)
	fmt.Println("Total Captured Data:", stats.TotalBytes, "bytes")

	fmt.Println("\nProtocol Counts")
	protocols := make([]string, 0, len(stats.ProtocolCounts))
	for protocol := range stats.ProtocolCounts {
		protocols = append(protocols, protocol)
	}
	sort.Strings(protocols)
	for _, protocol := range protocols {
		fmt.Printf("%-10s %d\n", protocol, stats.ProtocolCounts[protocol])
	}

	fmt.Println("\nTelecom Protocol Detection")
	fmt.Println("--------------------------------")
	fmt.Println("GTP-U packets (UDP port 2152):", stats.GTPUPackets)
	fmt.Println("PFCP packets (UDP port 8805):", stats.PFCPPackets)

	fmt.Println("\nSource IP Counts")
	printCounts(stats.SourceIPCounts)
	fmt.Println("\nDestination IP Counts")
	printCounts(stats.DestinationIPCounts)
}

func printCounts(counts map[string]int) {
	ips := make([]string, 0, len(counts))
	for ip := range counts {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		fmt.Printf("%-18s %d\n", ip, counts[ip])
	}
}
