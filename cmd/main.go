package main

import (
	"fmt"
	"os"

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
	fmt.Println("--------------------------------")
	fmt.Printf("%-6s %-12s %-18s %-18s %-12s %-8s\n",
		"No.", "Timestamp", "Source IP", "Destination IP", "Protocol", "Length")

	for _, packet := range packets {
		fmt.Printf("%-6d %-12s %-18s %-18s %-12s %-8d\n",
			packet.Number,
			packet.Timestamp.Format("15:04:05"),
			packet.SourceIP,
			packet.DestinationIP,
			packet.Protocol,
			packet.Length,
		)
	}

	fmt.Println("\nTotal Packets:", len(packets))
}
