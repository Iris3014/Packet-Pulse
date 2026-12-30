package analyzer

type Statistics struct {
	TotalPackets          int
	TotalBytes            int
	ProtocolCounts        map[string]int
	SourceIPCounts        map[string]int
	DestinationIPCounts   map[string]int
	GTPUPackets           int
	PFCPPackets           int
}

func AnalyzePackets(packets []PacketInfo) Statistics {
	stats := Statistics{
		TotalPackets:        len(packets),
		ProtocolCounts:      make(map[string]int),
		SourceIPCounts:      make(map[string]int),
		DestinationIPCounts: make(map[string]int),
	}

	for _, packet := range packets {
		stats.TotalBytes += packet.Length
		stats.ProtocolCounts[packet.Protocol]++

		if packet.SourceIP != "" {
			stats.SourceIPCounts[packet.SourceIP]++
		}
		if packet.DestinationIP != "" {
			stats.DestinationIPCounts[packet.DestinationIP]++
		}

		switch packet.ApplicationProtocol {
		case "GTP-U":
			stats.GTPUPackets++
		case "PFCP":
			stats.PFCPPackets++
		}
	}

	return stats
}
