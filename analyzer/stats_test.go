package analyzer

import "testing"

func TestAnalyzePackets(t *testing.T) {
	packets := []PacketInfo{
		{SourceIP: "10.0.0.1", DestinationIP: "10.0.0.2", Protocol: "UDP", ApplicationProtocol: "GTP-U", Length: 100},
		{SourceIP: "10.0.0.2", DestinationIP: "10.0.0.1", Protocol: "UDP", ApplicationProtocol: "PFCP", Length: 80},
		{SourceIP: "10.0.0.1", DestinationIP: "10.0.0.3", Protocol: "TCP", Length: 60},
	}

	stats := AnalyzePackets(packets)

	if stats.TotalPackets != 3 {
		t.Fatalf("TotalPackets = %d, want 3", stats.TotalPackets)
	}
	if stats.TotalBytes != 240 {
		t.Fatalf("TotalBytes = %d, want 240", stats.TotalBytes)
	}
	if stats.ProtocolCounts["UDP"] != 2 || stats.ProtocolCounts["TCP"] != 1 {
		t.Fatalf("unexpected protocol counts: %#v", stats.ProtocolCounts)
	}
	if stats.GTPUPackets != 1 || stats.PFCPPackets != 1 {
		t.Fatalf("unexpected telecom counts: GTP-U=%d PFCP=%d", stats.GTPUPackets, stats.PFCPPackets)
	}
	if stats.SourceIPCounts["10.0.0.1"] != 2 {
		t.Fatalf("source IP count = %d, want 2", stats.SourceIPCounts["10.0.0.1"])
	}
}
