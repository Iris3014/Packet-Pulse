package analyzer

import "testing"

func tcpPacket(number int, src, dst, sport, dport string, seq, ack uint32, flags string, payload int) PacketInfo {
	return PacketInfo{
		Number: number, Protocol: "TCP", SourceIP: src, DestinationIP: dst,
		SourcePort: sport, DestinationPort: dport, TCPSequence: seq,
		TCPAcknowledgment: ack, TCPFlags: flags, TCPPayloadLength: payload,
	}
}

func TestDetectIssuesPossibleRetransmission(t *testing.T) {
	packets := []PacketInfo{
		tcpPacket(1, "192.0.2.1", "192.0.2.2", "50000", "443", 100, 0, "PSH ACK", 100),
		tcpPacket(2, "192.0.2.1", "192.0.2.2", "50000", "443", 100, 0, "PSH ACK", 100),
	}
	issues := DetectIssues(packets)
	if len(issues) != 1 || issues[0].Title != "Possible TCP retransmission" || issues[0].PacketNumber != 2 {
		t.Fatalf("expected retransmission candidate on packet 2, got %#v", issues)
	}
}

func TestDetectIssuesRequiresThreeDuplicateACKs(t *testing.T) {
	packets := []PacketInfo{
		tcpPacket(1, "192.0.2.2", "192.0.2.1", "443", "50000", 1, 500, "ACK", 0),
		tcpPacket(2, "192.0.2.2", "192.0.2.1", "443", "50000", 1, 500, "ACK", 0),
		tcpPacket(3, "192.0.2.2", "192.0.2.1", "443", "50000", 1, 500, "ACK", 0),
		tcpPacket(4, "192.0.2.2", "192.0.2.1", "443", "50000", 1, 500, "ACK", 0),
	}
	issues := DetectIssues(packets)
	if len(issues) != 1 || issues[0].Title != "Possible TCP duplicate ACK sequence" || issues[0].PacketNumber != 4 {
		t.Fatalf("expected duplicate ACK finding on fourth ACK, got %#v", issues)
	}
}

func TestDetectIssuesDoesNotMixTCPDirections(t *testing.T) {
	packets := []PacketInfo{
		tcpPacket(1, "192.0.2.1", "192.0.2.2", "50000", "443", 1, 700, "ACK", 0),
		tcpPacket(2, "192.0.2.2", "192.0.2.1", "443", "50000", 700, 1, "ACK", 0),
		tcpPacket(3, "192.0.2.1", "192.0.2.2", "50000", "443", 1, 700, "ACK", 0),
	}
	if issues := DetectIssues(packets); len(issues) != 0 {
		t.Fatalf("opposite directions must not be combined: %#v", issues)
	}
}

func TestDetectIssuesIgnoresACKsWithPayload(t *testing.T) {
	packets := []PacketInfo{
		tcpPacket(1, "192.0.2.1", "192.0.2.2", "50000", "443", 1, 700, "PSH ACK", 20),
		tcpPacket(2, "192.0.2.1", "192.0.2.2", "50000", "443", 1, 700, "PSH ACK", 20),
		tcpPacket(3, "192.0.2.1", "192.0.2.2", "50000", "443", 1, 700, "PSH ACK", 20),
	}
	for _, issue := range DetectIssues(packets) {
		if issue.Title == "Possible TCP duplicate ACK sequence" {
			t.Fatalf("payload packets must not count as pure duplicate ACKs: %#v", issue)
		}
	}
}

func TestDetectIssuesKeepsIndependentFlowsSeparate(t *testing.T) {
	packets := []PacketInfo{
		tcpPacket(1, "192.0.2.1", "192.0.2.2", "50000", "443", 100, 0, "ACK", 10),
		tcpPacket(2, "192.0.2.3", "192.0.2.4", "50001", "443", 100, 0, "ACK", 10),
	}
	if issues := DetectIssues(packets); len(issues) != 0 {
		t.Fatalf("independent flows must not be mixed: %#v", issues)
	}
}
