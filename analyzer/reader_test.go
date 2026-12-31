package analyzer

import "testing"

func TestDeepAnalysisDetectIssuesReportsTCPReset(t *testing.T) {
	packets := []PacketInfo{{Number: 7, Protocol: "TCP", TCPFlags: "RST ", SourceIP: "192.0.2.1", SourcePort: "443", DestinationIP: "192.0.2.2", DestinationPort: "50000"}}
	issues := DetectIssues(packets)
	if len(issues) != 1 { t.Fatalf("expected one finding, got %d", len(issues)) }
	if issues[0].Title != "TCP reset observed" || issues[0].PacketNumber != 7 { t.Fatalf("unexpected finding: %+v", issues[0]) }
}

func TestDetectIssuesReportsDecodeWarningAndLargeFrame(t *testing.T) {
	packets := []PacketInfo{{Number: 3, Length: 1600, DecodeError: "truncated payload"}}
	issues := DetectIssues(packets)
	if len(issues) != 2 { t.Fatalf("expected two findings, got %d", len(issues)) }
}

func TestDetectIssuesReportsRepeatedAckPattern(t *testing.T) {
	packets := []PacketInfo{
		{Number: 1, Protocol: "TCP", TCPFlags: "ACK ", SourceIP: "192.0.2.1", SourcePort: "1000", DestinationIP: "192.0.2.2", DestinationPort: "443", TCPAcknowledgment: 10, Info: "Seq=1 Ack=10"},
		{Number: 2, Protocol: "TCP", TCPFlags: "ACK ", SourceIP: "192.0.2.1", SourcePort: "1000", DestinationIP: "192.0.2.2", DestinationPort: "443", TCPAcknowledgment: 10, Info: "Seq=1 Ack=10"},
		{Number: 3, Protocol: "TCP", TCPFlags: "ACK ", SourceIP: "192.0.2.1", SourcePort: "1000", DestinationIP: "192.0.2.2", DestinationPort: "443", TCPAcknowledgment: 10, Info: "Seq=1 Ack=10"},
		{Number: 4, Protocol: "TCP", TCPFlags: "ACK ", SourceIP: "192.0.2.1", SourcePort: "1000", DestinationIP: "192.0.2.2", DestinationPort: "443", TCPAcknowledgment: 10, Info: "Seq=1 Ack=10"},
	}
	issues := DetectIssues(packets)
	if len(issues) != 1 || issues[0].PacketNumber != 4 { t.Fatalf("expected repeated ACK finding on packet 4, got %+v", issues) }
}

func TestDetectIssuesEmptyCapture(t *testing.T) {
	if issues := DetectIssues(nil); len(issues) != 0 { t.Fatalf("expected no findings, got %+v", issues) }
}
