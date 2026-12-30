package analyzer

import (
	"strings"
	"testing"
)

func TestDetectIssuesReportsTCPReset(t *testing.T) {
	packets := []PacketInfo{{Number: 7, Protocol: "TCP", TCPFlags: "RST ", SourceIP: "192.0.2.1", SourcePort: "443", DestinationIP: "192.0.2.2", DestinationPort: "50000"}}
	issues := DetectIssues(packets)
	if len(issues) != 1 { t.Fatalf("expected 1 issue, got %d", len(issues)) }
	if issues[0].Severity != "medium" || issues[0].PacketNumber != 7 { t.Fatalf("unexpected issue: %#v", issues[0]) }
}

func TestDetectIssuesReportsDecoderWarning(t *testing.T) {
	issues := DetectIssues([]PacketInfo{{Number: 3, DecodeError: "truncated payload"}})
	if len(issues) != 1 || !strings.Contains(issues[0].Evidence, "truncated") { t.Fatalf("unexpected issues: %#v", issues) }
}

func TestDetectIssuesDoesNotFlagOrdinaryPacket(t *testing.T) {
	issues := DetectIssues([]PacketInfo{{Number: 1, Protocol: "UDP", Length: 100}})
	if len(issues) != 0 { t.Fatalf("expected no findings, got %#v", issues) }
}
