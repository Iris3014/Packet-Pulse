package analyzer

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type PacketInfo struct {
	Number              int       `json:"number"`
	Timestamp           time.Time `json:"timestamp"`
	SourceIP            string    `json:"source_ip"`
	DestinationIP       string    `json:"destination_ip"`
	SourcePort          string    `json:"source_port,omitempty"`
	DestinationPort     string    `json:"destination_port,omitempty"`
	Protocol            string    `json:"protocol"`
	ApplicationProtocol string    `json:"application_protocol,omitempty"`
	Length              int       `json:"length"`
	TCPFlags            string    `json:"tcp_flags,omitempty"`
	TCPSequence         uint32    `json:"tcp_sequence,omitempty"`
	TCPAcknowledgment   uint32    `json:"tcp_acknowledgment,omitempty"`
	TCPWindow           uint16    `json:"tcp_window,omitempty"`
	TCPPayloadLength    int       `json:"tcp_payload_length,omitempty"`
	DNSQuery            string    `json:"dns_query,omitempty"`
	Info                string    `json:"info,omitempty"`
	DecodeError         string    `json:"decode_error,omitempty"`
}

type Issue struct {
	Severity     string `json:"severity"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	PacketNumber int    `json:"packet_number"`
	Evidence     string `json:"evidence"`
}

func ReadPCAP(filePath string) ([]PacketInfo, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	reader, err := pcapgo.NewReader(file)
	if err != nil {
		return nil, err
	}

	var packets []PacketInfo
	packetNumber := 0

	for {
		data, captureInfo, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		packetNumber++
		packet := gopacket.NewPacket(data, reader.LinkType(), gopacket.Default)
		info := PacketInfo{
			Number:    packetNumber,
			Timestamp: captureInfo.Timestamp,
			Length:    len(data),
			Protocol:  "Unknown",
		}

		if network := packet.NetworkLayer(); network != nil {
			flow := network.NetworkFlow()
			info.SourceIP = flow.Src().String()
			info.DestinationIP = flow.Dst().String()
			info.Protocol = network.LayerType().String()
		}

		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp := tcpLayer.(*layers.TCP)
			info.Protocol = "TCP"
			info.SourcePort = tcp.SrcPort.String()
			info.DestinationPort = tcp.DstPort.String()
			info.TCPSequence = tcp.Seq
			info.TCPAcknowledgment = tcp.Ack
			info.TCPWindow = tcp.Window
			info.TCPPayloadLength = len(tcp.Payload)

			var flags []string
			if tcp.SYN { flags = append(flags, "SYN") }
			if tcp.ACK { flags = append(flags, "ACK") }
			if tcp.FIN { flags = append(flags, "FIN") }
			if tcp.RST { flags = append(flags, "RST") }
			if tcp.PSH { flags = append(flags, "PSH") }
			if tcp.URG { flags = append(flags, "URG") }
			if tcp.ECE { flags = append(flags, "ECE") }
			if tcp.CWR { flags = append(flags, "CWR") }
			info.TCPFlags = strings.Join(flags, " ")
			info.Info = fmt.Sprintf("Seq=%d Ack=%d Window=%d Payload=%d bytes",
				tcp.Seq, tcp.Ack, tcp.Window, len(tcp.Payload))
		}

		if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp := udpLayer.(*layers.UDP)
			info.Protocol = "UDP"
			info.SourcePort = udp.SrcPort.String()
			info.DestinationPort = udp.DstPort.String()

			switch {
			case udp.SrcPort == 2152 || udp.DstPort == 2152:
				info.ApplicationProtocol = "GTP-U"
				info.Info = "UDP port 2152 (GTP-U candidate; port-based identification)"
			case udp.SrcPort == 8805 || udp.DstPort == 8805:
				info.ApplicationProtocol = "PFCP"
				info.Info = "UDP port 8805 (PFCP candidate; port-based identification)"
			}
		}

		if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil {
			dns := dnsLayer.(*layers.DNS)
			info.Protocol = "DNS"
			if len(dns.Questions) > 0 {
				info.DNSQuery = string(dns.Questions[0].Name)
				info.Info = "Query: " + info.DNSQuery
			}
			if dns.ResponseCode != layers.DNSResponseCodeNoErr {
				info.Info = fmt.Sprintf("DNS response code: %d", dns.ResponseCode)
			}
		}

		if packet.Layer(layers.LayerTypeICMPv4) != nil {
			info.Protocol = "ICMPv4"
		} else if packet.Layer(layers.LayerTypeICMPv6) != nil {
			info.Protocol = "ICMPv6"
		}

		if errLayer := packet.ErrorLayer(); errLayer != nil {
			info.DecodeError = errLayer.Error().Error()
		}

		packets = append(packets, info)
	}

	return packets, nil
}

type tcpFlowState struct {
	highestPayloadEnd uint32
	hasPayload        bool
	duplicateACKs     map[uint32]int
	reportedACKs      map[uint32]bool
}

func tcpDirectionKey(packet PacketInfo) string {
	return packet.SourceIP + ":" + packet.SourcePort + ">" +
		packet.DestinationIP + ":" + packet.DestinationPort
}

func DetectIssues(packets []PacketInfo) []Issue {
	var issues []Issue
	flows := make(map[string]*tcpFlowState)

	for _, packet := range packets {
		if packet.DecodeError != "" {
			issues = append(issues, Issue{
				Severity: "high", Title: "Packet decode warning",
				Description: "The decoder could not fully decode this packet.",
				PacketNumber: packet.Number, Evidence: packet.DecodeError,
			})
		}

		if packet.Protocol == "TCP" && strings.Contains(packet.TCPFlags, "RST") {
			issues = append(issues, Issue{
				Severity: "medium", Title: "TCP reset observed",
				Description: "A TCP reset was present. This can indicate an aborted or rejected connection; inspect surrounding packets for context.",
				PacketNumber: packet.Number,
				Evidence: packet.SourceIP + ":" + packet.SourcePort + " -> " + packet.DestinationIP + ":" + packet.DestinationPort,
			})
		}

		if packet.Length > 1500 {
			issues = append(issues, Issue{
				Severity: "low", Title: "Large captured frame",
				Description: "Captured frame exceeds the common 1500-byte Ethernet MTU. Jumbo frames or capture/link-layer differences may explain this.",
				PacketNumber: packet.Number, Evidence: strconv.Itoa(packet.Length) + " bytes",
			})
		}

		if packet.Protocol != "TCP" {
			continue
		}

		key := tcpDirectionKey(packet)
		state := flows[key]
		if state == nil {
			state = &tcpFlowState{
				duplicateACKs: make(map[uint32]int),
				reportedACKs: make(map[uint32]bool),
			}
			flows[key] = state
		}

		if packet.TCPPayloadLength > 0 {
			segmentEnd := packet.TCPSequence + uint32(packet.TCPPayloadLength)
			if state.hasPayload && packet.TCPSequence < state.highestPayloadEnd {
				issues = append(issues, Issue{
					Severity: "medium", Title: "Possible TCP retransmission",
					Description: "A payload segment overlaps sequence space already observed in this direction. This may be a retransmission; validate against the full flow and capture completeness.",
					PacketNumber: packet.Number,
					Evidence: fmt.Sprintf("Sequence=%d, payload=%d bytes, previously observed through sequence=%d",
						packet.TCPSequence, packet.TCPPayloadLength, state.highestPayloadEnd),
				})
			}
			if !state.hasPayload || segmentEnd > state.highestPayloadEnd {
				state.highestPayloadEnd = segmentEnd
			}
			state.hasPayload = true
		}

		isPureACK := strings.Contains(packet.TCPFlags, "ACK") &&
			!strings.Contains(packet.TCPFlags, "SYN") &&
			!strings.Contains(packet.TCPFlags, "FIN") &&
			!strings.Contains(packet.TCPFlags, "RST") &&
			packet.TCPPayloadLength == 0
		if isPureACK && packet.TCPAcknowledgment != 0 {
			ack := packet.TCPAcknowledgment
			state.duplicateACKs[ack]++
			if state.duplicateACKs[ack] >= 4 && !state.reportedACKs[ack] {
				issues = append(issues, Issue{
					Severity: "medium", Title: "Possible TCP duplicate ACK sequence",
					Description: "An initial ACK followed by three or more ACK-only packets in the same direction repeated the same acknowledgment number. This can be consistent with loss or reordering, but is not conclusive.",
					PacketNumber: packet.Number,
					Evidence: fmt.Sprintf("ACK=%d repeated %d times in this direction", ack, state.duplicateACKs[ack]),
				})
				state.reportedACKs[ack] = true
			}
		}
	}

	return issues
}
