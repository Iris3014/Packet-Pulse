package analyzer

import (
	"io"
	"fmt"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type PacketInfo struct {
	Number int `json:"number"`
	Timestamp time.Time `json:"timestamp"`
	SourceIP string `json:"source_ip"`
	DestinationIP string `json:"destination_ip"`
	SourcePort string `json:"source_port,omitempty"`
	DestinationPort string `json:"destination_port,omitempty"`
	Protocol string `json:"protocol"`
	Length int `json:"length"`
	TCPFlags string `json:"tcp_flags,omitempty"`
	DNSQuery string `json:"dns_query,omitempty"`
	Info string `json:"info,omitempty"`
	DecodeError string `json:"decode_error,omitempty"`
}

type Issue struct {
	Severity string `json:"severity"`
	Title string `json:"title"`
	Description string `json:"description"`
	PacketNumber int `json:"packet_number"`
	Evidence string `json:"evidence"`
}

func ReadPCAP(filePath string) ([]PacketInfo, error) {
	file, err := os.Open(filePath)
	if err != nil { return nil, err }
	defer file.Close()
	reader, err := pcapgo.NewReader(file)
	if err != nil { return nil, err }

	var packets []PacketInfo
	packetNumber := 0
	for {
		data, captureInfo, err := reader.ReadPacketData()
		if err == io.EOF { break }
		if err != nil { return nil, err }
		packetNumber++
		packet := gopacket.NewPacket(data, reader.LinkType(), gopacket.Default)
		info := PacketInfo{Number: packetNumber, Timestamp: captureInfo.Timestamp, Length: len(data), Protocol: "Unknown"}
		if network := packet.NetworkLayer(); network != nil {
			flow := network.NetworkFlow()
			info.SourceIP, info.DestinationIP = flow.Src().String(), flow.Dst().String()
			info.Protocol = network.LayerType().String()
		}
		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp := tcpLayer.(*layers.TCP)
			info.Protocol = "TCP"
			info.SourcePort, info.DestinationPort = tcp.SrcPort.String(), tcp.DstPort.String()
			flags := ""
			if tcp.SYN { flags += "SYN " }; if tcp.ACK { flags += "ACK " }; if tcp.FIN { flags += "FIN " }
			if tcp.RST { flags += "RST " }; if tcp.PSH { flags += "PSH " }; if tcp.URG { flags += "URG " }
			info.TCPFlags = flags
			info.Info = "Seq=" + itoa32(tcp.Seq) + " Ack=" + itoa32(tcp.Ack)
		}
		if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp := udpLayer.(*layers.UDP)
			info.Protocol = "UDP"
			info.SourcePort, info.DestinationPort = udp.SrcPort.String(), udp.DstPort.String()
			if udp.SrcPort == 2152 || udp.DstPort == 2152 { info.Protocol = "GTP-U"; info.Info = "UDP port 2152 (GTP-U candidate; port-based identification)" }
			if udp.SrcPort == 8805 || udp.DstPort == 8805 { info.Protocol = "PFCP"; info.Info = "UDP port 8805 (PFCP candidate; port-based identification)" }
		}
		if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil {
			dns := dnsLayer.(*layers.DNS)
			info.Protocol = "DNS"
			if len(dns.Questions) > 0 { info.DNSQuery = string(dns.Questions[0].Name); info.Info = "Query: " + info.DNSQuery }
			if dns.ResponseCode != layers.DNSResponseCodeNoErr { info.Info = "DNS response: " + fmt.Sprintf("%d", dns.ResponseCode) }
		}
		if packet.Layer(layers.LayerTypeICMPv4) != nil { info.Protocol = "ICMPv4" }
		if packet.Layer(layers.LayerTypeICMPv6) != nil { info.Protocol = "ICMPv6" }
		if errLayer := packet.ErrorLayer(); errLayer != nil { info.DecodeError = errLayer.Error().Error() }
		packets = append(packets, info)
	}
	return packets, nil
}

func itoa32(v uint32) string {
	if v == 0 { return "0" }
	var b [10]byte
	i := len(b)
	for v > 0 { i--; b[i] = byte('0' + v%10); v /= 10 }
	return string(b[i:])
}

func DetectIssues(packets []PacketInfo) []Issue {
	var issues []Issue
	seenTCP := make(map[string]int)
	for _, p := range packets {
		if p.DecodeError != "" {
			issues = append(issues, Issue{"high", "Packet decode warning", "The decoder could not fully decode this packet.", p.Number, p.DecodeError})
		}
		if p.Protocol == "TCP" && contains(p.TCPFlags, "RST") {
			issues = append(issues, Issue{"medium", "TCP reset observed", "A TCP reset was present. This can indicate an aborted or rejected connection; inspect surrounding packets for context.", p.Number, p.SourceIP+":"+p.SourcePort+" → "+p.DestinationIP+":"+p.DestinationPort})
		}
		if p.Length > 1500 {
			issues = append(issues, Issue{"low", "Large captured frame", "Captured frame exceeds the common 1500-byte Ethernet MTU. Jumbo frames or capture/link-layer differences may explain this.", p.Number, itoa32(uint32(p.Length))+" bytes"})
		}
		if p.Protocol == "TCP" && p.TCPFlags == "ACK " {
			key := p.SourceIP+":"+p.SourcePort+">"+p.DestinationIP+":"+p.DestinationPort+"|"+p.Info
			if previous, ok := seenTCP[key]; ok {
				issues = append(issues, Issue{"low", "Repeated TCP ACK pattern", "An identical ACK sequence/acknowledgment pattern was observed more than once. This is a heuristic, not proof of packet loss.", p.Number, "Similar packet: #"+itoa32(uint32(previous))})
			} else { seenTCP[key] = p.Number }
		}
	}
	return issues
}

func contains(s, part string) bool {
	for i:=0; i+len(part)<=len(s); i++ { if s[i:i+len(part)]==part { return true } }
	return false
}
