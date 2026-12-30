package analyzer

import (
	"io"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type PacketInfo struct {
	Number             int
	Timestamp          time.Time
	SourceIP           string
	DestinationIP      string
	SourcePort         uint16
	DestinationPort    uint16
	Protocol           string
	ApplicationProtocol string
	Length             int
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
			info.SourcePort = uint16(tcp.SrcPort)
			info.DestinationPort = uint16(tcp.DstPort)
		}

		if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp := udpLayer.(*layers.UDP)
			info.Protocol = "UDP"
			info.SourcePort = uint16(udp.SrcPort)
			info.DestinationPort = uint16(udp.DstPort)

			switch {
			case info.SourcePort == 2152 || info.DestinationPort == 2152:
				info.ApplicationProtocol = "GTP-U"
			case info.SourcePort == 8805 || info.DestinationPort == 8805:
				info.ApplicationProtocol = "PFCP"
			}
		}

		if packet.Layer(layers.LayerTypeICMPv4) != nil {
			info.Protocol = "ICMPv4"
		} else if packet.Layer(layers.LayerTypeICMPv6) != nil {
			info.Protocol = "ICMPv6"
		}

		packets = append(packets, info)
	}

	return packets, nil
}
