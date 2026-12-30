package analyzer

import (
	"io"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

type PacketInfo struct {
	Number        int
	Timestamp     time.Time
	SourceIP      string
	DestinationIP string
	Protocol      string
	Length        int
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

		if transport := packet.TransportLayer(); transport != nil {
			info.Protocol = transport.LayerType().String()
		}

		packets = append(packets, info)
	}

	return packets, nil
}
