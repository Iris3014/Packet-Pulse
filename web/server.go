package web

import (
	"embed"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Iris3014/Packet-Pulse/analyzer"
)

//go:embed index.html
var assets embed.FS

const maxUploadSize = 25 << 20

type analysisResponse struct {
	Packets []analyzer.PacketInfo `json:"packets"`
	TotalPackets int `json:"total_packets"`
	TotalBytes int `json:"total_bytes"`
	ProtocolCount map[string]int `json:"protocol_counts"`
}

func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := assets.ReadFile("index.html")
		if err != nil {
			http.Error(w, "dashboard asset unavailable", http.StatusInternalServerError)
			return
		}
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(data))
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/api/analyze", analyzeUpload)
	return mux
}

func analyzeUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)
	if err := r.ParseMultipartForm(maxUploadSize); err != nil {
		http.Error(w, "upload must be a PCAP file smaller than 25 MiB", http.StatusBadRequest)
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}

	file, header, err := r.FormFile("capture")
	if err != nil {
		http.Error(w, "select a PCAP file using the capture field", http.StatusBadRequest)
		return
	}
	defer file.Close()

	ext := filepath.Ext(header.Filename)
	if ext != ".pcap" && ext != ".PCAP" {
		http.Error(w, "only classic .pcap files are supported in this version", http.StatusBadRequest)
		return
	}

	temp, err := os.CreateTemp("", "packetpulse-*.pcap")
	if err != nil {
		http.Error(w, "could not prepare uploaded capture", http.StatusInternalServerError)
		return
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if _, err := io.Copy(temp, file); err != nil {
		temp.Close()
		http.Error(w, "could not save uploaded capture", http.StatusInternalServerError)
		return
	}
	if err := temp.Close(); err != nil {
		http.Error(w, "could not finish uploaded capture", http.StatusInternalServerError)
		return
	}

	packets, err := analyzer.ReadPCAP(tempPath)
	if err != nil {
		http.Error(w, "could not parse PCAP: "+err.Error(), http.StatusBadRequest)
		return
	}

	protocolCounts := make(map[string]int)
	totalBytes := 0
	for _, packet := range packets {
		protocolCounts[packet.Protocol]++
		totalBytes += packet.Length
	}

	writeJSON(w, http.StatusOK, analysisResponse{
		Packets: packets,
		TotalPackets: len(packets),
		TotalBytes: totalBytes,
		ProtocolCount: protocolCounts,
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
