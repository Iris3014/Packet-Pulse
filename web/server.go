package web

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Iris3014/Packet-Pulse/analyzer"
)

//go:embed index.html
var assets embed.FS

const maxUploadSize = 25 << 20

type analysisResponse struct {
	Packets []analyzer.PacketInfo `json:"packets"`
	Issues []analyzer.Issue `json:"issues"`
	TotalPackets int `json:"total_packets"`
	TotalBytes int `json:"total_bytes"`
	ProtocolCount map[string]int `json:"protocol_counts"`
}

func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" { http.NotFound(w,r); return }
		data, err := assets.ReadFile("index.html")
		if err != nil { http.Error(w,"dashboard asset unavailable",500); return }
		http.ServeContent(w,r,"index.html",time.Time{},bytes.NewReader(data))
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter,r *http.Request) {
		if r.Method != http.MethodGet { http.Error(w,"method not allowed",405); return }
		writeJSON(w,200,map[string]string{"status":"ok"})
	})
	mux.HandleFunc("/api/analyze", analyzeUpload)
	return mux
}

func analyzeUpload(w http.ResponseWriter,r *http.Request) {
	if r.Method != http.MethodPost { http.Error(w,"method not allowed",405); return }
	r.Body=http.MaxBytesReader(w,r.Body,maxUploadSize)
	if err:=r.ParseMultipartForm(maxUploadSize); err!=nil { http.Error(w,"Upload must be a PCAP smaller than 25 MiB.",400); return }
	if r.MultipartForm!=nil { defer r.MultipartForm.RemoveAll() }
	file,header,err:=r.FormFile("capture")
	if err!=nil { http.Error(w,"Choose a PCAP file first.",400); return }
	defer file.Close()
	ext:=strings.ToLower(filepath.Ext(header.Filename))
	if ext!=".pcap" { http.Error(w,"Only classic .pcap files are supported currently; PCAPNG support is not included yet.",400); return }
	temp,err:=os.CreateTemp("","packetpulse-*.pcap")
	if err!=nil { http.Error(w,"Could not prepare uploaded capture.",500); return }
	path:=temp.Name(); defer os.Remove(path)
	if _,err=io.Copy(temp,file); err!=nil { temp.Close(); http.Error(w,"Could not save uploaded capture.",500); return }
	if err=temp.Close(); err!=nil { http.Error(w,"Could not finish uploaded capture.",500); return }
	packets,err:=analyzer.ReadPCAP(path)
	if err!=nil { http.Error(w,"Could not parse PCAP: "+err.Error(),400); return }
	counts:=make(map[string]int); totalBytes:=0
	for _,p:=range packets { counts[p.Protocol]++; totalBytes+=p.Length }
	issues:=analyzer.DetectIssues(packets)
	sort.SliceStable(issues,func(i,j int)bool { rank:=map[string]int{"high":0,"medium":1,"low":2}; return rank[issues[i].Severity]<rank[issues[j].Severity] })
	writeJSON(w,200,analysisResponse{Packets:packets,Issues:issues,TotalPackets:len(packets),TotalBytes:totalBytes,ProtocolCount:counts})
}
func writeJSON(w http.ResponseWriter,status int,value any) { w.Header().Set("Content-Type","application/json"); w.WriteHeader(status); _=json.NewEncoder(w).Encode(value) }
