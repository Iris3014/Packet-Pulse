package main

import (
	"log"
	"net/http"
	"time"

	packetweb "github.com/Iris3014/Packet-Pulse/web"
)

func main() {
	server := &http.Server{
		Addr: ":8080",
		Handler: packetweb.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Println("PacketPulse web dashboard: http://localhost:8080")
	log.Fatal(server.ListenAndServe())
}
