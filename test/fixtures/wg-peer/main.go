// A WireGuard peer in user space (wireguard-go with its netstack, no adapter, no rights needed): the other end of
// the tunnel in test/wireguard-tunnel.win.test.js. Keys come over stdin as JSON (made by the test at run time):
//
//	{"privateKey": hex, "clientPublicKey": hex, "presharedKey": hex, "address": "10.98.0.1", "clientAddress": "10.98.0.2"}
//
// Prints {"port": <UDP port>} when it is up. Inside the tunnel, address:8080 answers a POST with its body.
// Ends when stdin closes.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type setup struct {
	PrivateKey, ClientPublicKey, PresharedKey, Address, ClientAddress string
}

func main() {
	var s setup
	in := json.NewDecoder(os.Stdin)
	if err := in.Decode(&s); err != nil {
		log.Fatal(err)
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(s.Address)}, nil, 1420)
	if err != nil {
		log.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "peer: "))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n",
		s.PrivateKey, s.ClientPublicKey, s.PresharedKey, s.ClientAddress)); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	web, err := tnet.ListenTCP(&net.TCPAddr{Port: 8080})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		log.Fatal(http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		})))
	}()
	state, err := dev.IpcGet()
	if err != nil {
		log.Fatal(err)
	}
	for _, line := range strings.Split(state, "\n") {
		if port, ok := strings.CutPrefix(line, "listen_port="); ok {
			fmt.Printf("{\"port\":%s}\n", port)
		}
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	dev.Close()
}
