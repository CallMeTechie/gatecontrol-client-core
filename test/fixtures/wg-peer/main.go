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
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type setup struct {
	PrivateKey, ClientPublicKey, PresharedKey, Address, ClientAddress string
}

// A free UDP port: the device does not report the one it gets for listen_port=0 on every system.
func freePort() (int, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return 0, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port, nil
}

// Windows tells a UDP socket that a packet it has sent found a closed port (WSAECONNRESET), and wireguard-go takes that for
// the end of the socket: when the other side of the tunnel has been away for a while, this one would never hear it again.
type bind struct{ conn.Bind }

func (b bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	all, port, err := b.Bind.Open(port)
	for i, receive := range all {
		all[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			for {
				n, err := receive(packets, sizes, eps)
				if !errors.Is(err, syscall.Errno(10054)) {
					return n, err
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	return all, port, err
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
	port, err := freePort()
	if err != nil {
		log.Fatal(err)
	}
	dev := device.NewDevice(tun, bind{conn.NewDefaultBind()}, device.NewLogger(device.LogLevelError, "peer: "))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n",
		s.PrivateKey, port, s.ClientPublicKey, s.PresharedKey, s.ClientAddress)); err != nil {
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
		_ = http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		}))
	}()
	fmt.Printf("{\"port\":%d}\n", port)
	_, _ = io.Copy(io.Discard, os.Stdin)
	dev.Close()
}
