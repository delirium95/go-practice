// SYN-cookie-aware TCP port scanner.
//
// Instead of trusting the three-way handshake (a SYN-flood guard answers
// SYN-ACK on every port), it sniffs for packets that a real service sends
// after the connection is up — ACK, ACK+PSH, ACK+FIN — and reports a port
// open only if such packets actually arrived.
//
// Usage:
//
//	sudo go run scanner.go <iface> <targets> <ports>
//	sudo go run scanner.go en0 127.0.0.1 22,80,443
//	sudo go run scanner.go en0 192.168.1.0/24,10.0.0.5 1-1024
//
// Scan only hosts and networks you own or are explicitly authorised to test.
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

const (
	snaplen = int32(320)
	promisc = true
	workers = 100
	// ACK+FIN (0x11), ACK (0x10), ACK+PSH (0x18): a real service talking.
	flagFilter = "(tcp[13] == 0x11 or tcp[13] == 0x10 or tcp[13] == 0x18)"
)

var (
	results = make(map[string]int) // "ip:port" -> packets seen
	mu      sync.Mutex
)

// explode turns an nmap-style port spec ("22,80,8000-8100") into a list.
func explode(spec string) ([]string, error) {
	var ports []string
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			if !validPort(part) {
				return nil, fmt.Errorf("bad port %q", part)
			}
			ports = append(ports, part)
			continue
		}
		start, err1 := strconv.Atoi(lo)
		end, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || start > end || start < 1 || end > 65535 {
			return nil, fmt.Errorf("bad range %q", part)
		}
		for p := start; p <= end; p++ {
			ports = append(ports, strconv.Itoa(p))
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports in %q", spec)
	}
	return ports, nil
}

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

// expandTargets turns a comma list of IPs and CIDRs into individual IPs,
// and also returns the BPF host clauses that match them.
func expandTargets(spec string) (ips []string, bpfHosts []string, err error) {
	for _, a := range strings.Split(spec, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !strings.Contains(a, "/") {
			if net.ParseIP(a) == nil {
				return nil, nil, fmt.Errorf("bad IP %q", a)
			}
			ips = append(ips, a)
			bpfHosts = append(bpfHosts, "src host "+a)
			continue
		}
		ip, ipnet, perr := net.ParseCIDR(a)
		if perr != nil {
			return nil, nil, perr
		}
		for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); inc(ip) {
			ips = append(ips, ip.String())
		}
		bpfHosts = append(bpfHosts, "src net "+a)
	}
	if len(ips) == 0 {
		return nil, nil, fmt.Errorf("no targets in %q", spec)
	}
	return ips, bpfHosts, nil
}

// inc adds one to an IP address, carrying across octets.
func inc(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

// capture sniffs the interface and counts, per source host:port, the packets
// that passed the BPF filter. Host/port selection lives entirely in the
// filter, so there is no manual layer inspection beyond reading the key.
func capture(iface, filter string) {
	handle, err := pcap.OpenLive(iface, snaplen, promisc, pcap.BlockForever)
	if err != nil {
		log.Panicln(err)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter(filter); err != nil {
		log.Panicln(err)
	}

	source := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range source.Packets() {
		nl := packet.NetworkLayer()
		tl := packet.TransportLayer()
		if nl == nil || tl == nil {
			continue
		}
		key := nl.NetworkFlow().Src().String() + ":" + tl.TransportFlow().Src().String()
		mu.Lock()
		results[key]++
		mu.Unlock()
	}
}

// scan dials targets pulled from the channel; the reply, if any, is caught by
// capture, not here, so a failed Dial is not proof the port is closed.
func scan(targets <-chan string, wg *sync.WaitGroup) {
	defer wg.Done()
	for addr := range targets {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			continue
		}
		c.Close()
	}
}

func main() {
	if len(os.Args) != 4 {
		log.Fatalln("Usage: sudo go run scanner.go <iface> <targets> <ports>")
	}
	iface, targetSpec, portSpec := os.Args[1], os.Args[2], os.Args[3]

	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Panicln(err)
	}
	found := false
	for _, d := range devices {
		if d.Name == iface {
			found = true
		}
	}
	if !found {
		log.Panicf("Device %s not found", iface)
	}

	ips, bpfHosts, err := expandTargets(targetSpec)
	if err != nil {
		log.Panicln(err)
	}
	ports, err := explode(portSpec)
	if err != nil {
		log.Panicln(err)
	}

	filter := "(" + strings.Join(bpfHosts, " or ") + ") and " + flagFilter
	go capture(iface, filter)
	time.Sleep(time.Second) // let the capture goroutine attach before we dial

	fmt.Printf("Scanning %d host(s) x %d port(s)\n", len(ips), len(ports))
	targets := make(chan string, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go scan(targets, &wg)
	}
	for _, ip := range ips {
		for _, port := range ports {
			targets <- net.JoinHostPort(ip, port)
		}
	}
	close(targets)
	wg.Wait()

	time.Sleep(2 * time.Second) // let late reply packets land

	mu.Lock()
	defer mu.Unlock()
	if len(results) == 0 {
		fmt.Println("No open ports detected.")
		return
	}
	for addr, confidence := range results {
		fmt.Printf("Port %s open (confidence %d)\n", addr, confidence)
	}
}
