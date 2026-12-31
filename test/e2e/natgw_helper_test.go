//go:build e2e && linux

package e2e

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// natgwHelper is a userspace NAT44 gateway running inside a NAT namespace over
// an L3 TUN interface. Because packet forwarding goes through TUN rather than
// netfilter NAT, there is no kernel conntrack reverse-tuple collision. It models
// Port-Restricted Cone NAT ("cone": one external port per internal endpoint,
// inbound allowed only from destinations the endpoint has contacted) or
// Symmetric NAT ("symmetric": one external port per internal->destination pair).
func runNATGateway() {
	wanIP := os.Getenv("NAT_WAN_IP")
	wanDev := os.Getenv("NAT_WAN_DEV")
	mode := os.Getenv("NAT_MODE")
	if mode == "" {
		mode = "cone"
	}

	fd, err := createTUN("nat0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "create tun:", err)
		os.Exit(1)
	}
	tunFile := os.NewFile(uintptr(fd), "nat0")

	run := func(args ...string) error {
		out, err := exec.Command(lookupTool("ip"), args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip %v: %v (%s)", args, err, out)
		}
		return nil
	}
	if err := run("addr", "add", "10.254.0.1/30", "dev", "nat0"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = run("link", "set", "nat0", "up")
	// Public WAN subnet goes out via NAT for UDP (and non-TCP), while TCP to the
	// public relay C uses policy routing table 100 directly over the WAN NIC.
	_ = run("route", "del", "198.51.100.0/24", "dev", wanDev)
	if err := run("route", "add", "default", "dev", "nat0"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := run("route", "add", "198.51.100.0/24", "dev", wanDev, "table", "100"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Packets emitted by the NAT gateway itself (source WAN_IP) must egress the
	// WAN NIC directly rather than re-entering TUN; same for TCP to relay C.
	if err := run("rule", "add", "priority", "90", "from", wanIP, "lookup", "100"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := run("rule", "add", "priority", "100", "ipproto", "tcp", "table", "100"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("0"), 0o644)
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/default/rp_filter", []byte("0"), 0o644)

	gw := &tunNAT{
		wanIP:    net.ParseIP(wanIP).To4(),
		mode:     mode,
		tun:      tunFile,
		byKey:    map[string]*natBinding{},
		ipID:     uint32(time.Now().UnixNano()) & 0xffff,
		tunWrite: make(chan []byte, 4096),
	}
	go gw.tunWriter()
	go gw.tunReader()
	fmt.Println("NATGW READY")
	select {}
}

func createTUN(name string) (int, error) {
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR, 0)
	if err != nil {
		return -1, err
	}
	var ifr [40]byte
	copy(ifr[:15], name)
	binary.LittleEndian.PutUint16(ifr[16:18], syscall.IFF_TUN|syscall.IFF_NO_PI)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(0x400454ca), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		syscall.Close(fd)
		return -1, errno
	}
	return fd, nil
}

type natBinding struct {
	intKey  string // internal srcIP:srcPort
	wanSock *net.UDPConn
	allowMu sync.RWMutex
	allow   map[string]bool // allowed destination ip:port (port-restricted cone filter)
}

type tunNAT struct {
	wanIP    net.IP
	mode     string
	tun      *os.File
	mu       sync.Mutex
	byKey    map[string]*natBinding
	ipID     uint32 // incremented only on the single tunReader goroutine
	tunWrite chan []byte
}

func (g *tunNAT) tunWriter() {
	for pkt := range g.tunWrite {
		g.tun.Write(pkt)
	}
}

func (g *tunNAT) tunReader() {
	buf := make([]byte, 65536)
	for {
		n, err := g.tun.Read(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
			continue
		}
		ihl := int(pkt[0]&0x0f) * 4
		if len(pkt) < ihl+8 {
			continue
		}
		srcIP := net.IP(pkt[12:16])
		dstIP := net.IP(pkt[16:20])
		srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen < ihl+8 || totalLen > len(pkt) {
			continue
		}
		payload := pkt[ihl+8 : totalLen]
		dstKey := net.JoinHostPort(dstIP.String(), fmt.Sprint(dstPort))
		srcKey := net.JoinHostPort(srcIP.String(), fmt.Sprint(srcPort))

		key := srcKey
		if g.mode == "symmetric" {
			key = srcKey + ">" + dstKey
		}
		b := g.getOrCreateBinding(key, srcKey, int(srcPort))
		if b == nil {
			continue
		}
		b.allowMu.Lock()
		b.allow[dstKey] = true
		b.allowMu.Unlock()

		dstUDP, err := net.ResolveUDPAddr("udp", dstKey)
		if err != nil {
			continue
		}
		_, _ = b.wanSock.WriteToUDP(payload, dstUDP)
	}
}

func (g *tunNAT) getOrCreateBinding(key, intKey string, srcPort int) *natBinding {
	g.mu.Lock()
	defer g.mu.Unlock()
	if b, ok := g.byKey[key]; ok {
		return b
	}
	if len(g.byKey) > 4096 {
		return nil
	}
	wanSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: g.wanIP, Port: srcPort})
	if err != nil {
		// Fall back to kernel-assigned ephemeral port if preferred port busy.
		wanSock, err = net.ListenUDP("udp", &net.UDPAddr{IP: g.wanIP, Port: 0})
		if err != nil {
			return nil
		}
	}
	_ = srcPort
	b := &natBinding{
		intKey:  intKey,
		wanSock: wanSock,
		allow:   map[string]bool{},
	}
	g.byKey[key] = b
	go g.wanReadLoop(b)
	return b
}

func (g *tunNAT) wanReadLoop(b *natBinding) {
	buf := make([]byte, 65536)
	for {
		n, remote, err := b.wanSock.ReadFromUDP(buf)
		if err != nil {
			return
		}
		remoteKey := remote.String()
		b.allowMu.RLock()
		allowed := b.allow[remoteKey]
		b.allowMu.RUnlock()
		if !allowed {
			continue // Port-restricted cone filtering
		}
		intHost, intPortStr, err := net.SplitHostPort(b.intKey)
		if err != nil {
			continue
		}
		intIP := net.ParseIP(intHost).To4()
		var intPort uint16
		fmt.Sscanf(intPortStr, "%d", &intPort)
		remIP := remote.IP.To4()
		if intIP == nil || remIP == nil {
			continue
		}
		ipPkt := buildUDPPacket(remIP, intIP, uint16(remote.Port), intPort, buf[:n], &g.ipID)
		select {
		case g.tunWrite <- ipPkt:
		default:
		}
	}
}

func checksum16(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildUDPPacket(srcIP, dstIP net.IP, sport, dport uint16, payload []byte, idCounter *uint32) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	*idCounter++
	id := uint16(*idCounter)
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(pkt[10:12], checksum16(pkt[:20]))

	u := pkt[20:]
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(udpLen))
	copy(u[8:], payload)

	// UDP checksum over pseudo header + udp header/payload.
	pseudo := make([]byte, 12+udpLen)
	copy(pseudo[0:4], srcIP.To4())
	copy(pseudo[4:8], dstIP.To4())
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(udpLen))
	copy(pseudo[12:], u)
	ck := checksum16(pseudo)
	if ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], ck)
	return pkt
}

func init() {
	if os.Getenv("TUN_NETNS_HELPER") == "natgw" {
		runNATGateway()
		os.Exit(0)
	}
}
