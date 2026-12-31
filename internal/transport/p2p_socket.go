package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"tun/internal/wire"
)

// Minimal RFC 5389 STUN binding support and tun punch datagrams share the P2P
// UDP socket with QUIC. STUN messages start with 00 in the two top bits and
// carry the magic cookie, whereas every QUIC v1 packet starts with 0x80 (long
// header) or 0x40 (short header), so ReadFrom can demultiplex unambiguously.
const (
	stunMagic         uint32 = 0x2112A442
	stunBindingReq    uint16 = 0x0001
	stunBindingOK     uint16 = 0x0101
	stunAttrXorMapped uint16 = 0x0020
	stunHeaderLen            = 20
	stunMaxPacketLen         = 1024

	punchMagic = "TUNP1\x00"
	// PunchPacketLen is the fixed length of a UDP hole punching datagram:
	// 6 byte magic + 16 byte session id.
	PunchPacketLen = len(punchMagic) + 16
)

// PunchDatagram is a received hole punching packet.
type PunchDatagram struct {
	From    net.Addr
	Session [16]byte
}

// P2PSocket owns one shared UDP socket used both for listening and for dialing
// QUIC connections, for STUN-like reflexive address discovery and for UDP hole
// punching datagrams.
type P2PSocket struct {
	cfg   *Config
	udp   *net.UDPConn
	tr    *quic.Transport
	ln    *quic.Listener
	demux *demuxPacketConn
	sem   chan struct{}

	mu          sync.Mutex
	pendingSTUN map[[12]byte]chan string
	closed      bool

	punchCh   chan PunchDatagram
	closeOnce sync.Once
	doneCh    chan struct{}
}

// NewP2PSocket binds the shared UDP socket and starts its QUIC listener. The
// caller must call Start and Close.
func NewP2PSocket(cfg *Config, port int) (*P2PSocket, error) {
	cfg.Defaults()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return nil, err
	}
	s := &P2PSocket{
		cfg:         cfg,
		udp:         udp,
		sem:         make(chan struct{}, cfg.MaxHandshakes),
		pendingSTUN: make(map[[12]byte]chan string),
		punchCh:     make(chan PunchDatagram, 1024),
		doneCh:      make(chan struct{}),
	}
	s.demux = &demuxPacketConn{conn: udp, owner: s}
	s.tr = &quic.Transport{Conn: s.demux}

	tlsConf, err := cfg.Auth.ServerConfig(cfg.Identity)
	if err != nil {
		udp.Close()
		return nil, err
	}
	prepareQUICTLS(tlsConf)
	qc := &quicCarrier{cfg: cfg}
	s.ln, err = s.tr.Listen(tlsConf, qc.quicConfig())
	if err != nil {
		udp.Close()
		_ = s.tr.Close()
		return nil, err
	}
	return s, nil
}

// Start launches the inbound QUIC accept loop.
func (s *P2PSocket) Start(ctx context.Context) {
	go s.acceptLoop(ctx)
}

// Addr returns the local UDP address string.
func (s *P2PSocket) Addr() string { return s.udp.LocalAddr().String() }

// LocalPort returns the bound UDP port.
func (s *P2PSocket) LocalPort() uint16 { return uint16(s.udp.LocalAddr().(*net.UDPAddr).Port) }

// PunchPackets delivers received punch datagrams.
func (s *P2PSocket) PunchPackets() <-chan PunchDatagram { return s.punchCh }

// Done is closed when the socket is closed.
func (s *P2PSocket) Done() <-chan struct{} { return s.doneCh }

// Close shuts down the QUIC listener, transport and UDP socket.
func (s *P2PSocket) Close() error {
	s.closeOnce.Do(func() {
		close(s.doneCh)
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		_ = s.ln.Close()
		_ = s.tr.Close()
		_ = s.udp.Close()
	})
	return nil
}

// SendPunchPacket sends one fixed size hole punching datagram to addr.
func (s *P2PSocket) SendPunchPacket(to string, session [16]byte) error {
	udpAddr, err := net.ResolveUDPAddr("udp", to)
	if err != nil {
		return err
	}
	var pkt [PunchPacketLen]byte
	copy(pkt[:len(punchMagic)], punchMagic)
	copy(pkt[len(punchMagic):], session[:])
	_, err = s.udp.WriteToUDP(pkt[:], udpAddr)
	if err != nil {
		s.cfg.Logger.Debug("p2p socket: punch write error", "to", to, "error", err)
	}
	return err
}

// DiscoverReflexive queries a STUN-compatible server address from this shared
// socket and returns the observed public ip:port of this socket.
func (s *P2PSocket) DiscoverReflexive(ctx context.Context, server string, timeout time.Duration) (string, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return "", err
	}
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return "", err
	}
	ch := make(chan string, 1)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return "", ErrLinkClosed
	}
	s.pendingSTUN[txID] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pendingSTUN, txID)
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var req [stunHeaderLen]byte
	binary.BigEndian.PutUint16(req[0:2], stunBindingReq)
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], stunMagic)
	copy(req[8:], txID[:])

	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	send := func() {
		if _, err := s.udp.WriteToUDP(req[:], udpAddr); err != nil {
			s.cfg.Logger.Debug("stun request write failed", "server", server, "error", err)
		}
	}
	send()
	for {
		select {
		case addr := <-ch:
			return addr, nil
		case <-ctx.Done():
			return "", ctx.Err()
		case <-s.doneCh:
			return "", ErrLinkClosed
		case <-tick.C:
			send()
		}
	}
}

func (s *P2PSocket) deliverSTUNResponse(pkt []byte) {
	if len(pkt) < stunHeaderLen || binary.BigEndian.Uint32(pkt[4:8]) != stunMagic {
		return
	}
	var txID [12]byte
	copy(txID[:], pkt[8:20])
	bodyLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if bodyLen > len(pkt)-stunHeaderLen {
		return
	}
	attrs := pkt[stunHeaderLen : stunHeaderLen+bodyLen]
	addr, ok := parseXorMapped(attrs, txID)
	if !ok {
		return
	}
	s.mu.Lock()
	ch, exists := s.pendingSTUN[txID]
	s.mu.Unlock()
	if exists {
		select {
		case ch <- addr:
		default:
		}
	}
}

func buildBindingResponse(req []byte, from net.Addr) []byte {
	udpAddr, ok := from.(*net.UDPAddr)
	if !ok || udpAddr.IP.To4() == nil {
		return nil
	}
	ip4 := udpAddr.IP.To4()
	out := make([]byte, stunHeaderLen+12)
	binary.BigEndian.PutUint16(out[0:2], stunBindingOK)
	binary.BigEndian.PutUint16(out[2:4], 12)
	binary.BigEndian.PutUint32(out[4:8], stunMagic)
	copy(out[8:20], req[8:20])
	// Attribute header: XOR-MAPPED-ADDRESS, length 8.
	binary.BigEndian.PutUint16(out[20:22], stunAttrXorMapped)
	binary.BigEndian.PutUint16(out[22:24], 8)
	out[24] = 0
	out[25] = 0x01 // IPv4
	binary.BigEndian.PutUint16(out[26:28], uint16(udpAddr.Port)^uint16(stunMagic>>16))
	for i := 0; i < 4; i++ {
		out[28+i] = ip4[i] ^ byte(stunMagic>>uint(24-8*i))
	}
	return out
}

func parseXorMapped(attrs []byte, txID [12]byte) (string, bool) {
	for len(attrs) >= 4 {
		at := binary.BigEndian.Uint16(attrs[0:2])
		al := int(binary.BigEndian.Uint16(attrs[2:4]))
		attrs = attrs[4:]
		if al > len(attrs) {
			return "", false
		}
		if at == stunAttrXorMapped && al >= 8 {
			val := attrs[:al]
			port := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagic>>16)
			switch val[1] {
			case 0x01:
				if al < 8 {
					return "", false
				}
				ip := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					ip[i] = val[4+i] ^ byte(stunMagic>>uint(24-8*i))
				}
				return net.JoinHostPort(ip.String(), itoa(int(port))), true
			case 0x02:
				if al < 20 {
					return "", false
				}
				ip := make(net.IP, 16)
				mask := make([]byte, 16)
				binary.BigEndian.PutUint32(mask[0:4], stunMagic)
				copy(mask[4:], txID[:])
				for i := 0; i < 16; i++ {
					ip[i] = val[4+i] ^ mask[i]
				}
				return net.JoinHostPort(ip.String(), itoa(int(port))), true
			}
		}
		attrs = attrs[(al+3)&^3:]
	}
	return "", false
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func isSTUNPacket(b []byte) bool {
	return len(b) >= stunHeaderLen && len(b) <= stunMaxPacketLen &&
		b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:8]) == stunMagic
}

func isPunchPacket(b []byte) bool {
	return len(b) == PunchPacketLen && string(b[:len(punchMagic)]) == punchMagic
}

// demuxPacketConn implements net.PacketConn over the shared UDP socket. Only
// QUIC packets are returned to quic.Transport; STUN and punch packets are
// consumed in ReadFrom.
type demuxPacketConn struct {
	conn  *net.UDPConn
	owner *P2PSocket
	buf   [65536]byte
}

func (d *demuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := d.conn.ReadFrom(d.buf[:])
		if err != nil {
			return 0, nil, err
		}
		b := d.buf[:n]
		if isSTUNPacket(b) {
			switch binary.BigEndian.Uint16(b[0:2]) {
			case stunBindingReq:
				if resp := buildBindingResponse(b, from); resp != nil {
					_, _ = d.conn.WriteTo(resp, from)
				}
			case stunBindingOK:
				d.owner.deliverSTUNResponse(b)
			}
			continue
		}
		if isPunchPacket(b) {
			var pd PunchDatagram
			pd.From = from
			copy(pd.Session[:], b[len(punchMagic):])
			select {
			case d.owner.punchCh <- pd:
			default:
				d.owner.cfg.Metrics.Counter("tun_p2p_dropped_total", "reason", "punch_queue").Inc()
			}
			continue
		}
		if n > len(p) {
			return 0, nil, io.ErrShortBuffer
		}
		copy(p, b)
		return n, from, nil
	}
}

func (d *demuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return d.conn.WriteTo(p, addr)
}
func (d *demuxPacketConn) Close() error                      { return d.conn.Close() }
func (d *demuxPacketConn) LocalAddr() net.Addr               { return d.conn.LocalAddr() }
func (d *demuxPacketConn) SetDeadline(t time.Time) error     { return d.conn.SetDeadline(t) }
func (d *demuxPacketConn) SetReadDeadline(t time.Time) error { return d.conn.SetReadDeadline(t) }
func (d *demuxPacketConn) SetReadBuffer(size int) error      { return d.conn.SetReadBuffer(size) }
func (d *demuxPacketConn) SetWriteBuffer(size int) error     { return d.conn.SetWriteBuffer(size) }
func (d *demuxPacketConn) SetWriteDeadline(t time.Time) error {
	return d.conn.SetWriteDeadline(t)
}

func (s *P2PSocket) quicConfig() *quic.Config {
	qc := &quicCarrier{cfg: s.cfg}
	return qc.quicConfig()
}

func (s *P2PSocket) acceptLoop(ctx context.Context) {
	for {
		conn, err := s.ln.Accept(ctx)
		if err != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeTooManyStreams), "busy")
			continue
		}
		go func(conn *quic.Conn) {
			defer func() { <-s.sem }()
			s.handleInbound(ctx, conn)
		}(conn)
	}
}

func (s *P2PSocket) handleInbound(ctx context.Context, conn *quic.Conn) {
	s.cfg.Logger.Debug("p2p socket: inbound QUIC accepted", "remote", conn.RemoteAddr().String())
	peerID, err := tlsPeerIdentity(conn.ConnectionState().TLS)
	if err != nil {
		s.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeAuthFailed), "identity")
		return
	}
	hctx, cancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout)
	defer cancel()
	ctrl, err := conn.AcceptStream(hctx)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeHandshakeTimeout), "control stream")
		return
	}
	sess := newQUICSession(conn, ctrl, s.cfg)
	hs, err := handshake(&quicControl{sess: sess}, s.cfg, peerID, false, true)
	if err != nil {
		s.cfg.Logger.Debug("p2p socket: inbound HELLO failed", "remote", conn.RemoteAddr().String(), "error", err)
		s.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = sess.close(wire.CodeAuthFailed, "handshake failed")
		return
	}
	s.cfg.Logger.Debug("p2p socket: inbound HELLO ok", "peer", hs.hello.Name)
	pinfo := peerInfoFrom(hs.hello, conn.RemoteAddr().String(), "udp", hs.peerID)
	pinfo.Direct = true
	link := newLink(s.cfg, pinfo, "udp")
	link.addSession(sess, nil)
	s.cfg.Handshaker.OnLink(link)
}

// DialDirect opens a point to point QUIC connection over the shared socket to
// addr ("ip:port") and runs the standard tun HELLO handshake marked as direct.
func (s *P2PSocket) DialDirect(ctx context.Context, addr string) (Link, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	if udpAddr.IP.IsUnspecified() {
		return nil, errors.New("transport: cannot dial unspecified address")
	}
	tlsConf, err := s.cfg.Auth.ClientConfig(s.cfg.Identity)
	if err != nil {
		return nil, err
	}
	prepareQUICTLS(tlsConf)
	conn, err := s.tr.Dial(ctx, udpAddr, tlsConf, s.quicConfig())
	if err != nil {
		s.cfg.Logger.Debug("p2p socket: QUIC tr.Dial error", "addr", addr, "error", err)
		s.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		return nil, err
	}
	peerID, err := tlsPeerIdentity(conn.ConnectionState().TLS)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeAuthFailed), "identity")
		return nil, err
	}
	ctrl, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(wire.CodeLinkDown), "control stream")
		return nil, err
	}
	sess := newQUICSession(conn, ctrl, s.cfg)
	hs, err := handshake(&quicControl{sess: sess}, s.cfg, peerID, false, true)
	if err != nil {
		s.cfg.Metrics.Counter("tun_auth_failures_total").Inc()
		_ = sess.close(wire.CodeAuthFailed, "handshake failed")
		return nil, err
	}
	pinfo := peerInfoFrom(hs.hello, addr, "udp", hs.peerID)
	pinfo.Direct = true
	link := newLink(s.cfg, pinfo, "udp")
	link.addSession(sess, nil)
	s.cfg.Handshaker.OnLink(link)
	return link, nil
}
