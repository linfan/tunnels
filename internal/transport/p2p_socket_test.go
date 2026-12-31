package transport

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"
	"tun/internal/wire"

	"tun/internal/identity"
)

func TestP2PSocketSTUNPunchAndDirectQUIC(t *testing.T) {
	cfgA, hsA := newTestNode(t, "p2p-a")
	cfgB, hsB := newTestNode(t, "p2p-b")
	cfgA.Auth.Trust.Peers = append(cfgA.Auth.Trust.Peers, identity.Peer{
		Name: cfgB.Identity.Name, PublicKey: base64.StdEncoding.EncodeToString(cfgB.Identity.Pub), NodeID: cfgB.Identity.NodeID.String(),
	})
	cfgB.Auth.Trust.Peers = append(cfgB.Auth.Trust.Peers, identity.Peer{
		Name: cfgA.Identity.Name, PublicKey: base64.StdEncoding.EncodeToString(cfgA.Identity.Pub), NodeID: cfgA.Identity.NodeID.String(),
	})
	_ = cfgA.Auth.Trust.Validate()
	_ = cfgB.Auth.Trust.Validate()

	sockA, err := NewP2PSocket(cfgA, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sockA.Close()
	sockB, err := NewP2PSocket(cfgB, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sockB.Close()
	sockA.Start(context.Background())
	sockB.Start(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. STUN reflection returns A's own mapped port as seen by B.
	gotReflex, err := sockA.DiscoverReflexive(ctx, "127.0.0.1:"+itoa(int(sockB.LocalPort())), 2*time.Second)
	if err != nil {
		t.Fatalf("discover reflexive: %v", err)
	}
	wantReflex := "127.0.0.1:" + itoa(int(sockA.LocalPort()))
	if gotReflex != wantReflex {
		t.Fatalf("reflexive = %q, want %q", gotReflex, wantReflex)
	}

	// 2. Punch datagrams bypass QUIC and are delivered to the punch channel.
	session := [16]byte{1, 2, 3, 4}
	if err := sockA.SendPunchPacket("127.0.0.1:"+itoa(int(sockB.LocalPort())), session); err != nil {
		t.Fatal(err)
	}
	select {
	case pd := <-sockB.PunchPackets():
		if pd.Session != session || pd.From.(*net.UDPAddr).Port != int(sockA.LocalPort()) {
			t.Fatalf("unexpected punch datagram: %+v", pd)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("punch datagram not received")
	}

	// 3. QUIC point to point link over the shared socket.
	cfgA.P2PPort, cfgB.P2PPort = sockA.LocalPort(), sockB.LocalPort()
	hsA.hello.P2PPort, hsB.hello.P2PPort = sockA.LocalPort(), sockB.LocalPort()

	linkA, err := sockA.DialDirect(ctx, "127.0.0.1:"+itoa(int(sockB.LocalPort())))
	if err != nil {
		t.Fatalf("DialDirect: %v", err)
	}
	var linkB Link
	select {
	case linkB = <-hsB.links:
	case <-time.After(3 * time.Second):
		t.Fatal("inbound direct link not delivered")
	}
	defer linkA.Close(1005, "done")
	defer linkB.Close(1005, "done")

	if !linkA.Peer().Direct || !linkB.Peer().Direct {
		t.Fatalf("expected Direct links: %+v %+v", linkA.Peer(), linkB.Peer())
	}
	if linkB.Peer().P2PPort != sockA.LocalPort() || linkA.Peer().P2PPort != sockB.LocalPort() {
		t.Fatalf("P2PPort advertisement mismatch: %d %d", linkA.Peer().P2PPort, linkB.Peer().P2PPort)
	}
	linkA.SetEstablished()
	linkB.SetEstablished()

	type acceptResult struct {
		st  Stream
		err error
	}
	accCh := make(chan acceptResult, 1)
	go func() {
		in, err := linkB.Accept(ctx)
		if err == nil {
			if string(in.Payload()) != "ping-open" {
				err = io.ErrUnexpectedEOF
			} else {
				err = in.RespondOpen(&wire.OpenAck{Code: wire.CodeOK})
			}
		}
		accCh <- acceptResult{in, err}
	}()
	st, err := linkA.Open(ctx, []byte("ping-open"))
	if err != nil {
		t.Fatalf("open stream on direct link: %v", err)
	}
	ar := <-accCh
	if ar.err != nil {
		t.Fatalf("accept stream on direct link: %v", ar.err)
	}
	in := ar.st
	_, _ = st.Write([]byte("hello-direct"))
	buf := make([]byte, 16)
	n, err := in.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("read on direct stream: %v", err)
	}
	if string(buf[:n]) != "hello-direct" {
		t.Fatalf("direct stream data = %q", buf[:n])
	}
}
