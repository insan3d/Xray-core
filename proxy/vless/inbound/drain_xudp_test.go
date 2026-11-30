package inbound

import (
	"bytes"
	"context"
	"fmt"
	"io"
	stdnet "net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/transport"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/udp"
)

type udpFlow struct {
	conn   stdnet.Conn
	writer *mux.Writer
	dest   net.Destination
	done   <-chan struct{}
	first  bool
}

// All flows deliberately use the same XUDP global ID and destination. The
// server's observed UDP source port identifies the actual outbound association.
func (f *udpFlow) exchange(t *testing.T, sock *stdnet.UDPConn, value byte) int {
	t.Helper()
	payload := buf.FromBytes([]byte{value})
	payload.UDP = &f.dest
	if err := f.writer.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	var wire [8]byte
	sock.SetDeadline(time.Now().Add(4 * time.Second))
	n, peer, err := sock.ReadFromUDP(wire[:])
	if err != nil || n != 1 || wire[0] != value {
		t.Fatal("UDP request", err)
	}
	if _, err = sock.WriteToUDP(wire[:n], peer); err != nil {
		t.Fatal(err)
	}
	if f.first {
		var header [2]byte
		if _, err := io.ReadFull(f.conn, header[:]); err != nil || header != [2]byte{} {
			t.Fatal("VLESS response header", err)
		}
		f.first = false
	}
	var frame mux.FrameMetadata
	if err := frame.Unmarshal(f.conn, false); err != nil {
		t.Fatal(err)
	}
	packet, err := mux.NewPacketReader(f.conn, &f.dest).ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(packet)
	if packet.Len() != 1 || packet[0].Byte(0) != value {
		t.Fatal("unexpected UDP response")
	}
	return peer.Port
}

func TestDrainDetachedXUDPAndKeepUnrelatedAssociation(t *testing.T) {
	v, err := core.New(&core.Config{
		App:      []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{}), serial.ToTypedMessage(&dispatcher.Config{})},
		Outbound: []*core.OutboundHandlerConfig{{ProxySettings: serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}}})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	server := mux.NewServer(context.WithValue(t.Context(), core.XrayKey(1), v))
	sock, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	dest := net.UDPDestination(net.LocalHostIP, net.Port(sock.LocalAddr().(*stdnet.UDPAddr).Port))
	h := &Handler{validator: &vless.MemoryValidator{}, policyManager: &policy.Instance{}}
	old, fp := addTestUser(t, h, "Old")
	other, _ := addTestUser(t, h, "Other")
	open := func(user *protocol.MemoryUser) *udpFlow {
		t.Helper()
		c, s := stdnet.Pipe()
		t.Cleanup(func() { c.Close(); s.Close() })
		c.SetDeadline(time.Now().Add(8 * time.Second))
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer s.Close()
			ctx := session.ContextWithInbound(t.Context(), &session.Inbound{})
			h.Process(ctx, net.Network_TCP, s, server)
		}()
		if err := encoding.EncodeRequestHeader(c, &protocol.RequestHeader{Command: protocol.RequestCommandMux, User: user}, &encoding.Addons{}); err != nil {
			t.Fatal(err)
		}
		writer := mux.NewWriter(1, dest, buf.NewWriter(c), protocol.TransferTypePacket, [8]byte{17, 42}, nil)
		return &udpFlow{c, writer, dest, done, true}
	}
	oldFlow := open(old)
	oldPort := oldFlow.exchange(t, sock, 10)
	otherFlow := open(other)
	otherPort := otherFlow.exchange(t, sock, 11)
	if oldPort == otherPort {
		t.Fatal("different authenticated users shared the same XUDP association")
	}
	oldFlow.conn.Close()
	waitSignal(t, oldFlow.done)
	resumed := open(old)
	if resumed.exchange(t, sock, 12) != oldPort {
		t.Fatal("live credential lost its detached XUDP association")
	}
	resumed.conn.Close()
	waitSignal(t, resumed.done)
	deadline, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	oldAddr := &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1), Port: oldPort}
	if probe, err := stdnet.ListenUDP("udp4", oldAddr); err == nil {
		probe.Close()
		t.Fatal("old UDP association disappeared before drain")
	}
	if err := h.RemoveUserAndDrain(deadline, old.Email, fp, testWireFP(old)); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := stdnet.ListenUDP("udp4", oldAddr)
	if err != nil {
		t.Fatal("old UDP socket was still bound after drain", err)
	}
	defer reclaimed.Close()
	if otherFlow.exchange(t, sock, 13) != otherPort {
		t.Fatal("unrelated association changed during drain")
	}
	replacement, _ := addTestUser(t, h, "old")
	next := open(replacement)
	next.exchange(t, sock, 14)
	if err := h.RemoveUserAndDrain(deadline, old.Email, fp, testWireFP(old)); err != nil {
		t.Fatal(err)
	}
	next.exchange(t, sock, 15)
	// Close both authenticated associations and their detached UDP children.
	for _, u := range []*protocol.MemoryUser{replacement, other} {
		if err := h.RemoveUserAndDrain(deadline, u.Email, fmt.Sprintf("%x", credentialOf(u).digest), testWireFP(u)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDrainDirectUDPAndMuxTCP(t *testing.T) {
	v, err := core.New(&core.Config{
		App:      []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{}), serial.ToTypedMessage(&dispatcher.Config{})},
		Outbound: []*core.OutboundHandlerConfig{{ProxySettings: serial.ToTypedMessage(&freedom.Config{FinalRules: []*freedom.FinalRuleConfig{{Action: freedom.RuleAction_Allow}}})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Start(); err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	server := mux.NewServer(context.WithValue(t.Context(), core.XrayKey(1), v))
	udp, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	h := &Handler{validator: &vless.MemoryValidator{}, policyManager: &policy.Instance{}}
	target, full := addTestUser(t, h, "target")
	open := func(command protocol.RequestCommand, port int) stdnet.Conn {
		c, s := stdnet.Pipe()
		t.Cleanup(func() { c.Close(); s.Close() })
		c.SetDeadline(time.Now().Add(4 * time.Second))
		go func() {
			defer s.Close()
			h.Process(session.ContextWithInbound(t.Context(), &session.Inbound{}), net.Network_TCP, s, server)
		}()
		if err := encoding.EncodeRequestHeader(c, &protocol.RequestHeader{User: target, Command: command, Address: net.LocalHostIP, Port: net.Port(port)}, &encoding.Addons{}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	direct := open(protocol.RequestCommandUDP, udp.LocalAddr().(*stdnet.UDPAddr).Port)
	if _, err = direct.Write([]byte{0, 1, 19}); err != nil {
		t.Fatal(err)
	}
	udp.SetDeadline(time.Now().Add(4 * time.Second))
	var b [8]byte
	n, peer, err := udp.ReadFromUDP(b[:])
	if err != nil || n != 1 || b[0] != 19 {
		t.Fatal("direct UDP request", err)
	}
	if _, err = udp.WriteToUDP(b[:n], peer); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(direct, b[:5]); err != nil || !bytes.Equal(b[:5], []byte{0, 0, 0, 1, 19}) {
		t.Fatal("direct UDP response", err)
	}
	multiplex := open(protocol.RequestCommandMux, 0)
	writer := mux.NewWriter(3, net.TCPDestination(net.LocalHostIP, net.Port(tcp.Addr().(*stdnet.TCPAddr).Port)), buf.NewWriter(multiplex), protocol.TransferTypeStream, [8]byte{}, nil)
	if err = writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte{37})}); err != nil {
		t.Fatal(err)
	}
	tcp.(*stdnet.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
	accepted, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	accepted.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err = io.ReadFull(accepted, b[:1]); err != nil || b[0] != 37 {
		t.Fatal("mux TCP request", err)
	}
	if _, err = accepted.Write(b[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(multiplex, b[:2]); err != nil {
		t.Fatal(err)
	}
	var meta mux.FrameMetadata
	if err = meta.Unmarshal(multiplex, false); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(multiplex, b[:3]); err != nil || !bytes.Equal(b[:3], []byte{0, 1, 37}) {
		t.Fatal("mux TCP response", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err = h.RemoveUserAndDrain(ctx, target.Email, full, testWireFP(target)); err != nil {
		t.Fatal(err)
	}
	if _, err = accepted.Read(b[:]); err != io.EOF {
		t.Fatal("mux outbound survived acknowledgment", err)
	}
	reclaimed, err := stdnet.ListenUDP("udp4", peer)
	if err != nil {
		t.Fatal("direct UDP socket remained bound after acknowledgment", err)
	}
	reclaimed.Close()
}

type initializingXUDP struct {
	routing.Dispatcher
	entered chan struct{}
	release chan struct{}
}

func (d initializingXUDP) Dispatch(ctx context.Context, _ net.Destination) (*transport.Link, error) {
	close(d.entered)
	<-d.release
	return nil, ctx.Err()
}

func (d initializingXUDP) DispatchLink(ctx context.Context, _ net.Destination, l *transport.Link) error {
	worker, err := mux.NewServerWorker(ctx, d, l)
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
	case <-worker.WaitClosed():
	}
	return nil
}

func TestDrainWaitsForInitializingXUDP(t *testing.T) {
	h := &Handler{validator: &vless.MemoryValidator{}, policyManager: &policy.Instance{}}
	target, full := addTestUser(t, h, "initializing")
	d := initializingXUDP{entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(d.release) })
	defer release()
	c, s := stdnet.Pipe()
	defer c.Close()
	defer s.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	go func() { h.Process(session.ContextWithInbound(t.Context(), &session.Inbound{}), net.Network_TCP, s, d) }()
	if err := encoding.EncodeRequestHeader(c, &protocol.RequestHeader{Command: protocol.RequestCommandMux, User: target}, &encoding.Addons{}); err != nil {
		t.Fatal(err)
	}
	dest := net.UDPDestination(net.LocalHostIP, 1234)
	w := mux.NewWriter(7, dest, buf.NewWriter(c), protocol.TransferTypePacket, [8]byte{7}, nil)
	b := buf.FromBytes([]byte{1})
	b.UDP = &dest
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	waitSignal(t, d.entered)
	short, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if err := h.RemoveUserAndDrain(short, target.Email, full, testWireFP(target)); err != context.DeadlineExceeded {
		t.Fatal("drain acknowledged an initializing XUDP child", err)
	}
	release()
	long, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := h.RemoveUserAndDrain(long, target.Email, full, testWireFP(target)); err != nil {
		t.Fatal(err)
	}
}
