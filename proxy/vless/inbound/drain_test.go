package inbound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	stdnet "net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/transport"
)

type drainer interface {
	RemoveUserAndDrain(context.Context, string, string, string) error
}

func testWireFP(u *protocol.MemoryUser) string {
	id := u.Account.(*vless.MemoryAccount).ID.UUID()
	id[6], id[7] = 0, 0
	return fmt.Sprintf("%x", sha256.Sum256([]byte(id.String())))
}

func addTestUser(t *testing.T, h *Handler, email string) (*protocol.MemoryUser, string) {
	t.Helper()
	id := uuid.New()
	user := &protocol.MemoryUser{Email: email, Account: &vless.MemoryAccount{ID: protocol.NewID(id)}}
	if err := h.AddUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	return user, fmt.Sprintf("%x", sha256.Sum256([]byte(id.String())))
}

type echoDispatch struct {
	routing.Dispatcher
	entered chan struct{}
	exited  chan struct{}
	release chan struct{}
}

func (d echoDispatch) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	close(d.entered)
	defer close(d.exited)
	err := buf.Copy(link.Reader, link.Writer)
	if d.release != nil {
		<-d.release
	}
	return err
}

func startTestFlow(t *testing.T, h *Handler, user *protocol.MemoryUser, gate chan struct{}) (stdnet.Conn, echoDispatch, <-chan error) {
	t.Helper()
	client, server := stdnet.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	client.SetDeadline(time.Now().Add(5 * time.Second))
	d := echoDispatch{entered: make(chan struct{}), exited: make(chan struct{}), release: gate}
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		ctx := session.ContextWithInbound(t.Context(), &session.Inbound{})
		done <- h.Process(ctx, net.Network_TCP, server, d)
	}()
	err := encoding.EncodeRequestHeader(client, &protocol.RequestHeader{
		User: user, Command: protocol.RequestCommandTCP, Address: net.LocalHostIP, Port: 1234,
	}, &encoding.Addons{})
	if err != nil {
		t.Fatal(err)
	}
	return client, d, done
}

func waitSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Fatal("flow did not reach expected state")
	}
}

func nonce(t *testing.T, c stdnet.Conn, testByte byte, first bool) {
	t.Helper()
	if _, err := c.Write([]byte{testByte}); err != nil {
		t.Fatal(err)
	}
	if first {
		var header [2]byte
		if _, err := io.ReadFull(c, header[:]); err != nil || header != [2]byte{} {
			t.Fatal("invalid response header", err)
		}
	}
	var data [1]byte
	if _, err := io.ReadFull(c, data[:]); err != nil || data[0] != testByte {
		t.Fatal("echo failed", err)
	}
}

func TestDrainWaitsForTargetAndKeepsReplacementAndOtherFlow(t *testing.T) {
	h := &Handler{validator: &vless.MemoryValidator{}, policyManager: &policy.Instance{}}
	operation, ok := any(h).(drainer)
	if !ok {
		t.Fatal("VLESS handler does not implement credential drain")
	}
	old, fingerprint := addTestUser(t, h, "Target")
	other, _ := addTestUser(t, h, "Other")
	gate := make(chan struct{})
	openGate := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(openGate)
	oldClient, oldDispatch, _ := startTestFlow(t, h, old, gate)
	otherClient, otherDispatch, _ := startTestFlow(t, h, other, nil)
	waitSignal(t, oldDispatch.entered)
	waitSignal(t, otherDispatch.entered)
	nonce(t, oldClient, 1, true)
	nonce(t, otherClient, 2, true)
	if err := h.RemoveUser(t.Context(), "Target"); err != nil {
		t.Fatal(err)
	}
	nonce(t, oldClient, 3, false)
	replacement, _ := addTestUser(t, h, "TARGET")
	newClient, newDispatch, _ := startTestFlow(t, h, replacement, nil)
	waitSignal(t, newDispatch.entered)
	nonce(t, newClient, 4, true)
	timed, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := operation.RemoveUserAndDrain(timed, "target", fingerprint, testWireFP(old)); err != context.DeadlineExceeded {
		t.Fatalf("drain before handler exit returned %v", err)
	}
	if _, err := oldClient.Write([]byte{5}); err == nil {
		t.Fatal("old flow survived drain")
	}
	openGate()
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	for range 2 {
		if err := operation.RemoveUserAndDrain(ctx, "target", fingerprint, testWireFP(old)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-oldDispatch.exited:
	default:
		t.Fatal("drain acknowledged before dispatch returned")
	}
	nonce(t, newClient, 6, false)
	nonce(t, otherClient, 7, false)
	_, _, refused := startTestFlow(t, h, old, nil)
	if err := <-refused; err == nil {
		t.Fatal("revoked UUID admitted")
	}
}

func TestDrainFencesAuthenticatedBeforeRegistration(t *testing.T) {
	v := &observedValidator{seen: make(chan struct{})}
	h := &Handler{validator: v, policyManager: &policy.Instance{}}
	operation, ok := any(h).(drainer)
	if !ok {
		t.Fatal("VLESS handler does not implement credential drain")
	}
	user, fingerprint := addTestUser(t, h, "same")
	client, server := stdnet.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetDeadline(time.Now().Add(4 * time.Second))
	d := echoDispatch{entered: make(chan struct{}), exited: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- h.Process(session.ContextWithInbound(t.Context(), &session.Inbound{}), net.Network_TCP, server, d)
	}()
	var hdr bytes.Buffer
	err := encoding.EncodeRequestHeader(&hdr, &protocol.RequestHeader{User: user, Command: protocol.RequestCommandTCP, Address: net.LocalHostIP, Port: 1234}, &encoding.Addons{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write(hdr.Next(17)); err != nil {
		t.Fatal(err)
	}
	waitSignal(t, v.seen)
	if err := operation.RemoveUserAndDrain(t.Context(), "same", fingerprint, testWireFP(user)); err != nil {
		t.Fatal(err)
	}
	addTestUser(t, h, "same")
	if _, err = client.Write(hdr.Bytes()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("old authenticated pointer admitted")
		}
	case <-d.entered:
		t.Fatal("old authenticated pointer dispatched after revocation")
	case <-time.After(3 * time.Second):
		t.Fatal("stale handshake did not finish")
	}
}

type observedValidator struct {
	vless.MemoryValidator
	seen chan struct{}
	once sync.Once
}

func (v *observedValidator) Get(id uuid.UUID) *protocol.MemoryUser {
	u := v.MemoryValidator.Get(id)
	v.once.Do(func() { close(v.seen) })
	return u
}

func TestDrainPermanentlyRejectsDelayedAddEvenWhenInitiallyAbsent(t *testing.T) {
	h := &Handler{validator: &vless.MemoryValidator{}}
	old, fp := addTestUser(t, h, "Retired")
	if err := h.RemoveUser(t.Context(), old.Email); err != nil {
		t.Fatal(err)
	}
	if err := h.RemoveUserAndDrain(t.Context(), "retired", fp, testWireFP(old)); err != nil {
		t.Fatal(err)
	}
	if err := h.AddUser(t.Context(), old); err == nil {
		t.Fatal("late AddUser resurrected a retired credential")
	}
	newer, _ := addTestUser(t, h, "retired")
	if err := h.RemoveUserAndDrain(t.Context(), old.Email, fp, testWireFP(old)); err != nil {
		t.Fatal(err)
	}
	if h.GetUser(t.Context(), "retired") != newer {
		t.Fatal("stale retry removed replacement")
	}
}

func TestDrainRejectsInvalidFingerprintWithoutChangingAdmission(t *testing.T) {
	h := &Handler{validator: &vless.MemoryValidator{}}
	user, fp := addTestUser(t, h, "Target")
	for _, invalid := range []string{"", fp + "00", strings.ToUpper(fp), strings.Repeat("z", 64)} {
		if err := h.RemoveUserAndDrain(t.Context(), "Target", invalid, testWireFP(user)); err == nil {
			t.Fatal("invalid selector acknowledged")
		}
	}
	if h.GetUser(t.Context(), user.Email) != user {
		t.Fatal("malformed selector removed current user")
	}
}

type earlyReturningDispatch struct {
	routing.Dispatcher
	copierStarted chan struct{}
	release       chan struct{}
}

func (d earlyReturningDispatch) DispatchLink(ctx context.Context, _ net.Destination, _ *transport.Link) error {
	return task.Run(ctx, func() error {
		close(d.copierStarted)
		<-d.release
		return nil
	}, func() error { return io.ErrClosedPipe })
}

func TestDrainJoinsCopyAfterParentHandlerReturned(t *testing.T) {
	h := &Handler{validator: &vless.MemoryValidator{}, policyManager: &policy.Instance{}}
	u, fp := addTestUser(t, h, "previous")
	c, s := stdnet.Pipe()
	defer c.Close()
	defer s.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	d := earlyReturningDispatch{copierStarted: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(d.release) })
	defer release()
	parentDone := make(chan struct{})
	go func() {
		defer close(parentDone)
		h.Process(session.ContextWithInbound(t.Context(), &session.Inbound{}), net.Network_TCP, s, d)
	}()
	if err := encoding.EncodeRequestHeader(c, &protocol.RequestHeader{User: u, Command: protocol.RequestCommandTCP, Address: net.LocalHostIP, Port: 1}, &encoding.Addons{}); err != nil {
		t.Fatal(err)
	}
	waitSignal(t, d.copierStarted)
	waitSignal(t, parentDone)
	timed, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if err := h.RemoveUserAndDrain(timed, u.Email, fp, testWireFP(u)); err != context.DeadlineExceeded {
		t.Fatal("drain acknowledged an active copy worker", err)
	}
	release()
	if err := h.RemoveUserAndDrain(t.Context(), u.Email, fp, testWireFP(u)); err != nil {
		t.Fatal(err)
	}
}

func TestDrainReverseCredentialIsExplicitlyUnsupported(t *testing.T) {
	h := &Handler{validator: &vless.MemoryValidator{}}
	u, fp := addTestUser(t, h, "reverse")
	u.Account.(*vless.MemoryAccount).Reverse = &vless.Reverse{Tag: "reverse-out"}
	if err := h.RemoveUserAndDrain(t.Context(), u.Email, fp, testWireFP(u)); err == nil {
		t.Fatal("reverse drain falsely acknowledged")
	}
	if h.GetUser(t.Context(), u.Email) != u {
		t.Fatal("unsupported operation changed reverse user")
	}
}

func TestDrainUnknownWireAliasFailsClosedAndDelayedAliasCannotRevive(t *testing.T) {
	h := &Handler{validator: &vless.MemoryValidator{}}
	current, full := addTestUser(t, h, "current")
	wire := testWireFP(current)
	id := current.Account.(*vless.MemoryAccount).ID.UUID()
	id[6] ^= 0x40
	alias := &protocol.MemoryUser{Email: "renamed", Account: &vless.MemoryAccount{ID: protocol.NewID(id)}}
	aliasFP := fmt.Sprintf("%x", sha256.Sum256([]byte(id.String())))
	if err := h.RemoveUserAndDrain(t.Context(), alias.Email, aliasFP, wire); err == nil {
		t.Fatal("acknowledged unknown alias whose wire identity remains admitted")
	}
	if err := h.RemoveUserAndDrain(t.Context(), current.Email, full, strings.Repeat("0", 64)); err == nil {
		t.Fatal("accepted mismatched wire selector")
	}
	if h.GetUser(t.Context(), current.Email) != current {
		t.Fatal("ambiguous request altered current credential")
	}
	if err := h.RemoveUserAndDrain(t.Context(), current.Email, full, wire); err != nil {
		t.Fatal(err)
	}
	if err := h.AddUser(t.Context(), alias); err == nil {
		t.Fatal("wire-equivalent alias revived retired UUID")
	}
	if err := h.RemoveUserAndDrain(t.Context(), current.Email, full, strings.Repeat("1", 64)); err == nil {
		t.Fatal("retry accepted conflicting wire selector")
	}
}
