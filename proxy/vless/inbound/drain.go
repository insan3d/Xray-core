package inbound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"strings"

	activity "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless"
)

type credential struct {
	email  string
	digest [sha256.Size]byte
}

func credentialOf(user *protocol.MemoryUser) credential {
	id := user.Account.(*vless.MemoryAccount).ID.String()
	return credential{strings.ToLower(user.Email), sha256.Sum256([]byte(id))}
}

type credentialRecord struct {
	wire    [sha256.Size]byte
	retired bool
}

func userWire(u *protocol.MemoryUser) [sha256.Size]byte {
	return vless.WireFingerprint(u.Account.(*vless.MemoryAccount).ID.UUID())
}

func (h *Handler) remember(key credential, record credentialRecord) {
	if h.history == nil {
		h.history = make(map[credential]credentialRecord)
	}
	h.history[key] = record
}

type activeFlow struct {
	abort    func()
	done     chan struct{}
	stopping bool
	user     *protocol.MemoryUser
}

func (h *Handler) admit(ctx context.Context, u *protocol.MemoryUser, conn net.Conn) (context.Context, func(), error) {
	h.usersMu.Lock()
	defer h.usersMu.Unlock()
	if h.validator.Get(u.Account.(*vless.MemoryAccount).ID.UUID()) != u {
		return nil, nil, errors.New("credential removed during handshake")
	}
	if u.Email == "" {
		return ctx, func() {}, nil
	}
	key := credentialOf(u)
	bucket := h.active[key]
	if bucket == nil {
		bucket = make(map[*activeFlow]struct{})
		if h.active == nil {
			h.active = make(map[credential]map[*activeFlow]struct{})
		}
		h.active[key] = bucket
	}
	ctx, cancel := context.WithCancel(ctx)
	revoked, revoke := context.WithCancel(context.Background())
	f := &activeFlow{done: make(chan struct{}), user: u}
	handlersDone := make(chan struct{})
	// Both the final worker and the aborting goroutine can finish last.
	// Keep the flow discoverable by retries until both have finished.
	removeLocked := func() {
		delete(bucket, f)
		if len(bucket) == 0 {
			delete(h.active, key)
		}
		close(f.done)
	}
	f.abort = func() {
		revoke()
		cancel()
		conn.Close()
		<-handlersDone
		mux.ForgetUserXUDP(u)
		h.usersMu.Lock()
		removeLocked()
		h.usersMu.Unlock()
	}
	bucket[f] = struct{}{}
	ctx, a := activity.WithActivity(ctx, revoked, func() {
		cancel()
		revoke()
		h.usersMu.Lock()
		close(handlersDone)
		if !f.stopping {
			removeLocked()
		}
		h.usersMu.Unlock()
	})
	return ctx, a.Release, nil
}

// RemoveUserAndDrain fences new logical sessions, interrupts the old credential's
// active streams and waits for their handlers and descendant workers.
func (h *Handler) RemoveUserAndDrain(ctx context.Context, email, fingerprint, wireFingerprint string) error {
	if email == "" {
		return errors.New("empty credential email")
	}
	full, err := parseDigest(fingerprint)
	if err != nil {
		return err
	}
	wire, err := parseDigest(wireFingerprint)
	if err != nil {
		return err
	}
	flows, err := h.startDrain(credential{strings.ToLower(email), full}, wire)
	if err != nil {
		return err
	}
	for _, f := range flows {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-f.done:
		}
	}
	return nil
}

func parseDigest(s string) ([sha256.Size]byte, error) {
	var d [sha256.Size]byte
	if len(s) == 2*len(d) && strings.ToLower(s) == s {
		if _, err := hex.Decode(d[:], []byte(s)); err == nil {
			return d, nil
		}
	}
	return d, errors.New("expected lowercase SHA256 digest")
}

func (h *Handler) startDrain(key credential, wire [sha256.Size]byte) ([]*activeFlow, error) {
	h.usersMu.Lock()
	defer h.usersMu.Unlock()
	if old, ok := h.history[key]; ok && old.wire != wire {
		return nil, errors.New("wire fingerprint mismatch")
	}
	index, ok := h.validator.(interface {
		FindWireFingerprint([sha256.Size]byte) *protocol.MemoryUser
	})
	if !ok {
		return nil, errors.New("validator does not support credential drain")
	}
	if u := index.FindWireFingerprint(wire); u != nil && credentialOf(u) != key {
		return nil, errors.New("wire identity belongs to another admitted credential")
	}
	for activeKey, bucket := range h.active {
		for f := range bucket {
			if activeKey != key && userWire(f.user) == wire {
				return nil, errors.New("wire identity belongs to another active credential")
			}
			if activeKey == key {
				if userWire(f.user) != wire {
					return nil, errors.New("wire fingerprint mismatch")
				}
				if f.user.Account.(*vless.MemoryAccount).Reverse != nil {
					return nil, errors.New("reverse credential drain is unsupported")
				}
			}
		}
	}
	if u := h.validator.GetByEmail(key.email); u != nil && credentialOf(u) == key {
		if userWire(u) != wire {
			return nil, errors.New("wire fingerprint mismatch")
		}
		if u.Account.(*vless.MemoryAccount).Reverse != nil {
			return nil, errors.New("reverse credential drain is unsupported")
		}
		if err := h.validator.Del(key.email); err != nil {
			return nil, err
		}
	}
	// Late AddUser requests must not restore an absent key or any wire-equivalent alias.
	h.remember(key, credentialRecord{wire: wire, retired: true})
	if h.retiredWire == nil {
		h.retiredWire = make(map[[sha256.Size]byte]struct{})
	}
	h.retiredWire[wire] = struct{}{}
	flows := make([]*activeFlow, 0, len(h.active[key]))
	for f := range h.active[key] {
		if !f.stopping {
			f.stopping = true
			go f.abort()
		}
		flows = append(flows, f)
	}
	return flows, nil
}
