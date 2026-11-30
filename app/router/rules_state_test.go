package router_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"google.golang.org/protobuf/proto"
)

func casTable(target string) *router.Config {
	return &router.Config{
		Rule: []*router.RoutingRule{{
			RuleTag:   "policy",
			TargetTag: &router.RoutingRule_Tag{Tag: target},
			Networks:  []net.Network{net.Network_TCP},
		}},
	}
}

func casRouter(t *testing.T) *router.Router {
	t.Helper()
	r := new(router.Router)
	if err := r.Init(t.Context(), casTable("outbound-a"), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func observed(t *testing.T, r *router.Router) router.RulesState {
	t.Helper()
	s, err := r.GetRulesState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pick(t *testing.T, r *router.Router) string {
	t.Helper()
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("example.invalid"), 80),
	}})
	result, err := r.PickRoute(routingsession.AsRoutingContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	return result.GetOutboundTag()
}

func replace(t *testing.T, r *router.Router, s router.RulesState, tag string) router.RulesState {
	t.Helper()
	n, err := r.ReplaceRulesIfCurrent(t.Context(), s.Instance, s.Revision, casTable(tag))
	if err != nil || n.Instance != s.Instance || n.Revision != s.Revision+1 || len(n.Rules) != 1 || n.Rules[0].GetOutboundTag() != tag {
		t.Fatal("unexpected commit state", n, err)
	}
	return n
}

func TestRulesCASRejectsLateWriteABAAndRestart(t *testing.T) {
	r := casRouter(t)
	initial := observed(t, r)
	raw, err := hex.DecodeString(initial.Instance)
	if err != nil || len(raw) != 16 || initial.Revision != 1 {
		t.Fatal("invalid initial routing epoch", initial, err)
	}

	// The previous request for outbound-b has not reached the router yet. Even
	// an identical outbound-a table must invalidate its captured token.
	s := replace(t, r, initial, "outbound-a")
	if _, err := r.ReplaceRulesIfCurrent(t.Context(), initial.Instance, initial.Revision, casTable("outbound-b")); !errors.Is(err, router.ErrRulesStateChanged) {
		t.Fatal("late write accepted", err)
	}
	s = replace(t, r, s, "outbound-b")
	s = replace(t, r, s, "outbound-a")
	if pick(t, r) != "outbound-a" {
		t.Fatal("wrong effective route after ABA")
	}
	if _, err := r.ReplaceRulesIfCurrent(t.Context(), initial.Instance, initial.Revision, casTable("outbound-b")); !errors.Is(err, router.ErrRulesStateChanged) {
		t.Fatal("old token accepted after ABA", err)
	}
	fresh := casRouter(t)
	if _, err := fresh.ReplaceRulesIfCurrent(t.Context(), initial.Instance, 1, casTable("outbound-b")); !errors.Is(err, router.ErrRulesStateChanged) {
		t.Fatal("old instance accepted at matching revision", err)
	}
	if observed(t, r).Revision != s.Revision || pick(t, fresh) != "outbound-a" {
		t.Fatal("failed CAS changed state")
	}
}

func TestRulesCASCompilesAllPredicatesAndLegacyWritesInvalidateToken(t *testing.T) {
	r := casRouter(t)
	s := observed(t, r)
	malformed := casTable("new")
	malformed.Rule = append(malformed.Rule, &router.RoutingRule{RuleTag: "broken", TargetTag: &router.RoutingRule_Tag{Tag: "end"}})
	if _, err := r.ReplaceRulesIfCurrent(t.Context(), s.Instance, s.Revision, malformed); err == nil {
		t.Fatal("partial table published")
	}
	if observed(t, r).Revision != s.Revision || pick(t, r) != "outbound-a" {
		t.Fatal("compile failure changed the live table")
	}
	// Identical labels with a changed predicate exercise the built rule itself.
	changed := casTable("outbound-a")
	changed.Rule[0].Networks = []net.Network{net.Network_UDP}
	changed.Rule = append(changed.Rule, casTable("new").Rule[0])
	changed.Rule[1].RuleTag = "second"
	n, err := r.ReplaceRulesIfCurrent(t.Context(), s.Instance, s.Revision, changed)
	if err != nil || pick(t, r) != "new" || len(n.Rules) != 2 || n.Rules[1].GetRuleTag() != "second" {
		t.Fatal("new predicates or order missing", err)
	}
	legacy := casTable("legacy")
	legacy.Rule[0].RuleTag = "legacy"
	if err = r.AddRule(serial.ToTypedMessage(legacy), true); err != nil {
		t.Fatal(err)
	}
	if _, err = r.ReplaceRulesIfCurrent(t.Context(), n.Instance, n.Revision, casTable("stale")); !errors.Is(err, router.ErrRulesStateChanged) {
		t.Fatal("legacy append left a valid stale token", err)
	}
	n = observed(t, r)
	if err = r.RemoveRule("legacy"); err != nil {
		t.Fatal(err)
	}
	if _, err = r.ReplaceRulesIfCurrent(t.Context(), n.Instance, n.Revision, casTable("stale")); !errors.Is(err, router.ErrRulesStateChanged) {
		t.Fatal("legacy remove left a valid stale token", err)
	}
}

func TestRulesCASDelayedMatcherAndCompetingWriter(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		name := "first-commits"
		if cancelFirst {
			name = "first-canceled"
		}
		t.Run(name, func(t *testing.T) {
			r := casRouter(t)
			initial := observed(t, r)
			dir := t.TempDir()
			t.Setenv(platform.AssetLocation, dir)
			file := name + "-" + rand.Text() + ".dat"
			bytes, err := proto.Marshal(&geodata.GeoSiteList{
				Entry: []*geodata.GeoSite{{
					Code: "SYNTHETIC",
					Domain: []*geodata.Domain{{
						Type:  geodata.Domain_Full,
						Value: "example.invalid",
					}},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, file)
			if err = os.WriteFile(path, bytes, 0o600); err != nil {
				t.Fatal(err)
			}
			entered, unblock := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(unblock) })
			defer release()
			previous := filesystem.NewFileReader
			// Pause the actual GeoSite asset read while the rule is being built.
			filesystem.NewFileReader = func(p string) (io.ReadCloser, error) {
				if p == path {
					close(entered)
					<-unblock
				}
				return previous(p)
			}
			t.Cleanup(func() { filesystem.NewFileReader = previous })
			a := casTable("outbound-b")
			a.Rule[0].Domain = []*geodata.DomainRule{{
				Value: &geodata.DomainRule_Geosite{
					Geosite: &geodata.GeoSiteRule{File: file, Code: "SYNTHETIC"},
				},
			}}
			old, stop := context.WithCancel(t.Context())
			defer stop()
			resultA := make(chan error, 1)
			go func() {
				_, err := r.ReplaceRulesIfCurrent(old, initial.Instance, initial.Revision, a)
				resultA <- err
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("real builder did not reach asset read")
			}
			if pick(t, r) != "outbound-a" {
				t.Fatal("pending build affected routing before commit")
			}
			resultB := make(chan error, 1)
			go func() {
				_, err := r.ReplaceRulesIfCurrent(t.Context(), initial.Instance, initial.Revision, casTable("outbound-a"))
				resultB <- err
			}()
			if cancelFirst {
				stop()
			}
			release()
			errA, errB := <-resultA, <-resultB
			switch {
			case cancelFirst:
				if !errors.Is(errA, context.Canceled) || errB != nil {
					t.Fatal("canceled builder or waiting writer", errA, errB)
				}
			default:
				if errA != nil || !errors.Is(errB, router.ErrRulesStateChanged) || pick(t, r) != "outbound-b" {
					t.Fatal("writers both committed or compiled domain predicate missing", errA, errB)
				}
				replace(t, r, observed(t, r), "outbound-a")
			}
			if pick(t, r) != "outbound-a" {
				t.Fatal("incorrect final route")
			}
		})
	}
}
