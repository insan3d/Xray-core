package router

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/features/routing"
)

// ErrRulesStateChanged reports a stale router instance or rule revision.
var ErrRulesStateChanged = errors.New("routing instance or revision has changed")

// RulesState holds an ordered rule-label manifest and its commit token.
// Instance identifies this router initialization; Revision starts at 1 and
// advances on successful rule changes and balancer overrides. The manifest
// contains labels, not the full matching predicates.
type RulesState struct {
	Instance string
	Revision uint64
	Rules    []routing.Route
}

func (r *Router) rulesStateLocked() RulesState {
	return RulesState{Instance: r.instance, Revision: r.revision, Rules: r.ListRule()}
}

// GetRulesState returns a consistent manifest and token for a conditional write.
func (r *Router) GetRulesState(ctx context.Context) (RulesState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return RulesState{}, err
	}
	return r.rulesStateLocked(), nil
}

// ReplaceRulesIfCurrent compiles and commits a complete rule table only while
// instance and revision match the live token. It checks cancellation after
// compilation and before publication. The returned state belongs to this commit.
// The router retains its domain resolution mode and existing streams retain
// their chosen routes; script routing is unsupported by this operation.
//
// Identical replacements also advance the revision. After an ambiguous write,
// callers must successfully replace the desired table at the current token to
// fence an older request, even if readback already shows the desired labels.
func (r *Router) ReplaceRulesIfCurrent(ctx context.Context, instance string, revision uint64, c *Config) (RulesState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return RulesState{}, err
	}
	if instance == "" || revision == 0 || r.instance != instance || r.revision != revision {
		return RulesState{}, ErrRulesStateChanged
	}
	if c == nil || c.Script != "" || r.script != nil || (c.DomainStrategy != Config_AsIs && c.DomainStrategy != r.domainStrategy) {
		return RulesState{}, errors.New("rule replacement requires a table for the current routing mode")
	}
	if err := r.reloadRulesLocked(ctx, c, false); err != nil {
		return RulesState{}, err
	}
	return r.rulesStateLocked(), nil
}
