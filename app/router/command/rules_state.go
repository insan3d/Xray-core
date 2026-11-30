package command

import (
	"context"
	"errors"

	"github.com/xtls/xray-core/app/router"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type versionedRouter interface {
	GetRulesState(context.Context) (router.RulesState, error)
	ReplaceRulesIfCurrent(context.Context, string, uint64, *router.Config) (router.RulesState, error)
}

func rulesStateResponse(s router.RulesState, err error) (*RulesStateResponse, error) {
	if errors.Is(err, router.ErrRulesStateChanged) {
		return nil, status.Error(codes.Aborted, err.Error())
	}
	if err != nil {
		return nil, err
	}
	response := &RulesStateResponse{Instance: s.Instance, Revision: s.Revision, Rules: make([]*ListRuleItem, 0, len(s.Rules))}
	for _, r := range s.Rules {
		response.Rules = append(response.Rules, &ListRuleItem{RuleTag: r.GetRuleTag(), Tag: r.GetOutboundTag()})
	}
	return response, nil
}

func (s *routingServer) GetRulesState(ctx context.Context, _ *GetRulesStateRequest) (*RulesStateResponse, error) {
	r, ok := s.router.(versionedRouter)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "router does not support versioned rules")
	}
	return rulesStateResponse(r.GetRulesState(ctx))
}

func (s *routingServer) ReplaceRulesIfCurrent(ctx context.Context, q *ReplaceRulesIfCurrentRequest) (*RulesStateResponse, error) {
	r, ok := s.router.(versionedRouter)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "router does not support versioned rules")
	}
	return rulesStateResponse(r.ReplaceRulesIfCurrent(ctx, q.GetExpectedInstance(), q.GetExpectedRevision(), q.GetConfig()))
}
