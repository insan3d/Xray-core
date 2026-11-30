package command_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/router/command"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func rulesClient(t *testing.T, r *router.Router) *grpc.ClientConn {
	t.Helper()
	l := bufconn.Listen(1 << 20)
	s := grpc.NewServer()
	command.RegisterRoutingServiceServer(s, command.NewRoutingServer(r, nil))
	go s.Serve(l)
	t.Cleanup(func() {
		s.Stop()
		l.Close()
	})
	conn, err := grpc.NewClient("passthrough:///routing",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return l.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestRulesStateRPC(t *testing.T) {
	r := new(router.Router)
	if err := r.Init(t.Context(), &router.Config{}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	conn := rulesClient(t, r)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	client := command.NewRoutingServiceClient(conn)
	first, err := client.GetRulesState(ctx, &command.GetRulesStateRequest{})
	if err != nil || first.GetInstance() == "" || first.GetRevision() != 1 || len(first.GetRules()) != 0 {
		t.Fatalf("initial routing state: %v, %v", first, err)
	}
	request := &command.ReplaceRulesIfCurrentRequest{
		ExpectedInstance: first.Instance,
		ExpectedRevision: first.Revision,
		Config:           &router.Config{},
	}
	ack, err := client.ReplaceRulesIfCurrent(ctx, request)
	if err != nil || ack.GetInstance() != first.Instance || ack.GetRevision() != 2 {
		t.Fatalf("incorrect commit ack: %v, %v", ack, err)
	}
	if _, err := client.ReplaceRulesIfCurrent(ctx, request); status.Code(err) != codes.Aborted {
		t.Fatalf("expected explicit stale conflict, got %v", err)
	}
}
