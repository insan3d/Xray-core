package command

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/serial"
)

func TestDrainOperationHasDistinctWireIdentity(t *testing.T) {
	old := serial.ToTypedMessage(&RemoveUserOperation{Email: "user"})
	operation := serial.ToTypedMessage(&RemoveUserAndDrainOperation{Email: "user", Fingerprint: "expected", WireFingerprint: "wire"})
	if operation.Type == old.Type {
		t.Fatal("old servers would decode drain as a plain remove")
	}
	decoded, err := operation.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	v, ok := decoded.(*RemoveUserAndDrainOperation)
	if !ok || v.Email != "user" || v.Fingerprint != "expected" || v.WireFingerprint != "wire" {
		t.Fatal("operation did not preserve complete selector")
	}
	server := new(handlerServer)
	_, err = server.AlterInbound(context.Background(), &AlterInboundRequest{Operation: &serial.TypedMessage{Type: operation.Type + ".missing", Value: operation.Value}})
	if err == nil {
		t.Fatal("unknown operation returned a success acknowledgment")
	}
}
