package api

import (
	"encoding/json"
	"os"

	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/main/commands/base"
)

var cmdDrainInboundUser = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} api drainuser [-server=127.0.0.1:8080] [-timeout=3] -tag=tag -email=email -fingerprint=sha256 -wire-fingerprint=sha256",
	Short:       "Remove a VLESS credential and wait for its active flows to finish",
	Run:         executeDrainUser,
}

func executeDrainUser(cmd *base.Command, args []string) {
	setSharedFlags(cmd)
	tag := cmd.Flag.String("tag", "", "inbound tag")
	op := new(command.RemoveUserAndDrainOperation)
	cmd.Flag.StringVar(&op.Email, "email", "", "user email")
	cmd.Flag.StringVar(&op.Fingerprint, "fingerprint", "", "lowercase SHA256 of canonical UUID")
	cmd.Flag.StringVar(&op.WireFingerprint, "wire-fingerprint", "", "lowercase SHA256 of canonical route-normalized UUID")
	if err := cmd.Flag.Parse(args); err != nil || cmd.Flag.NArg() != 0 || *tag == "" || op.Email == "" || op.Fingerprint == "" || op.WireFingerprint == "" {
		base.Fatalf("expected -tag, -email, -fingerprint and -wire-fingerprint")
	}
	conn, ctx, close := dialAPIServer()
	defer close()
	_, err := command.NewHandlerServiceClient(conn).AlterInbound(ctx, &command.AlterInboundRequest{Tag: *tag, Operation: serial.ToTypedMessage(op)})
	if err != nil {
		base.Fatalf("drain failed: %s", err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(struct {
		Drained         bool   `json:"drained"`
		Email           string `json:"email"`
		Fingerprint     string `json:"fingerprint"`
		WireFingerprint string `json:"wire_fingerprint"`
	}{true, op.Email, op.Fingerprint, op.WireFingerprint}); err != nil {
		base.Fatalf("writing acknowledgment: %s", err)
	}
}
