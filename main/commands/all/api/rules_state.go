package api

import (
	"encoding/json"
	"os"

	"github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/main/commands/base"
)

var cmdRulesState = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} api rulesstate [-server=ADDRESS] [-timeout=N]",
	Short:       "Read the routing table revision and ordered rule manifest",
	Long: `
Read the router instance, revision and ordered rule labels as JSON. The instance
is a new random token for each router initialization. The revision starts at 1
and advances after successful rule mutations and balancer overrides. Labels do
not describe the full matching predicates.

Use the returned instance and revision with api casrules.
`,
	Run: executeRulesState,
}

var cmdCASRules = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} api casrules [-server=ADDRESS] [-timeout=N] -instance=TOKEN -revision=N -file=PATH",
	Short:       "Replace routing rules if the observed revision is still current",
	Long: `
Replace the rule table from routing in a local Xray JSON configuration, using
-instance and -revision from api rulesstate. A stale token is rejected. Rules
and balancers are compiled before publication, using the current router's domain
resolution mode. Script routing is unsupported. Established streams retain their
chosen routes. Success prints the committed state in the same JSON format as
api rulesstate.

Every successful replacement advances the revision, including an identical
replacement. After an ambiguous result, read the current token and successfully
replace the desired table again to fence an older request; matching labels in
readback alone do not fence it. All concurrent writers should use this command.
`,
	Run: executeCASRules,
}

func executeRulesState(cmd *base.Command, args []string) {
	setSharedFlags(cmd)
	if err := cmd.Flag.Parse(args); err != nil || cmd.Flag.NArg() != 0 {
		base.Fatalf("unexpected rulesstate arguments")
	}
	conn, ctx, close := dialAPIServer()
	defer close()
	writeRulesState(command.NewRoutingServiceClient(conn).GetRulesState(ctx, &command.GetRulesStateRequest{}))
}

func executeCASRules(cmd *base.Command, args []string) {
	setSharedFlags(cmd)
	instance := cmd.Flag.String("instance", "", "observed router instance")
	revision := cmd.Flag.Uint64("revision", 0, "observed rules revision")
	file := cmd.Flag.String("file", "", "local Xray JSON configuration with routing rules")
	if err := cmd.Flag.Parse(args); err != nil || cmd.Flag.NArg() != 0 || *instance == "" || *revision == 0 || *file == "" {
		base.Fatalf("expected -instance, -revision and -file")
	}
	f, err := os.Open(*file)
	if err != nil {
		base.Fatalf("opening rules file: %s", err)
	}
	defer f.Close()
	c, err := serial.DecodeJSONConfig(f)
	if err != nil {
		base.Fatalf("decoding rules file: %s", err)
	}
	if c.RouterConfig == nil {
		base.Fatalf("missing routing configuration")
	}
	config, err := c.RouterConfig.Build()
	if err != nil {
		base.Fatalf("building routing configuration: %s", err)
	}
	conn, ctx, close := dialAPIServer()
	defer close()
	writeRulesState(command.NewRoutingServiceClient(conn).ReplaceRulesIfCurrent(ctx, &command.ReplaceRulesIfCurrentRequest{
		Config:           config,
		ExpectedInstance: *instance,
		ExpectedRevision: *revision,
	}))
}

func writeRulesState(s *command.RulesStateResponse, err error) {
	if err != nil {
		base.Fatalf("routing state: %s", err)
	}
	type rule struct {
		RuleTag string `json:"ruleTag"`
		Tag     string `json:"tag"`
	}
	manifest := make([]rule, 0, len(s.Rules))
	for _, r := range s.Rules {
		manifest = append(manifest, rule{r.RuleTag, r.Tag})
	}
	result := struct {
		Instance string `json:"instance"`
		Revision uint64 `json:"revision"`
		Rules    []rule `json:"rules"`
	}{s.Instance, s.Revision, manifest}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		base.Fatalf("writing routing state: %s", err)
	}
}
