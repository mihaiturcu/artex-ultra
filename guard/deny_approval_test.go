package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/norma/hook"
)

// fakeIntercept lets the deny-rule tests run without a database. HandleAsk
// records that a human approval was requested and returns the configured verdict.
type fakeIntercept struct {
	deny     bool
	approved bool
	asked    int
	matched  int
}

func (f *fakeIntercept) IsToolEnabled(string) bool { return true }

func (f *fakeIntercept) Match(string, []byte) (intercept.Decision, bool) {
	f.matched++
	if f.deny {
		return intercept.Decision{Action: "deny", Message: "deny rule: destructive command", RuleName: "deny-rm"}, true
	}
	return intercept.Decision{}, false
}

func (f *fakeIntercept) Judge(context.Context, string, json.RawMessage) (intercept.Decision, bool) {
	return intercept.Decision{}, false
}

func (f *fakeIntercept) HandleAsk(context.Context, int64, intercept.Decision, string, []byte) bool {
	f.asked++
	return f.approved
}

func (f *fakeIntercept) Log(context.Context, int64, intercept.Decision, string, []byte, string) {}

func TestDenyRuleCannotBeBypassedByHumanApproval(t *testing.T) {
	fake := &fakeIntercept{deny: true, approved: true}
	g := newGuard(nil)
	g.interceptor = fake
	g.risk = stubAssessor(func(string, []byte) *policy.Assessment {
		return &policy.Assessment{
			Level:       policy.LevelHigh,
			Recommended: policy.ActionPause,
			Reason:      "high-risk command requires approval",
		}
	})

	res := g.preToolUse(context.Background(), hook.Event{
		ToolName: "Bash",
		Input:    json.RawMessage(`{"command":"rm -rf /"}`),
	})
	if res.Decision != "block" {
		t.Fatalf("deny rule must still block after human approval, got decision=%q message=%q", res.Decision, res.Message)
	}
	if fake.matched == 0 {
		t.Fatal("deny rules were never evaluated")
	}
}

func TestDenyRuleEvaluatedEvenWhenApprovalWouldSucceed(t *testing.T) {
	fake := &fakeIntercept{deny: true, approved: true}
	g := newGuard(nil)
	g.interceptor = fake

	res := g.preToolUse(context.Background(), hook.Event{
		ToolName: "Bash",
		Input:    json.RawMessage(`{"command":"rm -rf /tmp/data"}`),
	})
	if res.Decision != "block" {
		t.Fatalf("deny rule must block, got %+v", res)
	}
}
