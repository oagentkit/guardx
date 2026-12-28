package permgate

import (
	"context"
	"testing"
)

// guardx#343：不带花括号的参数展开作命令词（X='rm -rf'; $X）在 deny/ask 侧
// 按展开面视同命中；参数位置的展开不受影响。
func TestUnbracedVarCommandWordDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	for _, cmd := range []string{
		`X='rm -rf /'; $X`,
		`X='rm -rf'; $X /`,
		`X='rm -rf'; "$X" /`,
		`X='rm -rf'; FOO=1 $X /`,
		`X='rm -rf'; ${X} /`, // 对照：带花括号原本就能兜住
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
	// ask 档同侧：不可核对的命令词展开强制问。
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", `X='rm -rf'; $X /`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档对命令词展开应强制问，实得 %+v", d)
	}
}

// 只判命令词位置：参数位置的展开不误伤（deny 不误拦、allow 仍放行）。
func TestUnbracedVarArgumentPositionUnaffected(t *testing.T) {
	denySvc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	allowSvc := &Service{ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "echo:*"}, {ToolName: "bash", Content: "ls:*"}}}}
	for _, cmd := range []string{`echo $HOME`, `ls $DIR`, `X=1; echo $X`} {
		if d := denySvc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则不应误拦参数位置展开 %q: %+v", cmd, d)
		}
	}
	for _, cmd := range []string{`echo $HOME`, `ls $DIR`} {
		if d := allowSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Allow {
			t.Errorf("allow 规则应照常放行参数位置展开 %q，实得 %+v", cmd, d)
		}
	}
}
