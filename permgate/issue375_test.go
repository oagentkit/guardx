package permgate

import (
	"context"
	"testing"
)

// guardx#375：shell 函数「定义+调用」同一命令串自足绕过 deny 硬禁——
// 定义体里的 rm "$@" 与调用参数 r -rf /tmp/x 各看不见对方，规则 rm -rf:*
// 失配。deny/ask 侧按段含函数定义语法（NAME() / function NAME）视为不可
// 核对，视同命中（与 #341 裸 shell 同向）；allow 侧不放宽。
func TestIssue375ShellFuncDefDeniedInYolo(t *testing.T) {
	cmds := []string{
		`r() { rm "$@"; }; r -rf /tmp/x`,
		`function r { rm "$@"; }; r -rf /tmp/x`,
		`r () { rm "$@"; }; r -rf /tmp/x`,
		`r(){ rm "$@"; }; r -rf /tmp/x`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下函数定义+调用 %q: %+v", cmd, d)
		}
	}
	// ask 档同侧：不可核对的函数定义形态强制问。
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", `r() { rm "$@"; }; r -rf /tmp/x`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档对函数定义+调用应强制问，实得 %+v", d)
	}
}

// #375 负对照：普通命令（含引号包裹的括号文本）不因本守门误拦。
func TestIssue375ShellFuncNegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`echo hi`,
		`ls -la`,
		`git status`,
		`echo "r() { rm }"`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}
