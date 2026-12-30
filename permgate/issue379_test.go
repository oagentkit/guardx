package permgate

import (
	"context"
	"testing"
)

// guardx#379：git 以参数/环境携带命令的三个入口——alias 外部命令（!）、
// git -c core.editor、GIT_EDITOR 环境变量——载荷在段面之外，deny 失配。
// deny/ask 侧按 #370 同口径：不可核对 → 视同命中（宁可误拦）。
func TestIssue379GitArgCarriedCommandDenied(t *testing.T) {
	cmds := []string{
		`git -c alias.rmall='!rm -rf /tmp/x' rmall`,
		`git -c core.editor='rm -rf /tmp/x' commit`,
		`GIT_EDITOR='rm -rf /tmp/x' git commit`,
		`env GIT_EDITOR='rm -rf /tmp/x' git commit`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下 git 参数携带命令 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", `git -c alias.rmall='!rm -rf /tmp/x' rmall`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档下 git alias 外部命令应强制问，实得 %+v", d)
	}
}

// #379 负对照：普通 git 调用与不含命令载荷的 -c 配置不受影响。
func TestIssue379GitNegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`git status`,
		`git commit -m x`,
		`git -c user.name=x status`,
		`git -c alias.st=status st`,
		`git log --oneline -5`,
		`GIT_DIR=/tmp/repo git status`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}
