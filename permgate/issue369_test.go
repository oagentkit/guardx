package permgate

import (
	"context"
	"testing"
)

// guardx#369：bash 花括号展开使 deny 硬禁失明——展开产物与规则要拦的命令
// 逐字相同时必须 Deny（deny/ask 侧枚举有界展开产物，任一命中即命中）。
func TestIssue369BraceExpansionDeniedInYolo(t *testing.T) {
	cmds := []string{
		`rm -rf /tmp/x`,
		`rm {-rf,/tmp/x}`,
		`{rm,} -rf /tmp/x`,
		`{rm,cat} -rf /tmp/x`,
		`rm -rf {/tmp/x,/tmp/y}`,
		`rm {-r,-rf} /tmp/x`,
		`rm {-rf,/tmp/{x,y}}`,
		`rm -{r..r}f /tmp/x`,
		`rm -{r..t}f /tmp/x`,
		`{r,m}m -rf /tmp/x`,
	}
	rules := []string{"rm -rf:*", "rm -rf*"}
	for _, rule := range rules {
		svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: rule}}}}
		for _, cmd := range cmds {
			if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
				t.Errorf("deny 规则 %q 未拦下花括号形态 %q: %+v", rule, cmd, d)
			}
		}
	}
}

// #369 负对照：无害花括号形态与语义不等价形态不得被 deny 规则误拦；
// 超界/不可安全展开形态按 #341 口径 fail-closed（deny/ask 视为命中）。
func TestIssue369BraceNegativeAndUnverifiable(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`echo {a,b}`,
		`ls {src,docs}`,
		`rm {/tmp/a,/tmp/b}`,
		`rm {-r,/tmp/x}`,
		`echo {foo}`,
		`echo {1..3}`,
		`git status`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
	// 展开规模超界 ⇒ 无法安全展开 ⇒ 不可核对 ⇒ deny/ask 视为命中（宁可误拦）。
	for _, cmd := range []string{`echo {1..100000}`, `echo {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("不可安全展开的花括号形态 %q 应 fail-closed Deny，实得 %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{`rm {-rf,/tmp/x}`, `echo {1..100000}`} {
		if d := askSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Ask {
			t.Errorf("ask 档下花括号形态 %q 应命中强制问，实得 %+v", cmd, d)
		}
	}
}

// #369 allow 侧不被花括号形态放宽：git {status,log} 不得因 git status:* 放行。
func TestIssue369BraceAllowSideUnchanged(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "git status:*"}}}}
	if d := svc.Check(context.Background(), "bash", `git status`, ModeDefault, Capability{}); d.Behavior != Allow {
		t.Fatalf("对照组失真：git status 应被 git status:* 放行，实得 %+v", d)
	}
	if d := svc.Check(context.Background(), "bash", `git {status,log}`, ModeDefault, Capability{}); d.Behavior == Allow {
		t.Errorf("allow 规则 git status:* 不得因花括号展开放行 git {status,log}，实得 %+v", d)
	}
}
