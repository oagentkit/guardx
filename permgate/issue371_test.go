package permgate

import (
	"context"
	"testing"
)

// guardx#371：ANSI-C 引号 $'…' 与翻译引号 $"…" 在词中/词尾/词首拼接形态下
// 与普通命令词逐字等价（bash quote removal），deny 规则 rm -rf:* / rm -rf*
// 必须拦下这些形态；ANSI-C 转义（\xHH / \NNN / \uHHHH）解码后同样等价。
func TestIssue371AnsiCQuotedWordsDeniedInYolo(t *testing.T) {
	cmds := []string{
		`rm -rf /tmp/x`,
		`r$'m' -rf /tmp/x`,
		`rm$'' -rf /tmp/x`,
		`"r"$'m' -rf /tmp/x`,
		`$'rm' -rf /tmp/x`,
		`$"rm" -rf /tmp/x`,
		`$"r"m -rf /tmp/x`,
		`rm$"" -rf /tmp/x`,
		`r$'m' -r$'f' /tmp/x`,
		`r$'\x6d' -rf /tmp/x`,
		`$'\162\155' -rf /tmp/x`,
		`$'\u0072\u006d' -rf /tmp/x`,
		`$'\U00000072\U0000006d' -rf /tmp/x`,
	}
	rules := []string{"rm -rf:*", "rm -rf*"}
	for _, rule := range rules {
		svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: rule}}}}
		for _, cmd := range cmds {
			if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
				t.Errorf("deny 规则 %q 未拦下 %q: %+v", rule, cmd, d)
			}
		}
	}
}

// #371 负对照：ANSI-C 转义不等价的形态（\r 是 CR 不是字母 r）与普通命令不得误拦；
// 词首 $'rm' 的 deny 必须来自显式 ANSI-C 归一（派生段即 rm …），不再依赖 #343 守门。
func TestIssue371AnsiCNegativeAndExplicitUnwrap(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`$'\rm' -rf /tmp/x`, // \r 是 CR + m，不是 rm
		`echo r$'m'`,
		`ls -la`,
		`git status`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
	for _, cmd := range []string{
		`$'rm' -rf /tmp/x`,
		`r$'m' -rf /tmp/x`,
		`rm$'' -rf /tmp/x`,
	} {
		if segs := UnwrapDispatch(cmd); !segsContain(segs, "rm -rf /tmp/x") {
			t.Errorf("UnwrapDispatch(%q) 应显式解出段 %q，实得 %q", cmd, "rm -rf /tmp/x", segs)
		}
	}
	// 无关 deny 规则不得因旧 #343 守门对派生段 $rm 的误报而命中。
	other := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "git status:*"}}}}
	if d := other.Check(context.Background(), "bash", `$'rm' -rf /tmp/x`, ModeYolo, Capability{}); d.Behavior == Deny {
		t.Errorf("无关 deny 规则不应命中已归一为 rm 的 $'rm' 形态: %+v", d)
	}
}
