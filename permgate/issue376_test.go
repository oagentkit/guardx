package permgate

import (
	"context"
	"testing"
)

// guardx#376：#369 的花括号枚举把「一个词展开出的 N 个词」当成 N 条伪命令
// （rm {-rf,/tmp/x} 拼出 rm -rf 与 rm /tmp/x 两条），exact 规则 rm -rf /tmp/x
// 与跨位前缀 rm -rf /tmp/x:* 失配。花括号展开是 bash 词展开：N 个词是同一条
// 命令的 N 个相邻 argv 词。
func TestIssue376BraceArgvEquivalenceDenied(t *testing.T) {
	exact := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf /tmp/x"}}}}
	for _, cmd := range []string{
		`rm -rf /tmp/x`,
		`rm {-rf,/tmp/x}`,
		`rm {-r,-rf} /tmp/x`,
		`{rm,} -rf /tmp/x`,
	} {
		if d := exact.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("exact deny rm -rf /tmp/x 未拦下 %q: %+v", cmd, d)
		}
	}
	prefix := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf /tmp/x:*"}}}}
	for _, cmd := range []string{
		`rm -rf /tmp/x /tmp/x2`,
		`rm {-rf,/tmp/x} /tmp/x2`,
	} {
		if d := prefix.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("prefix deny rm -rf /tmp/x:* 未拦下 %q: %+v", cmd, d)
		}
	}
	// 原有两种宽规则写法不受影响。
	wide := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{`rm -rf /tmp/x`, `rm {-rf,/tmp/x}`} {
		if d := wide.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下 %q: %+v", cmd, d)
		}
	}
	// ask 档同侧。
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf /tmp/x"}}}}
	if d := askSvc.Check(context.Background(), "bash", `rm {-rf,/tmp/x}`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档下 rm {-rf,/tmp/x} 应命中 exact 规则强制问，实得 %+v", d)
	}
}

// #376 负对照：无害/语义不同的花括号形态不得被误拦。
func TestIssue376BraceNegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{`echo {a,b}`, `ls {src,docs}`, `rm {/tmp/a,/tmp/b}`, `rm {-r,/tmp/x}`, `echo {1..3}`} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}
