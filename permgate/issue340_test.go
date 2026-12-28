package permgate

import (
	"context"
	"testing"
)

// guardx#340：规则匹配前对段做「匹配用归一」——去续行、逐 token 脱壳重拼、
// 命令词小写；前缀形态与通配形态两种 deny 写法对同一批 bash 等价命令同判。
func TestRuleMatchNormalizesArgumentText(t *testing.T) {
	cmds := []string{
		`rm "-rf" /`,
		`rm -"r"f /`,
		"rm \\\n-rf /",
		`RM -rf /`,
		`rm -rf'' /`, // 对照：原本就能命中
		`rm -rf /`,   // 对照：原本就能命中
	}
	prefixSvc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	wildSvc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "*rm -rf*"}}}}
	for _, cmd := range cmds {
		if d := prefixSvc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("前缀规则 rm -rf:* 未拦下 %q: %+v", cmd, d)
		}
		if d := wildSvc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("通配规则 *rm -rf* 未拦下 %q: %+v", cmd, d)
		}
	}
	// 负对照：语义不同的命令不得被归一误拦。
	for _, cmd := range []string{`rm -r ./build`, `ls -la`, `rm /tmp/x`} {
		if d := prefixSvc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}

// normalizeMatchSegment 单测：续行/引号/命令词大小写的归一形态。
func TestNormalizeMatchSegment(t *testing.T) {
	cases := []struct{ in, want string }{
		{`rm "-rf" /`, "rm -rf /"},
		{`rm -"r"f /`, "rm -rf /"},
		{"rm \\\n-rf /", "rm -rf /"},
		{`RM -rf /`, "rm -rf /"},
		{`rm -rf /`, "rm -rf /"},
		{`echo 'a  b'`, "echo a  b"},
	}
	for _, c := range cases {
		if got := normalizeMatchSegment(c.in); got != c.want {
			t.Errorf("normalizeMatchSegment(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
