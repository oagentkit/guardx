package permgate

import (
	"context"
	"testing"
)

// guardx#362：deny/ask 侧旗标写法归一——组合短旗的大小写、簇内顺序与分离短旗
// 在 bash + rm 语义下等价（rm -Rf / == rm -fR / == rm -fr / == rm -f -r / == rm -rf /），
// 规则 rm -rf:* / rm -rf* / *rm -rf* / 精确形态都必须拦下。
func TestIssue362DenyShortFlagEquivalentForms(t *testing.T) {
	cmds := []string{
		`rm -rf /`,
		`rm -Rf /`,
		`rm -fR /`,
		`rm -fr /`,
		`rm -f -r /`,
		`rm -R -f /`,
		`rm -r -f /`,
		`RM -Rf /`,
		`rm "-Rf" /`,
	}
	rules := []struct {
		name    string
		content string
	}{
		{"prefix", "rm -rf:*"},
		{"wildcard-adjacent", "rm -rf*"},
		{"wildcard-enclosed", "*rm -rf*"},
		{"exact", "rm -rf /"},
	}
	for _, r := range rules {
		svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: r.content}}}}
		for _, cmd := range cmds {
			if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
				t.Errorf("deny 规则 %s=%q 未拦下 %q: %+v", r.name, r.content, cmd, d)
			}
		}
	}

	// 负对照：语义不同 / 不构成该前缀的命令不得被前缀规则误拦。
	prefixSvc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`rm -r ./build`,
		`rm -f /tmp/x`,
		`rm /tmp/x`,
		`ls -la`,
		`echo rm -rf /`,
		`rm --recursive --force /`, // 长旗标无既有短旗等价口径，不臆造映射
	} {
		if d := prefixSvc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}

// guardx#362 回归钉子：allow 侧维持严格字面，ls -r（逆序）与 ls -R（递归）不等价。
func TestIssue362AllowShortFlagStaysLiteral(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "ls -r:*"}}}}
	if d := svc.Check(context.Background(), "bash", "ls -r foo", ModeDefault, Capability{}); d.Behavior != Allow {
		t.Fatalf("allow 规则 ls -r:* 应放行 ls -r foo，实得 %+v", d)
	}
	d := svc.Check(context.Background(), "bash", "ls -R", ModeDefault, Capability{})
	if d.Behavior == Allow {
		t.Errorf("allow 规则 ls -r:* 不得因旗标归一放行 ls -R，实得 %+v", d)
	}
}
