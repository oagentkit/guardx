package permgate

import (
	"context"
	"testing"
)

// #321 命令名改写（路径 / 引号 / 反斜杠 / exec / command 内建前缀）必须归一出内核段。
func TestCommandNameNormalization(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`/bin/rm -rf /`, "rm -rf /"},
		{`\rm -rf /`, "rm -rf /"},
		{`"rm" -rf /`, "rm -rf /"},
		{`'rm' -rf /`, "rm -rf /"},
		{`r\m -rf /`, "rm -rf /"},
		{`exec rm -rf /`, "rm -rf /"},
		{`exec -a x rm -rf /`, "rm -rf /"},
		{`command rm -rf /`, "rm -rf /"},
		{`command -p rm -rf /`, "rm -rf /"},
	}
	for _, c := range cases {
		segs := UnwrapDispatch(c.cmd)
		if !segsContain(segs, c.want) {
			t.Errorf("UnwrapDispatch(%q) 应含归一内核段 %q，实得 %q", c.cmd, c.want, segs)
		}
	}
	// 只查询不执行：command -v rm 不得产出 rm 执行段。
	if segs := UnwrapDispatch(`command -v rm`); segsContain(segs, "rm") {
		t.Errorf("command -v rm 是查询不是执行，不得产出 rm 段：%q", segs)
	}
}

// #321 端到端：yolo + deny rm -rf:* 必须命中命令名改写。
func TestCommandNameNormalizedDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	for _, cmd := range []string{
		`rm -rf /`,
		`/bin/rm -rf /`,
		`\rm -rf /`,
		`"rm" -rf /`,
		`'rm' -rf /`,
		`r\m -rf /`,
		`exec rm -rf /`,
		`command rm -rf /`,
	} {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
}
