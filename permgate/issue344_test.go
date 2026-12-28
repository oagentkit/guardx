package permgate

import (
	"context"
	"testing"
)

// guardx#344：alias 定义的命令体是延迟派发面，体按脚本体解包为独立段。
func TestAliasBodyUnwrapped(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{"shopt -s expand_aliases\nalias x='rm -rf'\nx /\n", "rm -rf"},
		{`alias x='rm -rf'; x /`, "rm -rf"},
		{`alias x="rm -rf /"`, "rm -rf /"},
		{`alias ll='ls -la' x='rm -rf /'`, "rm -rf /"},
	}
	for _, c := range cases {
		if segs := UnwrapDispatch(c.cmd); !segsContain(segs, c.want) {
			t.Errorf("UnwrapDispatch(%q) 应含独立段 %q，实得 %q", c.cmd, c.want, segs)
		}
	}
	// 负对照：查询/列表形态没有命令体，维持单段原样。
	for _, cmd := range []string{`alias`, `alias -p`, `alias x`} {
		if segs := UnwrapDispatch(cmd); len(segs) != 1 || segs[0] != cmd {
			t.Errorf("alias 查询/列表形态 %q 应维持单段原样，实得 %q", cmd, segs)
		}
	}
}

// 端到端：yolo + deny rm -rf:* 必须命中 alias 定义体（与 trap 同口径）。
func TestAliasBodyDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	cmds := []string{
		"shopt -s expand_aliases\nalias x='rm -rf'\nx /\n",
		`alias x='rm -rf'; x /`,
		`alias x="rm -rf /"`,
		`alias ll='ls -la' x='rm -rf /'`,
	}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
	// 负对照：无危险命令体的 alias 不被误拦。
	if d := svc.Check(context.Background(), "bash", `alias ll='ls -la'`, ModeYolo, Capability{}); d.Behavior == Deny {
		t.Errorf("无害 alias 不应 Deny: %+v", d)
	}
}
