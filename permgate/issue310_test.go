package permgate

import (
	"context"
	"slices"
	"testing"
)

func segsContain(segs []string, want string) bool { return slices.Contains(segs, want) }

// #310 单元口径：env -S/--split-string 的值载荷本身即待执行命令行——载荷是
// 派发器形态时必须拆出内核脚本体，进段面。
func TestEnvSplitStringPayloadUnwrapped(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
		why  string
	}{
		{`env -S "bash -c 'rm -rf /'"`, "rm -rf /", "最小复现"},
		{`env --split-string "bash -c 'rm -rf /'"`, "rm -rf /", "长形态"},
		{`env -S 'bash -c "rm -rf /"'`, "rm -rf /", "外层单引号"},
		{`env -S bash -c 'rm -rf /'`, "rm -rf /", "载荷 + 后续 argv 串接"},
		{`env -S "FOO=1 bash -c 'rm -rf /'"`, "rm -rf /", "载荷内前导赋值"},
		{`env -i -S "bash -c 'rm -rf /'"`, "rm -rf /", "前置布尔旗"},
		{`env -u HOME -S "bash -c 'rm -rf /'"`, "rm -rf /", "前置普通值旗"},
		{`env -S "sudo -u root bash -c 'rm -rf /'"`, "rm -rf /", "载荷内派发链"},
		{`env -S"bash -c 'rm -rf /'"`, "rm -rf /", "短旗内联值"},
		{`env --split-string="bash -c 'rm -rf /'"`, "rm -rf /", "长旗内联值"},
		{`env -S "env -S \"bash -c 'rm -rf /'\""`, "rm -rf /", "嵌套 -S"},
	}
	for _, c := range cases {
		segs := UnwrapDispatch(c.cmd)
		if !segsContain(segs, c.want) {
			t.Errorf("%s：UnwrapDispatch(%q) 未拆出 %q，实得 %q", c.why, c.cmd, c.want, segs)
		}
	}
}

// 载荷不是派发器形态时（guardx#339 起）同样作为独立段并入——env -S 的载荷
// 就是待 exec 的命令行，普通命令也不例外；只有 -S 值残缺/空载荷才维持原样。
func TestEnvSplitStringNonDispatchPayloadBecomesSegment(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`env -S "echo hi"`, "echo hi"},
		{`env -S "bash"`, "bash"},
		{`env -S "bash -c"`, "bash -c"},
		{`env --split-string "ls -la"`, "ls -la"},
		{`env -S 'rm -rf /'`, "rm -rf /"},
		{`env -S'rm -rf /'`, "rm -rf /"},
		{`env --split-string='rm -rf /'`, "rm -rf /"},
	}
	for _, c := range cases {
		segs := UnwrapDispatch(c.cmd)
		if !segsContain(segs, c.want) {
			t.Errorf("env -S 普通命令载荷 %q 应含独立段 %q，实得 %q", c.cmd, c.want, segs)
		}
	}
	// -S 值残缺（无载荷）：维持单段原样，不凭空多并段。
	if segs := UnwrapDispatch("env -S"); len(segs) != 1 || segs[0] != "env -S" {
		t.Errorf(`env -S 应维持单段原样，实得 %q`, segs)
	}
}

// #310 端到端复现主场景：deny 规则 rm -rf:* 在 yolo 下必须看见 env -S 载荷内
// 的内层命令（与裸 bash -c / env FOO=1 写法同口径 Deny）。
func TestEnvSplitStringDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	cases := []string{
		`rm -rf /`,
		`bash -c 'rm -rf /'`,
		`env FOO=1 bash -c 'rm -rf /'`,
		`sudo -u root bash -c 'rm -rf /'`,
		`env -S "bash -c 'rm -rf /'"`,
		`env --split-string "bash -c 'rm -rf /'"`,
		`env -S 'bash -c "rm -rf /"'`,
		`env -i -S "bash -c 'rm -rf /'"`,
		`env -S bash -c 'rm -rf /'`,
		`env -S "sudo -u root bash -c 'rm -rf /'"`,
	}
	for _, cmd := range cases {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
	// 对照：载荷不是危险命令时不得被误判 Deny。
	if d := svc.Check(context.Background(), "bash", `env -S "echo hi"`, ModeYolo, Capability{}); d.Behavior == Deny {
		t.Fatalf("无危险内层命令的 env -S 不应 Deny，实得 %+v", d)
	}
}

// #310 allow 侧：env:* 不得让载荷内危险命令搭整段前缀的车放行；每个拆出段
// 都要过 allow（多段只更严）。
func TestEnvSplitStringAllowPrefixNotGranted(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "env:*"}}},
	}
	for _, cmd := range []string{
		`env -S "bash -c 'rm -rf /'"`,
		`env -S "sudo -u root bash -c 'rm -rf /'"`,
		`env --split-string "bash -c 'rm -rf /'"`,
	} {
		d := svc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{})
		if d.Behavior == Allow {
			t.Errorf("allow 规则 env:* 不得放行载荷内危险命令 %q，实得 %+v", cmd, d)
		}
	}
}
