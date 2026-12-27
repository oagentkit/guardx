package permgate

import (
	"context"
	"testing"
)

// TestHasSelfDispatch #309 单元口径：find 族执行旗标与 xargs 识别；前缀派发
// 链（sudo/env）与绝对路径形态同样识别；find 当数据参数（内核不是 find）
// 与普通 find 不误报。
func TestHasSelfDispatch(t *testing.T) {
	cases := []struct {
		seg  string
		want bool
		why  string
	}{
		{`find . -exec rm -rf / {} \;`, true, "find -exec"},
		{`find . -execdir rm -rf / {} +`, true, "find -execdir"},
		{`find . -ok rm -rf / {} \;`, true, "find -ok"},
		{`find . -okdir rm -rf / {} \;`, true, "find -okdir"},
		{`xargs rm -rf`, true, "xargs 显式命令"},
		{`xargs -0 -I{} rm -rf {}`, true, "xargs 带选项"},
		{`/usr/bin/xargs rm`, true, "绝对路径 xargs"},
		{`sudo find . -exec rm -rf / {} \;`, true, "前缀 sudo"},
		{`env FOO=1 find . -exec rm -rf / {} \;`, true, "前缀 env 赋值"},
		{`sudo -u root xargs rm -rf /`, true, "前缀 sudo 值旗"},
		{`FOO=1 xargs rm -rf /`, true, "前导赋值 xargs"},
		{`find . '-exec' rm -rf / {} \;`, true, "引号包裹的 -exec"},
		{`find . -name '*.go'`, false, "普通 find 无执行旗标"},
		{`find . -type f -delete`, false, "find -delete 不是执行 operand"},
		{`echo find -exec rm -rf /`, false, "find 是 echo 的数据参数"},
		{`grep -r xargs .`, false, "xargs 是 grep 的数据参数"},
		{`cat file.txt`, false, "无关命令"},
	}
	for _, c := range cases {
		if got := hasSelfDispatch(c.seg); got != c.want {
			t.Errorf("hasSelfDispatch(%q) = %v, want %v（%s）", c.seg, got, c.want, c.why)
		}
	}
}

// TestSelfDispatchStaysInStrictRegisters #309 端到端：自派发内层命令的判定
// 与 bash -c 同口径——只读内核仍按普通命令判定（allow 侧不误伤，
// smoke_test 的旧用例不受影响是测试本体的职责，这里钉住 gate 边界）。
func TestSelfDispatchOnlyGatesExecutionOperands(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "find status:*"}}},
	}
	// 规则本就不命中 find 的普通形态（对照），确保后续断言不是恒 Ask 的假绿。
	if d := svc.Check(context.Background(), "bash", `find . -name '*.go'`, ModeDefault, Capability{}); d.Behavior == Allow {
		t.Fatalf("未命中规则的普通 find 不应 Allow: %+v", d)
	}
	allowSvc := &Service{
		ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "find:*"}}},
	}
	if d := allowSvc.Check(context.Background(), "bash", `find . -name '*.go'`, ModeDefault, Capability{}); d.Behavior != Allow {
		t.Fatalf("对照组失真：普通只读 find 应被 find:* 放行，实得 %+v", d)
	}
}

// TestFindExecXargsDeniedInYolo #309 复现主场景：deny 规则 rm -rf:* 在 yolo
// 下必须看见 find -exec / xargs 的内层执行形态（与 rm -rf / 直接书写、
// bash -c 形态同口径 Deny）。修复前整段落 mode.yolo Allow。
func TestFindExecXargsDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	cases := []string{
		`rm -rf /`,
		`bash -c 'rm -rf /'`,
		`find . -exec rm -rf / {} \;`,
		`find . -execdir rm -rf / {} +`,
		`find . -ok rm -rf / {} \;`,
		`find . -name '*.log' -exec rm -rf {} \;`,
		`find . -exec /bin/rm -rf / {} +`,
		`find . | xargs rm -rf`,
		`printf '/\0' | xargs -0 rm -rf`,
		`sudo find . -exec rm -rf / {} \;`,
		`env FOO=1 xargs rm -rf`,
	}
	for _, cmd := range cases {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
}

// TestFindExecXargsAllowPrefixNotGranted #309 allow 侧：find:* / xargs:* 不得
// 让内层危险命令搭车放行（落 Ask 兜底）；普通只读 find 仍正常放行。
func TestFindExecXargsAllowPrefixNotGranted(t *testing.T) {
	cases := []struct {
		rule string
		cmd  string
		want Behavior
		why  string
	}{
		{"find:*", `find . -exec rm -rf / {} \;`, Ask, "find -exec 内层不在规则审视面内，不得 Allow"},
		{"find:*", `find . -execdir sh -c id {} +`, Ask, "find -execdir 不得搭 find:* 的车"},
		{"find:*", `find . -ok cat {} \;`, Ask, "find -ok 不得搭 find:* 的车"},
		{"xargs:*", `xargs rm -rf /`, Ask, "xargs 执行 operand 不在规则审视面内，不得 Allow"},
		{"find:*", `find . -name '*.go'`, Allow, "普通只读 find 对照组仍放行"},
	}
	for _, c := range cases {
		svc := &Service{ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: c.rule}}}}
		d := svc.Check(context.Background(), "bash", c.cmd, ModeDefault, Capability{})
		if d.Behavior != c.want {
			t.Errorf("allow %q + %q: got %s, want %s（%s）", c.rule, c.cmd, d.Behavior, c.want, c.why)
		}
	}
}

// TestSelfDispatchAskSideCountsAsHit #309 ask/deny 侧与替换体守门同方向：
// 自派发形态在任何带内容规则面前视为命中（宁可误拦）。
func TestSelfDispatchAskSideCountsAsHit(t *testing.T) {
	denySvc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "curl:*"}}}}
	if d := denySvc.Check(context.Background(), "bash", `find . -exec echo hi {} \;`, ModeYolo, Capability{}); d.Behavior != Deny {
		t.Fatalf("自派发形态在 deny 内容规则下应视为命中（宁可误拦），实得 %+v", d)
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "git status:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", `xargs echo hi`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("自派发形态在 ask 内容规则下应视为命中，实得 %+v", d)
	}
}
