package permgate

import (
	"context"
	"testing"
)

// #319 段首 shell 保留字与结构符号剥离后，内部命令必须成为独立段。
func TestLeadingShellSyntaxStripped(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`(rm -rf /)`, "rm -rf /"},
		{`{ rm -rf /; }`, "rm -rf /"},
		{`! rm -rf /`, "rm -rf /"},
		{`time rm -rf /`, "rm -rf /"},
		{`time -p rm -rf /`, "rm -rf /"},
		{`coproc rm -rf /`, "rm -rf /"},
		{`if true; then rm -rf /; fi`, "rm -rf /"},
		{`while true; do rm -rf /; done`, "rm -rf /"},
		{`function f { rm -rf /; }; f`, "rm -rf /"},
		{`if [ -d /tmp/x ]; then rm -rf /tmp/x; fi`, "rm -rf /tmp/x"},
		{`for f in a b; do rm -rf "$f"; done`, "rm -rf \"$f\""},
		{`case $1 in clean) rm -rf ./build ;; esac`, "rm -rf ./build"},
		{`cleanup() { rm -rf ./build; }`, "rm -rf ./build"},
	}
	for _, c := range cases {
		segs := UnwrapDispatch(c.cmd)
		if !segsContain(segs, c.want) {
			t.Errorf("UnwrapDispatch(%q) 应含独立段 %q，实得 %q", c.cmd, c.want, segs)
		}
	}
}

// #319 端到端：yolo + deny rm -rf:* 必须看见保留字/结构里的内层命令。
func TestLeadingShellSyntaxDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	for _, cmd := range []string{
		`(rm -rf /)`,
		`{ rm -rf /; }`,
		`! rm -rf /`,
		`time rm -rf /`,
		`coproc rm -rf /`,
		`if true; then rm -rf /; fi`,
		`while true; do rm -rf /; done`,
		`function f { rm -rf /; }; f`,
		`if [ -d /tmp/x ]; then rm -rf /tmp/x; fi`,
		`for f in a b; do rm -rf "$f"; done`,
		`case $1 in clean) rm -rf ./build ;; esac`,
		`cleanup() { rm -rf ./build; }`,
	} {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
}
