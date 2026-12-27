package permgate

import (
	"context"
	"testing"
)

// #318 前缀派发链 / 前导赋值后接普通命令时，内核必须成为独立段。
func TestPrefixedPlainCommandBecomesSegment(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`sudo rm -rf /`, "rm -rf /"},
		{`sudo -- rm -rf /`, "rm -rf /"},
		{`sudo -u root rm -rf /`, "rm -rf /"},
		{`nohup rm -rf /`, "rm -rf /"},
		{`env rm -rf /`, "rm -rf /"},
		{`env FOO=1 rm -rf /`, "rm -rf /"},
		{`env -i rm -rf /`, "rm -rf /"},
		{`FOO=1 rm -rf /`, "rm -rf /"},
		{`FOO=1 sudo -u root rm -rf /`, "rm -rf /"},
	}
	for _, c := range cases {
		segs := UnwrapDispatch(c.cmd)
		if !segsContain(segs, c.want) {
			t.Errorf("UnwrapDispatch(%q) 应含独立段 %q，实得 %q", c.cmd, c.want, segs)
		}
	}
}

// #318 端到端：deny rm -rf:* 在 yolo 下必须命中上述前缀形态（与 shell -c 对照同口径）。
func TestPrefixedPlainCommandDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	for _, cmd := range []string{
		`rm -rf /`,
		`bash -c 'rm -rf /'`,
		`sudo rm -rf /`,
		`sudo -- rm -rf /`,
		`sudo -u root rm -rf /`,
		`nohup rm -rf /`,
		`env rm -rf /`,
		`env FOO=1 rm -rf /`,
		`env -i rm -rf /`,
		`FOO=1 rm -rf /`,
		`FOO=1 sudo -u root rm -rf /`,
	} {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
}
