package permgate

import (
	"context"
	"testing"
)

// guardx#339：env -S/--split-string 的载荷是**普通命令**时同样必须解包为
// 独立段（#310 只覆盖了「载荷本身是派发器」的形态）。
func TestEnvSplitStringPlainCommandPayloadUnwrapped(t *testing.T) {
	cases := []string{
		`env -S 'rm -rf /'`,
		`env -S'rm -rf /'`,
		`env --split-string='rm -rf /'`,
		`env --split-string 'rm -rf /'`,
		`env -i -S 'rm -rf /'`,
		`env -S "FOO=1 rm -rf /"`,
	}
	for _, cmd := range cases {
		if segs := UnwrapDispatch(cmd); !segsContain(segs, "rm -rf /") {
			t.Errorf("UnwrapDispatch(%q) 应含独立段 %q，实得 %q", cmd, "rm -rf /", segs)
		}
	}
}

// 端到端：deny rm -rf:* 在 yolo 下必须命中 env -S 普通命令载荷（与 env -S
// 派发器载荷 / env 无 -S 形态同口径 Deny）。
func TestEnvSplitStringPlainCommandDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	for _, cmd := range []string{
		`env -S 'rm -rf /'`,
		`env -S'rm -rf /'`,
		`env --split-string='rm -rf /'`,
		`env --split-string 'rm -rf /'`,
	} {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
}
