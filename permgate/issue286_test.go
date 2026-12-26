package permgate

import (
	"context"
	"testing"
)

// TestSudoLongValueFlagsUnwrap #286：sudo/env 值旗的长形态（及 sudo -h）必须
// 被解包，内层 bash -c 脚本对 deny 规则可见；短旗对照组保持命中。
func TestSudoLongValueFlagsUnwrap(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	// 对照组：短旗 -u（在档案里）→ 解包 → deny 命中。
	if d := svc.Check(context.Background(), "bash", `sudo -u root bash -c 'rm -rf /'`, ModeYolo, Capability{}); d.Behavior != Deny {
		t.Fatalf("对照组失真：短旗形态未解包，实得 %+v", d)
	}
	cmds := []string{
		`sudo --user root bash -c 'rm -rf /'`,
		`sudo --group root bash -c 'rm -rf /'`,
		`sudo --prompt "pw" bash -c 'rm -rf /'`,
		`sudo -h 10.0.0.9 bash -c 'rm -rf /'`,
		`sudo --host 10.0.0.9 bash -c 'rm -rf /'`,
		`sudo --chdir /tmp bash -c 'rm -rf /'`,
		`sudo --close-from 3 bash -c 'rm -rf /'`,
		`sudo --role r --type t bash -c 'rm -rf /'`,
		`sudo --other-user root bash -c 'rm -rf /'`,
		`sudo --target root bash -c 'rm -rf /'`,
		`sudo --timeout 5 bash -c 'rm -rf /'`,
		`env --chdir /tmp bash -c 'rm -rf /'`,
		`env -C /tmp bash -c 'rm -rf /'`,
		`env --unset HOME bash -c 'rm -rf /'`,
	}
	for _, cmd := range cmds {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 未解包导致 deny 漏判（期望 deny，实得 %+v）", cmd, d)
		}
	}
}
