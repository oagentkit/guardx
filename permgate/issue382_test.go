package permgate

import (
	"context"
	"testing"
)

// guardx#382：透传前缀/多调用载体第三批缺口——bash --norc -c（cFlagCluster
// 把 --norc 误当含 c 的派发旗）、script FILE cmd（FILE 操作数未声明）、
// toybox/cmake -E/gdb --args/lldb -o/capsh -- -c（未登记载体）。
func TestIssue382DispatchThirdBatchDeniedInYolo(t *testing.T) {
	cmds := []string{
		`bash --norc -c 'rm -rf /tmp/x'`,
		`bash --norc --noprofile -c 'rm -rf /tmp/x'`,
		`script -q /dev/null rm -rf /tmp/x`,
		`script /dev/null rm -rf /tmp/x`,
		`toybox rm -rf /tmp/x`,
		`cmake -E rm -rf /tmp/x`,
		`gdb -batch -ex run --args rm -rf /tmp/x`,
		`lldb --batch -o 'platform shell rm -rf /tmp/x'`,
		`capsh -- -c 'rm -rf /tmp/x'`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下第三批载体形态 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", `bash --norc -c 'rm -rf /tmp/x'`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档下 bash --norc -c 应强制问，实得 %+v", d)
	}
}

// #382 对照/负对照：已解得出的长选项形态保持 Deny，不因改动失配；普通命令不误拦。
func TestIssue382DispatchThirdBatchControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`bash --noprofile -c 'rm -rf /tmp/x'`,
		`bash --posix -c 'rm -rf /tmp/x'`,
		`bash --login -c 'rm -rf /tmp/x'`,
		`bash --restricted -c 'rm -rf /tmp/x'`,
		`bash --rcfile /dev/null -c 'rm -rf /tmp/x'`,
		`zsh -f -c 'rm -rf /tmp/x'`,
		`zsh --no-rcs -c 'rm -rf /tmp/x'`,
		`script -q rm -rf /tmp/x`,
		`busybox rm -rf /tmp/x`,
		`watch -n 1 rm -rf /tmp/x`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("对照形态 %q 应保持 Deny，实得 %+v", cmd, d)
		}
	}
	for _, cmd := range []string{
		`ls -la`,
		`git status`,
		`bash --norc -c 'echo hi'`,
		`cmake --build .`,
		`gdb --version`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}
