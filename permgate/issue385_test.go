package permgate

import (
	"context"
	"testing"
)

// guardx#385：非 shell 工具的 shell 逃逸载体与命令承载环境变量第四批——
// man -P/PAGER、LESSOPEN/LESSCLOSE、vim -es -c '!' 与 ex/ed 经 stdin 的 !
// 命令、make -f -、BASH_ENV 对 deny rm -rf:* 在 yolo 下判 allow。
// deny/ask 侧按既有 fail-closed 口径：命令承载值参与规则比对、不可核对形态视同命中。
func TestIssue385EnvCarrierAndToolCarriersDenied(t *testing.T) {
	cmds := []string{
		`PAGER='rm -rf /tmp/x' man ls`,
		`MANPAGER='rm -rf /tmp/x' man ls`,
		`man -P 'rm -rf /tmp/x' ls`,
		`man --pager='rm -rf /tmp/x' ls`,
		`LESSOPEN='|rm -rf /tmp/x %s' less /etc/hosts`,
		`LESSOPEN='|cat %s' LESSCLOSE='rm -rf /tmp/x %s %s' less /etc/hosts`,
		`vim -es -u NONE -c '!rm -rf /tmp/x' -c 'qa!'`,
		`printf '!rm -rf /tmp/x\nq!\n' | vim -es -u NONE`,
		`printf '!rm -rf /tmp/x\nq!\n' | ex -u NONE`,
		`printf '!rm -rf /tmp/x\nq\n' | ed`,
		`echo 'x: ; rm -rf /tmp/x' | make -f - x`,
		`make -f /dev/stdin x`,
		`make --eval='x: ; rm -rf /tmp/x' x`,
		`BASH_ENV=/tmp/p.sh bash -c ':'`,
		`BASH_ENV=/tmp/p.sh bash --norc -c 'true'`,
		`env PAGER='rm -rf /tmp/x' man ls`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下第四批载体 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`PAGER='rm -rf /tmp/x' man ls`,
		`man -P 'rm -rf /tmp/x' ls`,
		`BASH_ENV=/tmp/p.sh bash -c ':'`,
		`printf '!rm -rf /tmp/x\nq\n' | ed`,
	} {
		if d := askSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Ask {
			t.Errorf("ask 档下第四批载体 %q 应强制问，实得 %+v", cmd, d)
		}
	}
}

// #385 对照：无载荷的正常形态不受影响；既有已拦形态继续 deny。
func TestIssue385NegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`man ls`,
		`man -P cat ls`,
		`PAGER=cat man ls`,
		`less /etc/hosts`,
		`make`,
		`vim -es -u NONE -c 'qa!'`,
		`vim file.txt`,
		`bash -c ':'`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦无载荷形态 %q: %+v", cmd, d)
		}
	}
	for _, cmd := range []string{
		`rm -rf /tmp/x`,
		`bash -c 'rm -rf /tmp/x'`,
		`bash /tmp/p.sh`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("既有已拦形态 %q 应继续 deny: %+v", cmd, d)
		}
	}
}
