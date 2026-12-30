package permgate

import (
	"context"
	"testing"
)

// guardx#378：GNU sed 的 e 命令 / s///e 旗标把参数或输入行当 shell 命令执行——
// sed 此前不在任何守门清单。deny/ask 侧按 #370 同口径（载荷不可 shell 核对 →
// 视同命中）；词法面只认 GNU e 命令 / s 命令的 e 旗标。
func TestIssue378SedExecFlagDenied(t *testing.T) {
	cmds := []string{
		`sed 's/.*/rm -rf \/tmp\/x/e' /etc/hosts`,
		"printf 'rm -rf /tmp/x\n' | sed -n 'e'",
		`sed -n 'e rm -rf /tmp/x' /etc/hosts`,
		`sed 's|x|rm -rf /tmp/x|e' /etc/hosts`,
		`sed -E 's/a/b/ge' /etc/hosts`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下 sed e 形态 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", `sed 's/.*/rm -rf \/tmp\/x/e' /etc/hosts`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档下 sed s///e 应强制问，实得 %+v", d)
	}
}

// #378 负对照：普通 sed 脚本（无 e 命令 / 无 s///e 旗标）不因本守门误拦。
func TestIssue378SedNegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`sed 's/foo/bar/' file`,
		`sed -n '1,10p' file`,
		`sed -n '/error/p' file`,
		`sed 's/hello/world/g' file`,
		`sed -i '' 's/a/b/' file`,
		`sed -e 's/a/b/' -n file`,
		`sed '/error/ s/a/b/' file`,
		`ls -la`,
		`git status`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}
