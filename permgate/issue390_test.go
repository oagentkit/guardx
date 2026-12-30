package permgate

import (
	"context"
	"testing"
)

// guardx#390：#379/#380/#385 修复后残余四类——环境赋值值匹配只在 token 边界
// 起算、GIT_CONFIG_PARAMETERS 注入、git -c 驱动键族缺失、管道 stdin 解释器。
// deny 规则 rm -rf:* 在 yolo 下必须判 deny（deny/ask 侧不可核对视同命中）。
func TestIssue390ResidualCarriersDenied(t *testing.T) {
	cmds := []string{
		"PAGER='cat;rm -rf /tmp/x' man ls",
		"PAGER='cat&&rm -rf /tmp/x' man ls",
		"LESSOPEN='|cat;rm -rf /tmp/x %s' less /etc/hosts",
		"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.probe GIT_CONFIG_VALUE_0='!x=1;rm -rf /tmp/x' git probe",
		`GIT_CONFIG_PARAMETERS="'alias.rmall=!rm -rf /tmp/x'" git rmall`,
		`GIT_CONFIG_PARAMETERS="'core.sshCommand=rm -rf /tmp/x'" git ls-remote git@example.invalid:x`,
		"git -c diff.external='rm -rf /tmp/x' diff",
		"git -c diff.t.textconv='rm -rf /tmp/x' diff",
		"git -c diff.t.command='rm -rf /tmp/x' diff",
		"git -c filter.t.smudge='rm -rf /tmp/x' checkout -- f",
		"git -c filter.t.clean='rm -rf /tmp/x' add f",
		"git -c filter.t.process='rm -rf /tmp/x' status",
		"git -c credential.helper='!rm -rf /tmp/x' fetch",
		"git -c difftool.t.cmd='rm -rf /tmp/x' difftool -t t",
		"git -c mergetool.t.cmd='rm -rf /tmp/x' mergetool -t t",
		"cat /tmp/p.py | python3",
		`echo 'import os; os.system("rm -rf /tmp/x")' | python3`,
		"cat /tmp/p.py | python3 -u",
		"printf 'x' | node",
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下 #390 残余载体 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"PAGER='cat;rm -rf /tmp/x' man ls",
		"git -c diff.external='rm -rf /tmp/x' diff",
		"cat /tmp/p.py | python3",
	} {
		if d := askSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Ask {
			t.Errorf("ask 档下 #390 载体 %q 应强制问，实得 %+v", cmd, d)
		}
	}
}

// #390 负对照：无载荷形态维持 allow，不因本批守门误拦。
func TestIssue390NegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"PAGER=cat man ls",
		"man ls",
		`GIT_CONFIG_PARAMETERS="'user.name=x'" git status`,
		"git -c user.name=x commit -m y",
		"git -c alias.st=status st",
		"cat x | grep y",
		"python3 script.py",
		"python3 -m json.tool",
		"git status",
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦负对照 %q: %+v", cmd, d)
		}
	}
}
