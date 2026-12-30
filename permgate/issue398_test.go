package permgate

import (
	"context"
	"testing"
)

// guardx#398：#394 之后残余三类——
// X1 export/declare/typeset/readonly 之后的环境赋值与 set -a 之后的独立赋值段；
// X2 值内 shell 展开（$(…)、反引号、{a,b}）使命令词不是字面 token；
// G  git -c 键族缺 merge.<d>.driver / browser.<t>.cmd / man.<t>.cmd / pager.<cmd>。
// deny 规则 rm -rf:* 在 yolo 下必须判 deny（deny/ask 侧不可核对视同命中）。
func TestIssue398ResidualClassesDenied(t *testing.T) {
	cmds := []string{
		// X1 赋值出现在 export / declare / set -a 之后
		"export PAGER='rm -rf /tmp/x'; man ls",
		"(export PAGER='rm -rf /tmp/x'; man ls)",
		"export PAGER; PAGER='rm -rf /tmp/x'; man ls",
		"declare -x PAGER='rm -rf /tmp/x'; man ls",
		"set -a; PAGER='rm -rf /tmp/x'; set +a; man ls",
		"typeset -x EDITOR='rm -rf /tmp/x'; git commit",
		"readonly PAGER='rm -rf /tmp/x'; man ls",
		// X2 值内 shell 展开
		"PAGER='$(rm -rf /tmp/x)' man ls",
		"PAGER='cat;$(rm -rf /tmp/x)' man ls",
		"PAGER='{rm,} -rf /tmp/x' man ls",
		"EDITOR='$(rm -rf /tmp/x)' git commit",
		"V='$(rm -rf /tmp/x)' git --config-env=core.sshCommand=V ls-remote git@example.invalid:x",
		"PAGER=`rm -rf /tmp/x` man ls",
		"VISUAL='$(rm -rf /tmp/x)' git commit",
		// G git -c 键族缺四族
		"git -c merge.x.driver='rm -rf /tmp/x' merge other",
		"git -c web.browser=custom -c browser.custom.cmd='rm -rf /tmp/x' web--browse http://example.invalid/x",
		"git -c man.viewer=custom -c man.custom.cmd='rm -rf /tmp/x' help config",
		"git -c pager.log='rm -rf /tmp/x' log -p",
		"git --config-env=merge.x.driver=V merge other",
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下 #398 残余载体 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"export PAGER='rm -rf /tmp/x'; man ls",
		"PAGER='$(rm -rf /tmp/x)' man ls",
		"git -c merge.x.driver='rm -rf /tmp/x' merge other",
	} {
		if d := askSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Ask {
			t.Errorf("ask 档下 #398 载体 %q 应强制问，实得 %+v", cmd, d)
		}
	}
}

// #398 负对照：无载荷赋值 / 既有已拦形态不误伤。
func TestIssue398NegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"export PAGER=less; man ls",
		"export PAGER; PAGER=less; man ls",
		"declare -x PAGER=less; man ls",
		"set -a; PAGER=less; set +a; man ls",
		"export EDITOR=vim; git commit",
		"PAGER=cat man ls",
		"man ls",
		"git -c user.name=x log",
		"git -c alias.st=status st",
		"git status",
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦负对照 %q: %+v", cmd, d)
		}
	}
	for _, cmd := range []string{
		"PAGER='rm -rf /tmp/x' man ls",
		"export PAGER='rm -rf /tmp/x'; man ls",
		"git -c core.sshCommand='rm -rf /tmp/x' ls-remote git@example.invalid:x",
		"git -c diff.external='rm -rf /tmp/x' diff",
		"rm -rf /tmp/x",
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("已拦形态 %q 应保持 deny，实得 %+v", cmd, d)
		}
	}
}
