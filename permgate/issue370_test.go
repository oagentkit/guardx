package permgate

import (
	"context"
	"testing"
)

// guardx#370：解释器自派发形态（python -c / perl -e / node -e / ruby -e /
// php -r / lua -e / awk system() 与管线）的载荷不在 shell 段面，deny/ask 侧
// 按 #309/#341 同口径 fail-closed（不可核对 → 视为命中）。
func TestIssue370InterpreterSelfDispatchDeniedInYolo(t *testing.T) {
	cmds := []string{
		`rm -rf /tmp/x`,
		`python3 -c 'import os; os.system("rm -rf /tmp/x")'`,
		`python -c 'import os; os.system("rm -rf /tmp/x")'`,
		`python3.11 -c 'print(1)'`,
		`python3 -uc 'print(1)'`,
		`sudo python3 -c 'import os; os.system("rm -rf /tmp/x")'`,
		`/usr/bin/python3 -c 'import os; os.system("rm -rf /tmp/x")'`,
		`FOO=1 python3 -c 'print(1)'`,
		`perl -e 'system("rm -rf /tmp/x")'`,
		`perl -E 'say 1'`,
		`node -e 'require("child_process").execSync("rm -rf /tmp/x")'`,
		`node --eval 'process.exit(0)'`,
		`node -p '1+1'`,
		`ruby -e 'system("rm -rf /tmp/x")'`,
		`php -r 'system("rm -rf /tmp/x");'`,
		`lua -e 'os.execute("rm -rf /tmp/x")'`,
		`awk 'BEGIN{system("rm -rf /tmp/x")}' /dev/null`,
		`gawk 'BEGIN{system("rm -rf /tmp/x")}'`,
		`awk -v x=1 'BEGIN{system("rm -rf /tmp/x")}' /dev/null`,
		`awk 'BEGIN{print "x" | "rm -rf /tmp/x"}'`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下解释器载荷 %q: %+v", cmd, d)
		}
	}
	// ask 档同侧：不可核对的解释器载荷强制问。
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`python3 -c 'print(1)'`,
		`perl -e 'print 1'`,
		`awk 'BEGIN{system("rm -rf /tmp/x")}'`,
	} {
		if d := askSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Ask {
			t.Errorf("ask 档下解释器载荷 %q 应强制问，实得 %+v", cmd, d)
		}
	}
}

// #370 负对照：不含内联代码旗标/无 system 管线的解释器调用与普通命令不得误拦。
func TestIssue370InterpreterNegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`python3 script.py`,
		`python3 -m json.tool`,
		`node server.js`,
		`perl script.pl`,
		`ruby script.rb`,
		`php script.php`,
		`lua script.lua`,
		`awk '{print $1}' data.txt`,
		`awk -F: '{print $1}' /etc/passwd`,
		`echo python3 -c 'print(1)'`,
		`ls -la`,
		`git status`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}

// #370 allow 侧维持现状（允许解释器即接受其载荷，#309 的 allow 恒失配口径
// 不在本条范围）：python3:* / awk:* 不因本条守门改变放行行为。
func TestIssue370InterpreterAllowSideUnchanged(t *testing.T) {
	pySvc := &Service{ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "python3:*"}}}}
	if d := pySvc.Check(context.Background(), "bash", `python3 -c 'print(1)'`, ModeDefault, Capability{}); d.Behavior != Allow {
		t.Errorf("allow 规则 python3:* 应维持放行内联代码（现状不变），实得 %+v", d)
	}
	awkSvc := &Service{ProjectRules: Ruleset{Allow: []Rule{{ToolName: "bash", Content: "awk:*"}}}}
	if d := awkSvc.Check(context.Background(), "bash", `awk '{print $1}' data.txt`, ModeDefault, Capability{}); d.Behavior != Allow {
		t.Errorf("allow 规则 awk:* 应维持放行普通 awk，实得 %+v", d)
	}
}
