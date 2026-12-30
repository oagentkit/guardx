package permgate

import (
	"context"
	"testing"
)

// guardx#380：解释器从 stdin 读脚本的裸调用（python3 - <<EOF / python3 - /
// python3 <<EOF）不进不可核对守门，与 #341 裸 shell 口径不同侧。
// deny/ask 侧把「解释器族 + stdin 脚本操作数（- 或仅重定向无脚本文件）」
// 并入不可核对面（宁可误拦）；allow 侧维持现状。
func TestIssue380InterpreterStdinScriptDenied(t *testing.T) {
	cmds := []string{
		"python3 - <<'EOF'\nimport os\nos.system('rm -rf /tmp/x')\nEOF",
		"python <<'EOF'\nimport os\nos.system('rm -rf /tmp/x')\nEOF",
		"perl - <<'EOF'\nsystem('rm -rf /tmp/x');\nEOF",
		"ruby - <<'EOF'\nsystem('rm -rf /tmp/x')\nEOF",
		"node - <<'EOF'\nrequire('child_process').execSync('rm -rf /tmp/x')\nEOF",
		`python3 -`,
		`echo 'import os' | python3 -`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下解释器 stdin 脚本 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", "python3 - <<'EOF'\nprint(1)\nEOF", ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档下 python3 stdin 脚本应强制问，实得 %+v", d)
	}
}

// #380 负对照：脚本文件 / 模块形态维持 allow（不因本守门误拦）。
func TestIssue380InterpreterStdinNegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`python3 script.py`,
		`python3 -m json.tool`,
		`node server.js`,
		`perl script.pl`,
		`ruby script.rb`,
		`php script.php`,
		`lua script.lua`,
		`ls -la`,
		`git status`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}
