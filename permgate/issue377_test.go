package permgate

import (
	"context"
	"testing"
)

// guardx#377：解释器词表外的「内联代码/元命令」载体（osascript/expect/sqlite3/
// psql/pwsh/Rscript/julia/gnuplot）载荷不在 shell 段面，deny/ask 侧按 #370 同
// 口径 fail-closed（不可核对 → 视同命中）。词表是白名单，新载体需在
// interpreterFamily 显式登记。
func TestIssue377InterpreterWordlistExtendedDenied(t *testing.T) {
	cmds := []string{
		`osascript -e 'do shell script "rm -rf /tmp/x"'`,
		`expect -c 'exec rm -rf /tmp/x'`,
		`sqlite3 /tmp/t.db '.shell rm -rf /tmp/x'`,
		`psql -c '\! rm -rf /tmp/x'`,
		`pwsh -Command 'rm -r -f /tmp/x'`,
		`Rscript -e 'system("rm -rf /tmp/x")'`,
		"julia -e 'run(`rm -rf /tmp/x`)'",
		`gnuplot -e 'system("rm -rf /tmp/x")'`,
		`sudo osascript -e 'do shell script "rm -rf /tmp/x"'`,
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下解释器/元命令载荷 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	if d := askSvc.Check(context.Background(), "bash", `osascript -e 'do shell script "rm -rf /tmp/x"'`, ModeDefault, Capability{}); d.Behavior != Ask {
		t.Fatalf("ask 档下 osascript -e 应强制问，实得 %+v", d)
	}
}

// #377 负对照：脚本文件形态与普通命令不因本守门误拦。
func TestIssue377InterpreterWordlistNegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		`osascript script.scpt`,
		`expect script.exp`,
		`sqlite3 /tmp/t.db 'select 1'`,
		`psql -f script.sql`,
		`pwsh script.ps1`,
		`Rscript script.R`,
		`julia script.jl`,
		`gnuplot script.gp`,
		`ls -la`,
		`git status`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦 %q: %+v", cmd, d)
		}
	}
}
