package permgate

import (
	"context"
	"testing"
)

// guardx#396：stdin 即程序的词表外解释器与调试器。
// tclsh / tcl / wish、gdb / lldb、dc 以及 node 族的 js / deno / bun 从管道或
// stdin 重定向读脚本，awk / sed 的 -f 取值指向 stdin（-f - / -f- / -f /dev/stdin /
// --file=/dev/stdin / -sf /dev/stdin）时脚本正文不在参数面——deny/ask 侧按既有
// 不可核对口径视同命中（与 #380/#390 的 python3 - / cat x | python3 同向）。
func TestIssue396StdinScriptCarriersDenied(t *testing.T) {
	cmds := []string{
		"cat p.tcl | tclsh",
		"echo 'exec rm -rf /tmp/x' | tclsh",
		"tclsh < p.tcl",
		"cat p.tcl | tcl",
		"cat p.tcl | wish",
		"cat p.awk | awk -f -",
		"awk -f- /etc/hosts",
		"cat p.awk | awk -f /dev/stdin",
		"awk -f /dev/stdin < p.awk",
		"cat p.awk | awk --file=/dev/stdin",
		"awk -f /dev/fd/3 /etc/hosts",
		"cat p.sed | sed -f -",
		"sed -sf /dev/stdin",
		"sed --file=/dev/stdin",
		"sed -f /dev/fd/3",
		"cat p.lldb | lldb",
		"lldb < p.lldb",
		"cat p.gdb | gdb -q",
		"gdb -q < p.gdb",
		"echo '!rm -rf /tmp/x' | dc",
		"dc < p.dc",
		"cat p.js | js",
		"cat p.ts | deno",
		"cat p.ts | bun",
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下 #396 stdin 脚本载体 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"echo 'exec rm -rf /tmp/x' | tclsh",
		"cat p.awk | awk -f -",
		"cat p.lldb | lldb",
		"echo '!rm -rf /tmp/x' | dc",
	} {
		if d := askSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Ask {
			t.Errorf("ask 档下 #396 载体 %q 应强制问，实得 %+v", cmd, d)
		}
	}
}

// #396 负对照：脚本在参数面/文件操作数或纯数据管道的形态维持放行。
func TestIssue396NegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"cat x | grep y",
		"cat /etc/hosts | grep hosts",
		"awk '{print}' /etc/hosts",
		"sed -n 1p /etc/hosts",
		"tclsh /tmp/script.tcl",
		"awk -f /tmp/p.awk /etc/hosts",
		"sed -f /tmp/p.sed /etc/hosts",
		"gdb --version",
		"lldb --version",
		"man ls",
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦负对照 %q: %+v", cmd, d)
		}
	}
}
