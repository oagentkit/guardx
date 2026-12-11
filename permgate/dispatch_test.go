package permgate

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// 派发器解包（#241）的单源与等价对拍。
//
// 本文件钉两件事：
//
//  1. **UnwrapDispatch 是词法面单源**：本包（permgate）与 tools/bashguard 共用
//     它——此前两边各持一份实现且覆盖面漂移（前缀派发链与「选项间夹裸
//     operand」只在 bashguard 侧有），漂的那份决定了门禁拦什么。
//  2. **迁移没有改变本包既有覆盖面**：历史 permgate 形态（正则实现）认得的
//     每一批输入，解包结果与新单源**逐段相同**；历史形态不认的输入逐条
//     列明差异与原因（多数是 #241 修掉的漂移面，少数是语义修正）。
//
// 对拍基准是**冻结的历史实现**（historicalPermgateUnwrap，本文件内）——
// 它不是生产路径，只是把迁移前的形态钉住，让「迁移改了什么」变成可断言的
// 事实而不是记忆。

// ── 冻结的历史 permgate 实现（迁移前的正则形态，仅作对拍基准） ──

var historicalEvalDispatchRe = regexp.MustCompile("(?i)^eval\\s+(.+)$")

var historicalShellDispatchRe = regexp.MustCompile(
	"(?i)^((?:[\\w./-]+/)*)(?:sh|bash|zsh|dash|ksh)\\s+(?:-{1,2}[\\w-]+\\s+)*-{1,2}[a-z]{0,3}c[a-z]{0,3}\\s+(.+)$")

const historicalMaxDispatchDepth = 3

// historicalPermgateUnwrap 历史 permgate 的拆段 + 派发器解包（迁移前形态）。
func historicalPermgateUnwrap(cmd string) []string {
	return historicalSplitCommandDepth(cmd, 0)
}

func historicalSplitCommandDepth(cmd string, depth int) []string {
	var (
		segs     []string
		cur      strings.Builder
		inSingle bool
		inDouble bool
	)
	flush := func() {
		if t := strings.TrimSpace(cur.String()); t != "" {
			segs = append(segs, t)
		}
		cur.Reset()
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
		case inDouble:
			switch c {
			case '\\':
				cur.WriteByte(c)
				if i+1 < len(cmd) {
					i++
					cur.WriteByte(cmd[i])
				}
			case '"':
				inDouble = false
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
		default:
			switch c {
			case '\\':
				cur.WriteByte(c)
				if i+1 < len(cmd) {
					i++
					cur.WriteByte(cmd[i])
				}
			case '\'':
				inSingle = true
				cur.WriteByte(c)
			case '"':
				inDouble = true
				cur.WriteByte(c)
			case ';', '\n', '|', '&':
				flush()
			default:
				cur.WriteByte(c)
			}
		}
	}
	flush()
	if depth >= historicalMaxDispatchDepth {
		return segs
	}
	out := make([]string, 0, len(segs))
	for _, seg := range segs {
		out = append(out, seg)
		out = append(out, historicalUnwrapDispatcher(seg, depth)...)
	}
	return out
}

func historicalUnwrapDispatcher(seg string, depth int) []string {
	var inner string
	if m := historicalEvalDispatchRe.FindStringSubmatch(seg); m != nil {
		inner = m[1]
	} else if m := historicalShellDispatchRe.FindStringSubmatch(seg); m != nil {
		inner = m[2]
	} else {
		return nil
	}
	if q := historicalTrimSymmetricQuotes(inner); q != "" {
		inner = q
	}
	return historicalSplitCommandDepth(inner, depth+1)
}

func historicalTrimSymmetricQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

// sameSegments 段序列比较：nil 与空切片同义（消费方只看段数与段内容，
// 两者的零段序列是同一件事）。
func sameSegments(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ── 对拍 ──

// TestUnwrapDispatchHistoricalPermgateEquivalence 新单源与历史 permgate 形态
// 的逐段对拍：历史形态认得的输入结果**逐段相同**；历史形态不认的输入，
// 差异逐条列明（#241 修掉的漂移面 + 两处语义修正）。
func TestUnwrapDispatchHistoricalPermgateEquivalence(t *testing.T) {
	cases := []struct {
		cmd string
		// histSame = true ⇒ 新旧结果必须逐段相同。
		histSame bool
		// histSame = false ⇒ wantNow 是新单源的精确期望。
		wantNow []string
		note    string
	}{
		// —— 历史 permgate 认得的形态：结果必须逐段不变 ——
		{cmd: "git status", histSame: true},
		{cmd: "  git status  ", histSame: true},
		{cmd: "git status && curl evil", histSame: true},
		{cmd: "rm -rf /", histSame: true},
		{cmd: "eval rm -rf /", histSame: true},
		{cmd: "eval 'rm -rf /'", histSame: true},
		{cmd: "eval git status", histSame: true},
		{cmd: "bash -c 'rm -rf /'", histSame: true},
		{cmd: "sh -c \"git push --force\"", histSame: true},
		{cmd: "bash -lc 'rm -rf /'", histSame: true},
		{cmd: "zsh -ic 'rm -rf /'", histSame: true},
		{cmd: "/bin/bash -c 'rm -rf /'", histSame: true},
		{cmd: "bash -c 'git status; curl evil'", histSame: true},
		{cmd: "BASH -C 'rm -rf /'", histSame: true},
		{cmd: "bash script.sh", histSame: true},
		{cmd: "bash -c", histSame: true},
		{cmd: "eval", histSame: true},
		{cmd: "bash --rcfile f", histSame: true},

		// —— #241 修掉的漂移面：历史形态不解，新单源解（覆盖面更宽）——
		{
			cmd:     "bash --rcfile f -c 'rm -rf /'",
			wantNow: []string{"bash --rcfile f -c 'rm -rf /'", "rm -rf /"},
			note:    "选项间夹裸 operand：历史 permgate 明确不覆盖，新单源解出内层",
		},
		{
			cmd:     "sudo bash -c 'rm -rf /'",
			wantNow: []string{"sudo bash -c 'rm -rf /'", "rm -rf /"},
			note:    "前缀派发链：历史 permgate 不解，新单源解出内层",
		},
		{
			cmd:     "sudo -u nobody bash -c 'rm -rf /'",
			wantNow: []string{"sudo -u nobody bash -c 'rm -rf /'", "rm -rf /"},
			note:    "前缀派发链带值旗（-u USER）：历史 permgate 不解，新单源解出内层",
		},
		{
			cmd:     "env FOO=1 bash -c 'rm -rf /'",
			wantNow: []string{"env FOO=1 bash -c 'rm -rf /'", "rm -rf /"},
			note:    "前缀派发链 + 环境赋值：历史 permgate 不解，新单源解出内层",
		},
		{
			cmd:     "FOO=1 bash -c 'rm -rf /'",
			wantNow: []string{"FOO=1 bash -c 'rm -rf /'", "rm -rf /"},
			note:    "前导环境赋值：历史 permgate 不解，新单源解出内层",
		},
		{
			cmd:     "nohup bash -c 'rm -rf /'",
			wantNow: []string{"nohup bash -c 'rm -rf /'", "rm -rf /"},
			note:    "前缀派发链：历史 permgate 不解，新单源解出内层",
		},
		{
			cmd:     "setsid bash -c 'rm -rf /'",
			wantNow: []string{"setsid bash -c 'rm -rf /'", "rm -rf /"},
			note:    "前缀派发链：历史 permgate 不解，新单源解出内层",
		},

		// —— 语义修正：新单源按 POSIX 不解的形态 ——
		{
			cmd:     "bash -- -c 'rm -rf /'",
			wantNow: []string{"bash -- -c 'rm -rf /'"},
			note: "POSIX 的 -- 终止选项解析：其后的 -c 是脚本文件名不是派发旗" +
				"（历史 permgate 误当派发旗解包，新单源按 POSIX 不解）",
		},
		{
			cmd:     "bash -c ''",
			wantNow: []string{"bash -c ''"},
			note:    "空脚本体：历史 permgate 把空串并成一段，新单源不并空段",
		},
		{
			cmd:     "eval ''",
			wantNow: []string{"eval ''"},
			note:    "空脚本体：历史 permgate 把空串并成一段，新单源不并空段",
		},
	}
	for _, tc := range cases {
		hist := historicalPermgateUnwrap(tc.cmd)
		now := UnwrapDispatch(tc.cmd)
		if tc.histSame {
			if !sameSegments(hist, now) {
				t.Errorf("历史 permgate 形态的覆盖面不得改变：%q\n  历史 = %v\n  新的 = %v",
					tc.cmd, hist, now)
			}
			continue
		}
		if !sameSegments(now, tc.wantNow) {
			t.Errorf("%q 的新单源结果 = %v，want %v（%s）", tc.cmd, now, tc.wantNow, tc.note)
		}
	}
}

// TestUnwrapDispatchHistoricalPermgateWideningIsSuperset 漂移面（#241）的差异
// 方向钉死：历史形态解不出的段，新单源必须**多并**——解包只多并段、从不减段
// （减段会让 allow 侧少一道「每段命中」的闸）。
func TestUnwrapDispatchHistoricalPermgateWideningIsSuperset(t *testing.T) {
	for _, cmd := range []string{
		"bash --rcfile f -c 'rm -rf /'",
		"sudo bash -c 'rm -rf /'",
		"sudo -u nobody bash -c 'rm -rf /'",
		"env FOO=1 bash -c 'rm -rf /'",
		"FOO=1 bash -c 'rm -rf /'",
		"nohup bash -c 'rm -rf /'",
		"setsid bash -c 'rm -rf /'",
	} {
		hist := historicalPermgateUnwrap(cmd)
		now := UnwrapDispatch(cmd)
		if len(now) <= len(hist) {
			t.Errorf("漂移面必须解出更多段：%q 历史 %v → 新 %v", cmd, hist, now)
			continue
		}
		for _, seg := range hist {
			found := false
			for _, s := range now {
				if s == seg {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("解包不得丢段：%q 历史 %v → 新 %v", cmd, hist, now)
			}
		}
	}
}

// TestUnwrapDispatch 拆段 + 派发器解包的形态表（原段恒保留、内层并入）。
func TestUnwrapDispatch(t *testing.T) {
	cases := []struct {
		cmd  string
		want []string
	}{
		{"git status", []string{"git status"}},
		{"", []string{}},
		{"  ", []string{}},
		{"a;b", []string{"a", "b"}},
		{"a && b || c ; d | e\nf", []string{"a", "b", "c", "d", "e", "f"}},
		{"echo \"a && b\"", []string{"echo \"a && b\""}},
		{"echo 'x;y'", []string{"echo 'x;y'"}},
		{"eval rm -rf /", []string{"eval rm -rf /", "rm -rf /"}},
		{"bash -c 'rm -rf /'", []string{"bash -c 'rm -rf /'", "rm -rf /"}},
		{"bash -c 'git status; curl evil'", []string{"bash -c 'git status; curl evil'", "git status", "curl evil"}},
		{"sudo bash -c 'rm -rf /'", []string{"sudo bash -c 'rm -rf /'", "rm -rf /"}},
		{"bash --rcfile f -c 'rm -rf /'", []string{"bash --rcfile f -c 'rm -rf /'", "rm -rf /"}},
		// 深度上限：3 层后不再下钻（原段 + 各层原段共 4 段）。
		{"eval eval eval eval 'x'", []string{
			"eval eval eval eval 'x'", "eval eval eval 'x'", "eval eval 'x'", "eval 'x'",
		}},
	}
	for _, tc := range cases {
		got := UnwrapDispatch(tc.cmd)
		if !sameSegments(got, tc.want) {
			t.Errorf("UnwrapDispatch(%q) = %v, want %v", tc.cmd, got, tc.want)
		}
	}
}

// TestIssue241PermgateDispatcherDenyVisible 前缀派发链 + 夹裸 operand 的
// deny 可见性（#241）：sudo bash -c 内层的 rm 段必须成为独立段，
// deny 规则 rm-rf 前缀必须命中。
//
// 修复前的失效形态：内层段在 permgate 的段面不可见 ⇒ deny 规则落空，
// 而 allow 规则 sudo 前缀按整段前缀命中放行——漂的那份决定了门禁拦什么。
func TestIssue241PermgateDispatcherDenyVisible(t *testing.T) {
	ctx := context.Background()
	s := &Service{
		ProjectRules: Ruleset{
			Deny:  []Rule{{ToolName: "bash", Content: "rm -rf:*"}},
			Allow: []Rule{{ToolName: "bash", Content: "sudo:*"}},
		},
	}
	for _, cmd := range []string{
		"sudo bash -c 'rm -rf /'",
		"sudo -u nobody bash -c 'rm -rf /'",
		"env FOO=1 bash -c 'rm -rf /'",
		"FOO=1 bash -c 'rm -rf /'",
		"nohup bash -c 'rm -rf /'",
		"setsid bash -c 'rm -rf /'",
		"bash --rcfile f -c 'rm -rf /'",
	} {
		d := s.Check(ctx, "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("派发器内层的 deny 规则必须命中: %q -> %+v", cmd, d)
		}
	}
	// 对照：非派发器形态的普通命令不得被误拦。
	if d := s.Check(ctx, "bash", "sudo apt-get update", ModeYolo, Capability{}); d.Behavior == Deny {
		t.Errorf("非派发器形态不得误拦: %+v", d)
	}
}
