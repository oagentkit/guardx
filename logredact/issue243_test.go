package logredact

import (
	"strings"
	"testing"
)

// guardx#243 回归钉：Masker 的容量上限与重置出口。
//
// 判据两面：
//   - 重置面：Reset 后旧令牌不再可回填（表已清空），且**不撞号**——新令牌接着
//     往上数，绝不从 «T1» 重新开始（撞号会把旧文本回填成另一个原文）；
//   - 容量面：超出上限的原文不入表、用 overflowToken 掩码、原文不驻留
//     （不可 Restore），且溢出可观测。
func TestMaskerResetClearsStateWithoutTokenReuse(t *testing.T) {
	m := NewMasker()
	tok := m.Mask("10.0.0.1")
	if tok != "«T1»" {
		t.Fatalf("首次掩码 = %q，want «T1»", tok)
	}
	if got := m.Restore(tok); got != "10.0.0.1" {
		t.Fatalf("Reset 前回填 = %q，want 10.0.0.1", got)
	}
	m.Reset()
	// 旧令牌不再可回填（表已清空 ⇒ 未知令牌原样保留）。
	if got := m.Restore(tok); got != tok {
		t.Fatalf("Reset 后回填旧令牌 = %q，want 原样保留 %q", got, tok)
	}
	// 令牌序号不回收：新令牌接着往上数，不撞号。
	tok2 := m.Mask("10.0.0.1")
	if tok2 == tok {
		t.Fatalf("Reset 后重新掩码同一原文得 %q——撞号会把旧文本回填成另一个原文", tok2)
	}
	if tok2 != "«T2»" {
		t.Fatalf("Reset 后新令牌 = %q，want «T2»（序号不回收）", tok2)
	}
	if got := m.Restore(tok2); got != "10.0.0.1" {
		t.Fatalf("Reset 后回填新令牌 = %q，want 10.0.0.1", got)
	}
}

// TestMaskerResetClearsSecrets 显式注册的凭据也随 Reset 清空——否则「重置
// 出口」只清了动态面，原文照样永久驻留。
func TestMaskerResetClearsSecrets(t *testing.T) {
	m := NewMasker()
	tok := m.AddSecret("s3cret-host")
	if got := m.Restore(tok); got != "s3cret-host" {
		t.Fatalf("回填 = %q，want s3cret-host", got)
	}
	m.Reset()
	if got := m.Restore(tok); got != tok {
		t.Fatalf("Reset 后回填显式凭据令牌 = %q，want 原样保留 %q", got, tok)
	}
}

// TestMaskerCapacityLimitOverflowToken 容量上限：超限的原文不入表、用
// overflowToken 掩码（原文不驻留 ⇒ 不可 Restore），前 N 条照常回填。
func TestMaskerCapacityLimitOverflowToken(t *testing.T) {
	m := NewMaskerWithLimit(2)
	t1 := m.Mask("10.0.0.1")
	t2 := m.Mask("10.0.0.2")
	t3 := m.Mask("10.0.0.3")
	if t1 == overflowToken || t2 == overflowToken {
		t.Fatalf("上限内的条目不该用溢出令牌：t1=%q t2=%q", t1, t2)
	}
	if t3 != overflowToken {
		t.Fatalf("超限条目 = %q，want %q", t3, overflowToken)
	}
	if got := m.Restore(t1); got != "10.0.0.1" {
		t.Fatalf("回填上限内条目 = %q，want 10.0.0.1", got)
	}
	// 溢出条目原文未驻留 ⇒ 回填原样保留（不猜、不误回填）。
	if got := m.Restore(t3); got != overflowToken {
		t.Fatalf("回填溢出条目 = %q，want 原样保留 %q", got, overflowToken)
	}
	if m.OverflowCount() != 1 {
		t.Fatalf("OverflowCount = %d，want 1", m.OverflowCount())
	}
	// 溢出计数随 Reset 清零。
	m.Reset()
	if m.OverflowCount() != 0 {
		t.Fatalf("Reset 后 OverflowCount = %d，want 0", m.OverflowCount())
	}
}

// TestMaskerExplicitSecretNotLimited 显式注册（AddSecret）不受容量上限约束：
// 宿主声明要掩的串必须真的被掩掉——「满了就不掩」等于把原文放出去。
func TestMaskerExplicitSecretNotLimited(t *testing.T) {
	m := NewMaskerWithLimit(1)
	m.Mask("10.0.0.1")
	tok := m.AddSecret("s3cret-host")
	if tok == overflowToken {
		t.Fatalf("显式注册被容量上限挡下（=%q）——宿主声明要掩的串必须真的被掩", tok)
	}
	if got := m.Restore(tok); got != "s3cret-host" {
		t.Fatalf("回填显式凭据 = %q，want s3cret-host", got)
	}
	masked := m.Mask("host=s3cret-host")
	if strings.Contains(masked, "s3cret-host") {
		t.Fatalf("显式凭据原文泄漏：%q", masked)
	}
}

// TestMaskerUnlimitedWhenLimitNonPositive 上限≤0 = 不限（宿主显式关掉容量
// 约束的出口）。
func TestMaskerUnlimitedWhenLimitNonPositive(t *testing.T) {
	m := NewMaskerWithLimit(0)
	for i := 0; i < 50; i++ {
		m.Mask("10.0.0." + string(rune('0'+i%10)))
	}
	if m.OverflowCount() != 0 {
		t.Fatalf("不限时不该有溢出条目，OverflowCount = %d", m.OverflowCount())
	}
}

// TestMaskerDefaultBehaviorUnchanged 既有脱敏/Restore 行为逐字不变：同一原文
// 恒同令牌、掩码形态不变、未知令牌原样保留。
func TestMaskerDefaultBehaviorUnchanged(t *testing.T) {
	m := NewMasker()
	a := m.Mask("192.168.1.10")
	b := m.Mask("192.168.1.10")
	if a != b || a != "«T1»" {
		t.Fatalf("同址恒同令牌被破坏：a=%q b=%q", a, b)
	}
	if got := m.Restore("host «T1» ok"); got != "host 192.168.1.10 ok" {
		t.Fatalf("回填 = %q", got)
	}
	if got := m.Restore("unknown «T9»"); got != "unknown «T9»" {
		t.Fatalf("未知令牌被回填 = %q", got)
	}
}
