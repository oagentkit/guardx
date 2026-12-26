package ticket

import (
	"testing"
	"time"
)

// TestIssueRejectsNonPositiveTTL ttl<=0 必须在签发构造期 fail-fast（guardx#279）：
// 返回错误、不生成 id、不写 Backend（Len 不变）。
func TestIssueRejectsNonPositiveTTL(t *testing.T) {
	b := Binding{Subject: "s", Purpose: "p", Target: "t"}
	for _, ttl := range []time.Duration{0, -time.Second, -time.Nanosecond} {
		t.Run(ttl.String(), func(t *testing.T) {
			s := New()
			id, exp, err := s.Issue(b, ttl)
			if err == nil {
				t.Fatalf("ttl=%v 应报错，实得 id=%q exp=%v", ttl, id, exp)
			}
			if id != "" {
				t.Errorf("失败时不得生成 id，实得 %q", id)
			}
			if !exp.IsZero() {
				t.Errorf("失败时过期时刻应为零值，实得 %v", exp)
			}
			if n := s.Len(); n != 0 {
				t.Errorf("失败时不得写入 Backend（Len=%d）", n)
			}
		})
	}
}

// TestIssueStrictRejectsNonPositiveTTL IssueStrict 同样拒绝非正 TTL。
func TestIssueStrictRejectsNonPositiveTTL(t *testing.T) {
	b := Binding{Subject: "s", Purpose: "p", Target: "t"}
	for _, ttl := range []time.Duration{0, -time.Minute} {
		s := New()
		id, exp, err := s.IssueStrict(b, ttl)
		if err == nil || id != "" || !exp.IsZero() {
			t.Fatalf("ttl=%v 应报错且不产生 id/exp，实得 id=%q exp=%v err=%v", ttl, id, exp, err)
		}
		if n := s.Len(); n != 0 {
			t.Errorf("失败时不得写入 Backend（Len=%d）", n)
		}
	}
}

// TestIssuePositiveTTLStillWorks 正 TTL 的正常签发/消费路径不变。
func TestIssuePositiveTTLStillWorks(t *testing.T) {
	s := New()
	b := Binding{Subject: "s", Purpose: "p", Target: "t"}
	id, exp, err := s.IssueStrict(b, time.Minute)
	if err != nil {
		t.Fatalf("正 TTL 应签发成功: %v", err)
	}
	if id == "" || exp.IsZero() {
		t.Fatalf("应返回 id 与过期时刻，实得 id=%q exp=%v", id, exp)
	}
	got, ok := s.Consume(id)
	if !ok {
		t.Fatal("正 TTL 签发的票据应可消费")
	}
	if got != b {
		t.Errorf("消费返回绑定=%+v，应为 %+v", got, b)
	}
}
