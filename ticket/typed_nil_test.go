package ticket

import (
	"testing"
	"time"
)

// NewWithBackend 收到 typed-nil Backend（接口非 nil、持有 nil 指针）应与 nil
// 同口径退化为进程内参考实现，不得把 typed-nil 存进 Store 后再在 Put 上 panic。
func TestNewWithBackendTypedNilFallsBackToMemory(t *testing.T) {
	var b *spyBackend
	s := NewWithBackend(b)
	id, _, err := s.Issue(Binding{Subject: "s", Purpose: "p", Target: "t"}, time.Minute)
	if err != nil {
		t.Fatalf("typed-nil 后端应退化为进程内实现，签发却失败: %v", err)
	}
	got, ok := s.Consume(id)
	if !ok || got.Subject != "s" {
		t.Fatalf("退化实现应能正常消费，ok=%v binding=%+v", ok, got)
	}
}
