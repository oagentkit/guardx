package sandbox

import (
	"strings"
	"testing"
)

// Register 对 typed-nil Provider（接口非 nil、持有 nil 指针）必须返回错误，
// 不得在 p.ID() 上 panic（审计 2026-12-11 遗留；与 invoke.isNilStage 同题）。
func TestRegistryRegisterRejectsTypedNilProvider(t *testing.T) {
	var p *fakeProvider
	err := NewRegistry().Register(p)
	if err == nil {
		t.Fatal("typed-nil Provider 不得登记成功")
	}
	if !strings.Contains(err.Error(), "空后端") {
		t.Fatalf("应报「不能登记空后端」，实得 %v", err)
	}
}
