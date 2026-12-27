package sandbox

import "testing"

// 同档位并列的后端按 ID 字典序取最小者——与 Providers() 排序同口径，
// 不随注册顺序翻转（审计 2026-12-11 遗留）。
func TestResolveTieBreakByID(t *testing.T) {
	reg := NewRegistry()
	for _, id := range []string{"b", "a"} {
		if err := reg.Register(&fakeProvider{id: id, level: LevelProcess}); err != nil {
			t.Fatalf("登记失败: %v", err)
		}
	}
	p, err := reg.Resolve(LevelProcess)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if p.ID() != "a" {
		t.Fatalf("同档位并列应按 ID 字典序选 a（与 Providers 排序一致），实得 %s", p.ID())
	}
}
