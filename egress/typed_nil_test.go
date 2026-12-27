package egress

import (
	"context"
	"testing"
)

// CheckHostResolving 的 Resolver 参数为 typed-nil（接口非 nil、持有 nil 指针）
// 时必须按「未注入解析器」回退 net.DefaultResolver，不得在 r.LookupIP 上 panic。
// 用已取消的 ctx 让默认解析器立即失败（离线可复现，不依赖真实 DNS）。
func TestCheckHostResolvingTypedNilResolverFallsBackToDefault(t *testing.T) {
	var r *stubResolver
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := CheckHostResolving(ctx, "public.example", Policy{}, r)
	if err == nil {
		t.Fatal("已取消的 ctx 应让默认解析失败并按 fail-closed 返回错误")
	}
}
