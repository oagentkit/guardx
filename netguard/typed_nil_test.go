package netguard

import (
	"context"
	"testing"
)

// URLResolver 为 typed-nil 时单跳与链条面都必须回退 net.DefaultResolver，
// 不得在 r.LookupIP 上 panic（已取消的 ctx 让默认解析立即失败，离线可复现）。
func TestResolverTypedNilFallsBackToDefault(t *testing.T) {
	var r *errResolver
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := CheckURLWithResolver(ctx, "https://public.example/x", Allow{}, r); err == nil {
		t.Fatal("已取消的 ctx 应让默认解析失败并报错")
	}
	if err := CheckChainWithResolver(ctx, "https://public.example/start", nil, Allow{}, 0, r); err == nil {
		t.Fatal("链条入口同样应回退默认解析并报错，而不是 panic")
	}
}
