package wire

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/oagentkit/guardx/toolfail"
)

// TestOversizeResponseReturnsTypedFailure 响应值超过 MaxFrameBytes 时必须回
// 类型化失败帧（guardx#283），不得静默丢单让子侧等到 ctx 超时；连接仍可用。
func TestOversizeResponseReturnsTypedFailure(t *testing.T) {
	child, parent, cleanup := channelPair()
	defer cleanup()

	big := strings.Repeat("A", MaxFrameBytes+1)
	server := NewServer(parent, func(ctx context.Context, req Request) (Response, error) {
		if req.Tool == "boom" {
			return Response{OK: true, Value: big}, nil
		}
		return Response{OK: true, Value: "ok"}, nil
	})
	go func() { _ = server.Serve(context.Background()) }()

	client := NewClient(child)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Call(ctx, "boom", "{}")
	if err != nil {
		t.Fatalf("超限响应应返回类型化失败帧而不是让子侧超时，实得 %v", err)
	}
	if resp.OK {
		t.Fatal("超限响应不得返回成功")
	}
	if resp.Kind != string(toolfail.ClassPermanent) {
		t.Errorf("分类=%q，应为 %s（重试必然同样超限）", resp.Kind, toolfail.ClassPermanent)
	}
	if !strings.Contains(resp.Error, "单帧上限") {
		t.Errorf("错误信息应说明超出单帧上限，实得 %q", resp.Error)
	}

	// 对照：连接未坏，后续正常调用照常投递。
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	resp2, err := client.Call(ctx2, "fine", "{}")
	if err != nil || !resp2.OK || resp2.Value != "ok" {
		t.Fatalf("连接应保持可用：resp=%+v err=%v", resp2, err)
	}
}
