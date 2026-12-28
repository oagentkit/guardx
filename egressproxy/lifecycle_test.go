package egressproxy_test

import (
	"context"
	"errors"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/oagentkit/guardx/egressproxy"
)

// lifecycleProxy 构造一个放行全部主机的代理（只验证生命周期，不验证目标策略）。
func lifecycleProxy(t *testing.T) *egressproxy.Proxy {
	t.Helper()
	px, err := egressproxy.New(egressproxy.Policy{AllowHosts: []string{"*"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return px
}

// proxyHost 从 Start 返回的地址（http://127.0.0.1:port）取 host:port。
func proxyHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("解析代理地址 %q: %v", raw, err)
	}
	return u.Host
}

// dialProxy 尝试连接代理监听器；返回 nil 表示监听器仍在接受连接。
func dialProxy(t *testing.T, raw string) error {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyHost(t, raw), time.Second)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// guardx#355：Start 二次调用不得静默覆盖并孤儿化首个 server——必须拒绝，
// 且 Close 仍能关掉首个（也是唯一被管理的）监听器。
func TestProxySecondStartRejected(t *testing.T) {
	px := lifecycleProxy(t)
	t.Cleanup(func() { _ = px.Close(context.Background()) })

	first, err := px.Start()
	if err != nil {
		t.Fatalf("首次 Start: %v", err)
	}
	if err := dialProxy(t, first); err != nil {
		t.Fatalf("首次 Start 后代理不可达: %v", err)
	}

	second, err := px.Start()
	if !errors.Is(err, egressproxy.ErrAlreadyStarted) {
		t.Fatalf("二次 Start 必须返回 ErrAlreadyStarted，实得 err=%v addr=%q", err, second)
	}
	if second != "" {
		t.Fatalf("二次 Start 被拒时不得返回地址，实得 %q", second)
	}
	if got := "http://" + px.Addr(); got != first {
		t.Fatalf("被拒的二次 Start 不得改变监听地址：原 %q 现 %q", first, got)
	}

	if err := px.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := dialProxy(t, first); err == nil {
		t.Fatalf("Close 后首个监听器仍接受连接（%s）", first)
	}
	if got := px.Addr(); got != "" {
		t.Fatalf("Close 后 Addr 应为空，实得 %q", got)
	}
}

// guardx#355：Close 之后 Proxy 已燃尽，Start 必须拒绝（单次生命周期）。
func TestProxyStartAfterCloseRejected(t *testing.T) {
	px := lifecycleProxy(t)

	first, err := px.Start()
	if err != nil {
		t.Fatalf("首次 Start: %v", err)
	}
	if err := px.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	addr, err := px.Start()
	if !errors.Is(err, egressproxy.ErrClosed) {
		t.Fatalf("Close 后 Start 必须返回 ErrClosed，实得 err=%v addr=%q", err, addr)
	}
	if addr != "" {
		t.Fatalf("Close 后 Start 被拒时不得返回地址，实得 %q", addr)
	}
	if err := dialProxy(t, first); err == nil {
		t.Fatalf("Close 后 Start 被拒但监听器仍存活（%s）", first)
	}
}

// guardx#356：Close 先于 Start 时必须封死后续 Start——否则 Close 返回成功，
// 监听器却在之后才起来（关停契约失效）。
func TestProxyCloseBeforeStartBlocksLaterStart(t *testing.T) {
	px := lifecycleProxy(t)

	if err := px.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	addr, err := px.Start()
	if !errors.Is(err, egressproxy.ErrClosed) {
		t.Fatalf("Close 先于 Start 时 Start 必须返回 ErrClosed，实得 err=%v addr=%q", err, addr)
	}
	if addr != "" {
		t.Fatalf("Start 被拒时不得返回地址，实得 %q", addr)
	}
	if got := px.Addr(); got != "" {
		t.Fatalf("未启动且已关闭时 Addr 应为空，实得 %q", got)
	}
}

// guardx#356：Start 与 Close 并发——不得有数据竞争；无论谁先落地，
// 两者都返回后都不得有存活监听器（Start 要么 ErrClosed，要么返回地址已失效）。
func TestProxyStartCloseConcurrentNoRaceNoSurvivor(t *testing.T) {
	const rounds = 60
	for i := 0; i < rounds; i++ {
		px := lifecycleProxy(t)
		gate := make(chan struct{})
		var wg sync.WaitGroup
		var startedAddr string
		var startErr, closeErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-gate
			startedAddr, startErr = px.Start()
		}()
		go func() {
			defer wg.Done()
			<-gate
			closeErr = px.Close(context.Background())
		}()
		close(gate)
		wg.Wait()

		if closeErr != nil {
			t.Fatalf("轮 %d: Close: %v", i, closeErr)
		}
		switch {
		case startErr == nil:
			if startedAddr == "" {
				t.Fatalf("轮 %d: Start 成功但地址为空", i)
			}
			if err := dialProxy(t, startedAddr); err == nil {
				t.Fatalf("轮 %d: Close 已返回但监听器仍存活（%s）", i, startedAddr)
			}
		case errors.Is(startErr, egressproxy.ErrClosed):
			if startedAddr != "" {
				t.Fatalf("轮 %d: Start 被拒时不得返回地址，实得 %q", i, startedAddr)
			}
		default:
			t.Fatalf("轮 %d: 并发 Close 下 Start 只允许 nil 或 ErrClosed，实得 %v", i, startErr)
		}
		if err := px.Close(context.Background()); err != nil {
			t.Fatalf("轮 %d: 二次 Close 必须幂等返回 nil，实得 %v", i, err)
		}
	}
}

// guardx#356：Addr 与 Start/Close 并发——不得有数据竞争；Close 之后 Addr 为空。
func TestProxyAddrConcurrentWithStartClose(t *testing.T) {
	const rounds = 60
	for i := 0; i < rounds; i++ {
		px := lifecycleProxy(t)
		gate := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-gate
			_, _ = px.Start()
		}()
		go func() {
			defer wg.Done()
			<-gate
			_ = px.Close(context.Background())
		}()
		go func() {
			defer wg.Done()
			<-gate
			for j := 0; j < 100; j++ {
				_ = px.Addr()
			}
		}()
		close(gate)
		wg.Wait()

		if got := px.Addr(); got != "" {
			t.Fatalf("轮 %d: Close 后 Addr 应为空，实得 %q", i, got)
		}
	}
}
