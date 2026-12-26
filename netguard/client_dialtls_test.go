package netguard

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// tlsDialWithSkipVerify 模拟宿主为自定义 TLS 配置设置的 DialTLSContext：
// 明文 TCP 连上后自己包一层 InsecureSkipVerify 的 TLS 客户端（httptest 自签证书）。
func tlsDialWithSkipVerify(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 2 * time.Second}
	raw, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return tls.Client(raw, &tls.Config{InsecureSkipVerify: true}), nil
}

// TestNewTransportGuardsDialTLS 宿主自带 TLS 拨号器时 HTTPS 出站仍须过守卫
// （guardx#280）：net/http 在 DialTLSContext 非 nil 时只走它、不走 DialContext。
func TestNewTransportGuardsDialTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "REACHED-TARGET")
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	tests := []struct {
		name    string
		base    func() *http.Transport
		allow   Allow
		wantErr bool
	}{
		{
			name: "DialTLSContext",
			base: func() *http.Transport {
				return &http.Transport{DialTLSContext: tlsDialWithSkipVerify}
			},
			allow:   Allow{},
			wantErr: true,
		},
		{
			name: "legacy DialTLS",
			base: func() *http.Transport {
				return &http.Transport{
					DialTLS: func(network, addr string) (net.Conn, error) { //nolint:staticcheck // 覆盖废弃字段正是本用例目的
						return tlsDialWithSkipVerify(context.Background(), network, addr)
					},
				}
			},
			allow:   Allow{},
			wantErr: true,
		},
		{
			name:    "DialContext control",
			base:    func() *http.Transport { return &http.Transport{} },
			allow:   Allow{},
			wantErr: true,
		},
		{
			name: "DialTLSContext allowed loopback",
			base: func() *http.Transport {
				return &http.Transport{DialTLSContext: tlsDialWithSkipVerify}
			},
			allow:   Allow{Loopback: true, Private: true},
			wantErr: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr, err := NewTransport(tc.base(), tc.allow)
			if err != nil {
				t.Fatalf("NewTransport: %v", err)
			}
			// 守卫包装后废弃字段必须清零，避免 net/http 选错字段。
			if tr.DialTLS != nil { //nolint:staticcheck // 断言清理结果
				t.Error("DialTLS 应被清零（已适配到 DialTLSContext）")
			}
			c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			resp, err := c.Get("https://" + host + "/")
			if tc.wantErr {
				if err == nil {
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					t.Fatalf("Allow{}（回环全拒）下请求应被守卫拦截，实际直达目标并拿到响应 body=%q", body)
				}
				if !strings.Contains(err.Error(), "出站目标已拒绝") {
					t.Errorf("拒绝理由应来自拨号层守卫，实得 %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("放行回环时自定义 TLS 拨号路径应正常可达，实得 %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "REACHED-TARGET" {
				t.Errorf("响应体=%q，应为 REACHED-TARGET", body)
			}
		})
	}
}
