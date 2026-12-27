package egress

import (
	"context"
	"net"
	"strings"
	"testing"
)

// TestIPv4TranslatedBlockedAllLayers #308 回归：IPv4-translated 形态
// ::ffff:0:0:0/96（RFC 2765）内嵌回环/私网/云元数据/CGNAT 必须在三层判定
// （字面量 CheckHost/CheckHostWith、URL 层 Check/CheckWith、解析层
// CheckHostResolving）全部阻断，与规范 IPv4 写法结论一致。修复前
// unwrap 只认 Is4In6 与 NAT64，本族落入 ipv6Policy 整族放行。
func TestIPv4TranslatedBlockedAllLayers(t *testing.T) {
	cases := []struct {
		name       string
		host       string
		url        string
		wantReason string
		wantAddr   string
	}{
		{"回环", "::ffff:0:127.0.0.1", "http://[::ffff:0:127.0.0.1]/x", "回环地址", "127.0.0.1"},
		{"私网 10/8", "::ffff:0:10.0.0.1", "http://[::ffff:0:10.0.0.1]/x", "私网地址", "10.0.0.1"},
		{"私网 192.168", "::ffff:0:192.168.1.9", "http://[::ffff:0:192.168.1.9]/x", "私网地址", "192.168.1.9"},
		{"云元数据", "::ffff:0:169.254.169.254", "http://[::ffff:0:169.254.169.254]/x", "链路本地地址", "169.254.169.254"},
		{"CGNAT", "::ffff:0:100.64.0.1", "http://[::ffff:0:100.64.0.1]/x", "保留段", "100.64.0.1"},
		{"十六进制写法", "::ffff:0:7f00:1", "http://[::ffff:0:7f00:1]/x", "回环地址", "127.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, err := range []error{
				CheckHost(tc.host),
				CheckHostWith(tc.host, PublicOnly),
				Check(tc.url),
				CheckWith(tc.url, PublicOnly),
				func() error {
					_, err := CheckResolving(context.Background(), tc.url, PublicOnly, nil)
					return err
				}(),
			} {
				if err == nil {
					t.Fatalf("%s/%s 应被阻断（三层任一放行即 ssrf 围栏失守）", tc.host, tc.url)
				}
			}
			_, err := CheckHostResolving(context.Background(), tc.host, PublicOnly, nil)
			be, ok := err.(*BlockedError)
			if !ok {
				t.Fatalf("%s 应为 BlockedError，得 %T/%v", tc.host, err, err)
			}
			if be.Addr != tc.wantAddr {
				t.Fatalf("%s 应还原为 %s 判定，得 Addr=%q", tc.host, tc.wantAddr, be.Addr)
			}
			if !strings.Contains(be.Reason, tc.wantReason) {
				t.Fatalf("%s 命中原因 = %q，应含 %q", tc.host, be.Reason, tc.wantReason)
			}
		})
	}
}

// TestIPv4TranslatedResolverResultBlocked 解析层同样链路：resolver 返回
// translated 形态（或域名解析出该形态）同样按还原后 IPv4 策略阻断。
func TestIPv4TranslatedResolverResultBlocked(t *testing.T) {
	ips := []net.IP{net.ParseIP("::ffff:0:169.254.169.254")}
	if _, err := CheckHostResolving(context.Background(), "translated.test", PublicOnly, stubResolver{ips: ips}); err == nil {
		t.Fatal("解析结果含 translated 元数据地址应阻断")
	}
}
