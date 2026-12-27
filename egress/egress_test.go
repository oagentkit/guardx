package egress

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckHostBlocked(t *testing.T) {
	blocked := []struct{ host, wantReason string }{
		{"localhost", "localhost 域"},
		{"LOCALHOST", "localhost 域"},
		{"api.localhost.", "localhost 域"}, // 尾点归一
		{"127.0.0.1", "回环地址"},
		{"0.0.0.0", "未指定地址"},
		{"0.1.2.3", "保留段"},       // "this network" 段内非全零（#2）
		{"0.255.255.255", "保留段"}, // 同段上界（#2）
		{"10.1.2.3", "私网地址"},
		{"172.16.0.1", "私网地址"},
		{"192.168.1.1", "私网地址"},
		{"169.254.169.254", "链路本地地址"}, // 云元数据端点
		{"224.0.0.1", "组播地址"},
		{"255.255.255.255", "保留段"},
		{"100.64.0.1", "保留段"},
		{"198.18.5.5", "保留段"}, // benchmark
		{"192.0.2.1", "保留段"},
		{"240.1.2.3", "保留段"},
		{"::1", "回环地址"},
		{"::", "未指定地址"},
		{"fe80::1", "链路本地地址"},
		{"fd00::1", "唯一本地地址"},
		{"2001:db8::1", "special-use"},
		{"2002:0808:0808::1", "special-use"}, // 6to4
		{"64:ff9b:1::1", "special-use"},      // NAT64 本地 use 段
		{"100::1", "special-use"},
		// IPv4-mapped IPv6 还原后套 IPv4 策略（逃逸路径）
		{"::ffff:127.0.0.1", "回环地址"},
		{"::ffff:169.254.169.254", "链路本地地址"},
		{"::ffff:0.1.2.3", "保留段"}, // 0.0.0.0/8 的 mapped 形态（#2）
		{"[::FFFF:10.0.0.1]", "私网地址"},
		// IPv4-translated（::ffff:0:0:0/96）还原后套 IPv4 策略（guardx#308）
		{"::ffff:0:127.0.0.1", "回环地址"},
		{"::ffff:0:10.0.0.1", "私网地址"},
		{"::ffff:0:169.254.169.254", "链路本地地址"},
		{"::ffff:0:100.64.0.1", "保留段"},
		// NAT64 well-known prefix 还原
		{"64:ff9b::7f00:1", "回环地址"},      // 127.0.0.1
		{"64:ff9b::a00:1", "私网地址"},       // 10.0.0.1
		{"64:ff9b::a9fe:a9fe", "链路本地地址"}, // 169.254.169.254
		{"64:ff9b::0.1.2.3", "保留段"},      // 0.0.0.0/8 的 NAT64 形态（#2）
	}
	for _, tc := range blocked {
		err := CheckHost(tc.host)
		if err == nil {
			t.Errorf("%s 应被阻断", tc.host)
			continue
		}
		var be *BlockedError
		if !errors.As(err, &be) {
			t.Errorf("%s 应为 BlockedError，得 %T", tc.host, err)
			continue
		}
		if !strings.Contains(be.Reason, tc.wantReason) {
			t.Errorf("%s 命中原因 %q 不含 %q", tc.host, be.Reason, tc.wantReason)
		}
	}
}

func TestCheckHostAllowed(t *testing.T) {
	allowed := []string{
		"example.com", // 域名不 preflight
		"EXAMPLE.com.",
		"sub.example.co.uk",
		"8.8.8.8",
		"1.1.1.1",
		"1.0.0.0", // 紧邻 0.0.0.0/8 上界的首地址：防「补段」补成 /7
		"93.184.216.34",
		"2606:4700::1111",      // 公网 IPv6（Cloudflare DNS）
		"::ffff:8.8.8.8",       // 映射回公网 IPv4
		"64:ff9b::808:808",     // NAT64 回公网 IPv4（8.8.8.8）
		"2001:4860:4860::8888", // 公网 IPv6（Google DNS）
	}
	for _, h := range allowed {
		if err := CheckHost(h); err != nil {
			t.Errorf("%s 不应被阻断: %v", h, err)
		}
	}
}

func TestCheckURLForms(t *testing.T) {
	blocked := []string{
		"http://localhost:8080/admin",
		"http://127.0.0.1:9090/metrics",
		"http://[::1]:8080/x",
		"https://10.0.0.1/path?q=1",
		"http://metadata.google.internal/", // .internal 不是 localhost——域名放行？
	}
	for _, u := range blocked[:4] {
		if err := Check(u); err == nil {
			t.Errorf("%s 应被阻断", u)
		}
	}
	// 普通内网域名不在字面量围栏范围（无 DNS preflight，取舍见包注释）
	if err := Check(blocked[4]); err != nil {
		t.Errorf("域名不在字面量围栏范围: %v", err)
	}
	if err := Check("https://example.com/docs"); err != nil {
		t.Errorf("公网 URL 不应被阻断: %v", err)
	}
	if err := Check("http://[::ffff:192.168.0.1]:8080/"); err == nil {
		t.Error("映射私网 IPv6 应被阻断")
	}
}

func TestCheckInvalidInput(t *testing.T) {
	if err := Check("://bad url"); err == nil || !strings.Contains(err.Error(), "解析失败") {
		t.Errorf("非法 URL 应 fail-closed: %v", err)
	}
	if err := CheckHost(""); err == nil {
		t.Error("空 host 应 fail-closed")
	}
	if err := CheckHost("  "); err == nil {
		t.Error("空白 host 应 fail-closed")
	}
}

// TestCheckSchemeAllowlist 回归（#61）：scheme 走白名单而非黑名单——凡有
// host 的非 http(s) scheme（file/gopher/ftp/ws…）与空 scheme（相对 URL）
// 一律拒绝。此前 gopher://evil.test/ 这类 URL 走「域名不解析→放行」分支，
// SSRF 围栏整段不生效。
func TestCheckSchemeAllowlist(t *testing.T) {
	blocked := []string{
		"file://localhost/etc/passwd", // 有 host 的 file 形态
		"gopher://evil.test/_FLUSHALL",
		"ftp://corp.example/pub",
		"ws://evil.test/socket",
		"example.com/relative", // 空 scheme（相对 URL）
	}
	for _, u := range blocked {
		if err := Check(u); err == nil {
			t.Errorf("%s 非 http(s) scheme 应阻断", u)
			continue
		}
		if _, ok := errors.AsType[*BlockedError](Check(u)); !ok {
			t.Errorf("%s 应为 BlockedError", u)
		}
		if err := CheckWith(u, Policy{}); err == nil {
			t.Errorf("%s CheckWith 同样应阻断", u)
		}
	}
	// http/https 照常；scheme 大小写由 url.Parse 归一
	for _, u := range []string{"http://example.com/", "https://example.com/", "HTTP://example.com/"} {
		if err := Check(u); err != nil {
			t.Errorf("%s http(s) 不应因 scheme 被拒: %v", u, err)
		}
	}
	// file:///etc/passwd（无 host）已被空 host 兜住，scheme 白名单只是把
	// 拒绝原因从「空 host」提前到「scheme」——不再单独断言其错误文本。
}
