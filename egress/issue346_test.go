package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

// 本文件钉 guardx#346：oekit/pkg/urlguard 的两处词法硬化（pkg#413 的含空段/
// 多尾点/全角尾分隔符 fail-closed、zone 残段 stripIPv6Zone）同步到 egress 的
// 字面量判定层。修复前逐条形态在写面（Check/CheckHost）、重定向面
// （CheckRedirect）、拨号面（checkDialAddr）与解析面（CheckHostResolving）
// 全部放行。

// issue346Forms 缺陷表逐条形态（host 形态与对应 URL 形态）。
var issue346Forms = []struct {
	name string
	host string
	url  string
}{
	{"双尾点回环", "127.0.0.1..", "http://127.0.0.1../"},
	{"空段 exotic", "127..0.0.1", "http://127..0.0.1/"},
	{"双尾点 localhost", "localhost..", "http://localhost../"},
	{"全角尾分隔符回环", "127.0.0.1。", "http://127.0.0.1。/"},
	{"全角尾分隔符 localhost", "localhost。", "http://localhost。/"},
	{"IPv4 zone 残段", "127.0.0.1%eth0", "http://127.0.0.1%25eth0/"},
	{"内部全角分隔符", "127。0。0。1", "http://127。0。0。1/"},
	{"全角数字", "１２７.0.0.1", "http://１２７.0.0.1/"},
	{"非 ASCII 折叠不掉", "中文.com", "http://中文.com/"},
}

// TestIssue346LexicalHardeningAllLayers 所有形态在字面量层各入口都必须阻断，
// 且拒绝类型是 *BlockedError（不是意外报错）。
func TestIssue346LexicalHardeningAllLayers(t *testing.T) {
	// 解析面 stub 返回公网地址：证明拒绝发生在词法层，不依赖 DNS 结果。
	public := []net.IP{net.ParseIP("93.184.216.34")}
	for _, tc := range issue346Forms {
		t.Run(tc.name, func(t *testing.T) {
			checks := []struct {
				entry string
				err   error
			}{
				{"CheckHost", CheckHost(tc.host)},
				{"CheckHostWith", CheckHostWith(tc.host, PublicOnly)},
				{"Check", Check(tc.url)},
				{"CheckWith", CheckWith(tc.url, PublicOnly)},
				{"CheckHostResolving", secondErr(CheckHostResolving(context.Background(), tc.host, PublicOnly, stubResolver{ips: public}))},
				{"checkDialAddr", Policy{}.checkDialAddr(tc.host + ":80")},
			}
			for _, c := range checks {
				if c.err == nil {
					t.Errorf("%s(%q) 应阻断，得 nil", c.entry, tc.host)
					continue
				}
				if _, ok := errors.AsType[*BlockedError](c.err); !ok {
					t.Errorf("%s(%q) 拒绝应为 *BlockedError，实际 %T：%v", c.entry, tc.host, c.err, c.err)
				}
			}
			// 重定向面与写面同一份判定（checkURLWith）。
			req, err := http.NewRequest("GET", tc.url, nil)
			if err != nil {
				t.Fatalf("构造请求失败：%v", err)
			}
			if err := (Policy{}).CheckRedirect(req, nil); err == nil {
				t.Errorf("CheckRedirect(%q) 应阻断，得 nil", tc.url)
			}
		})
	}
}

func secondErr(_ []netip.Addr, err error) error { return err }

// TestIssue346LexicalHardeningDialStub 端到端：被拒地址不得到达拨号器，
// 放行的公网地址必须到达（证明桩是活的）；未加硬化的旧实现会让
// 127.0.0.1.. 这类地址字符串原样交给拨号器。
func TestIssue346LexicalHardeningDialStub(t *testing.T) {
	var dialed []string
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("STUB-DIAL " + addr)
		},
	}
	c, err := (Policy{}).NewClient(&http.Client{Transport: tr})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	for _, u := range []string{"http://127.0.0.1../", "http://127..0.0.1/", "http://127.0.0.1%25eth0/"} {
		if _, err := c.Get(u); err == nil {
			t.Errorf("Get(%q) 应被拨号层守卫拒绝", u)
		}
	}
	if len(dialed) != 0 {
		t.Fatalf("被拒地址不应到达拨号器，实际拨号 %v", dialed)
	}
	// 正对照：公网域名照常走到桩（若本行也不拨，说明上面的「没拨」是桩坏了）。
	if _, err := c.Get("http://example.com/"); err == nil || !strings.Contains(err.Error(), "STUB-DIAL") {
		t.Fatalf("正对照应到达桩，实际 err=%v", err)
	}
	if len(dialed) != 1 {
		t.Fatalf("正对照应拨号一次，实际 %v", dialed)
	}
}

// TestIssue346LegitimateHostsStillAllowed 负对照：正常域名/公网字面量/fqdn 尾点
// 与 punycode 域名不被误杀。
func TestIssue346LegitimateHostsStillAllowed(t *testing.T) {
	for _, host := range []string{
		"example.com",
		"api.example.com",
		"example.com.",
		"xn--fiq228c.com", // punycode 形态的 IDN（纯 ASCII）
		"93.184.216.34",
		"beef.ca",
	} {
		if err := CheckHost(host); err != nil {
			t.Errorf("合法 host %q 被误杀：%v", host, err)
		}
	}
	for _, u := range []string{
		"http://example.com/",
		"http://example.com./",
		"http://93.184.216.34/",
		"http://xn--fiq228c.com/",
	} {
		if err := Check(u); err != nil {
			t.Errorf("合法 URL %q 被误杀：%v", u, err)
		}
	}
}

// TestIssue346NormalizeFoldHelpers 词法辅助函数逐形态对拍（与
// oekit/pkg/urlguard canonicalHost/foldHostForGuard/stripIPv6Zone 同形）。
func TestIssue346NormalizeFoldHelpers(t *testing.T) {
	tests := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"localhost..", "localhost", true},
		{"127.0.0.1..", "127.0.0.1", true},
		{"127.0.0.1。", "127.0.0.1", true},
		{"localhost。", "localhost", true},
		{"127。0。0。1", "127.0.0.1", true},
		{"１２７.0.0.1", "127.0.0.1", true},
		{"ＡＢ.Example.COM", "ab.example.com", true},
		{"example.com.", "example.com", true},
		{"中文.com", "", false},
	}
	for _, tc := range tests {
		got, ok := normalizeHostForGuard(tc.in)
		if ok != tc.wantOK || (ok && got != tc.want) {
			t.Errorf("normalizeHostForGuard(%q) = (%q, %v)，应得 (%q, %v)", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
	if got := stripHostZone("127.0.0.1%eth0"); got != "127.0.0.1" {
		t.Errorf("stripHostZone(127.0.0.1%%eth0) = %q", got)
	}
	if got := stripHostZone("example.com"); got != "example.com" {
		t.Errorf("stripHostZone(example.com) = %q", got)
	}
	for _, h := range []string{"127..0.0.1", ".8.8.8.8", "ex..ample.com"} {
		if !looksLikeExoticIPv4(h) {
			t.Errorf("looksLikeExoticIPv4(%q) 应为 true（含空段 fail-closed）", h)
		}
	}
	for _, h := range []string{"example.com", "beef.ca", "api.example.com"} {
		if looksLikeExoticIPv4(h) {
			t.Errorf("looksLikeExoticIPv4(%q) 应为 false（域名形态）", h)
		}
	}
}

// TestIssue346BlockedErrorReason 非 ASCII 折叠不掉与 exotic 的拒绝原因可读。
func TestIssue346BlockedErrorReason(t *testing.T) {
	for _, tc := range []struct {
		host   string
		reason string
	}{
		{"中文.com", "非 ASCII"},
		{"127..0.0.1", "exotic IPv4"},
		{"localhost..", "localhost 域"},
	} {
		err := CheckHost(tc.host)
		be, ok := errors.AsType[*BlockedError](err)
		if !ok {
			t.Fatalf("CheckHost(%q) 应为 *BlockedError，实际 %T/%v", tc.host, err, err)
		}
		if !strings.Contains(be.Reason, tc.reason) {
			t.Errorf("CheckHost(%q) 原因 = %q，应含 %q", tc.host, be.Reason, tc.reason)
		}
	}
}
