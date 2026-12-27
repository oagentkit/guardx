package netguard

import "testing"

// TestCheckURLWithIPv4TranslatedBlocked #308 回归：消费面 netguard.CheckURLWith
// 的 IP 策略单源 egress——IPv4-translated 形态 `::ffff:0:169.254.169.254` 的 URL
// 必须被阻断（修复前返回 nil）。
func TestCheckURLWithIPv4TranslatedBlocked(t *testing.T) {
	zero := Allow{Private: false, Loopback: false}
	cases := []string{
		"http://[::ffff:0:169.254.169.254]/x",
		"http://[::ffff:0:127.0.0.1]/x",
		"http://[::ffff:0:10.0.0.1]/x",
		"http://[::ffff:0:100.64.0.1]/x",
	}
	for _, u := range cases {
		if err := CheckURLWith(u, zero); err == nil {
			t.Errorf("CheckURLWith(%q) 应阻断 IPv4-translated 禁止段", u)
		}
	}
}
