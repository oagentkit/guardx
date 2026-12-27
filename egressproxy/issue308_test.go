package egressproxy_test

import (
	"context"
	"testing"

	"github.com/oagentkit/guardx/egressproxy"
)

// TestBlacklistModeBlocksIPv4Translated #308 回归：黑名单模式
// （AllowHosts: ["*"]）下 IPv4-translated 形态的内网/元数据目标必须被 IP
// 围栏拒掉——修复前 PermitResolving("::ffff:0:127.0.0.1", 443) 返回 nil。
func TestBlacklistModeBlocksIPv4Translated(t *testing.T) {
	p := egressproxy.Policy{AllowHosts: []string{"*"}}
	for _, host := range []string{
		"::ffff:0:127.0.0.1",
		"::ffff:0:10.0.0.1",
		"::ffff:0:169.254.169.254",
		"::ffff:0:100.64.0.1",
	} {
		if addrs, err := p.PermitResolving(context.Background(), host, 443); err == nil {
			t.Errorf("黑名单模式 PermitResolving(%q) 应阻断，实得 addrs=%v", host, addrs)
		}
	}
}
