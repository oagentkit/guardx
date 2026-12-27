package egressproxy

import (
	"context"
	"net"
	"testing"
)

type typedNilResolver struct{}

func (*typedNilResolver) LookupIP(context.Context, string, string) ([]net.IP, error) {
	return nil, nil
}

// Policy.Resolver 为 typed-nil 时 resolver() 必须归一为 nil（回退默认解析器）——
// 只判 == nil 会把 typed-nil 原样交给 egress.CheckHostResolving。
func TestPolicyTypedNilResolverNormalizedToNil(t *testing.T) {
	var r *typedNilResolver
	p := Policy{Resolver: r}
	if p.resolver() != nil {
		t.Fatalf("typed-nil Resolver 应归一为 nil，实得 %#v", p.resolver())
	}
}
