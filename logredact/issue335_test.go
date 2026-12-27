package logredact

import (
	"reflect"
	"strings"
	"testing"
)

// guardx#335：反射下探对「指针指向命名 string」静默漏掩/漏脱敏——字符串叶子
// 返回裸 string，指针分支无 Convert 还型，AssignableTo 失败后兜底 return v 把
// 原文指针原样放回。回归钉 MaskValue/UnmaskValue 与 RedactValue 两侧。

type issue335HostID string
type issue335Secret string

// TestMaskValueNamedStringPointer 指针命名 string：MaskValue 必须掩码并保形，
// UnmaskValue 必须往返还原且保形。
func TestMaskValueNamedStringPointer(t *testing.T) {
	m := NewMasker()
	host := issue335HostID("10.9.8.7")
	out := m.MaskValue(&host)
	got, ok := out.(*issue335HostID)
	if !ok {
		t.Fatalf("MaskValue(*issue335HostID) 应保持 *issue335HostID 形态，实得 %T", out)
	}
	if string(*got) == "10.9.8.7" || !strings.Contains(string(*got), "«T") {
		t.Fatalf("指针命名 string 的 IPv4 应被掩码，实得 %q", string(*got))
	}
	if host != issue335HostID("10.9.8.7") {
		t.Fatalf("入参指针不得被污染: %q", string(host))
	}
	back, ok := m.UnmaskValue(got).(*issue335HostID)
	if !ok {
		t.Fatalf("UnmaskValue 应保持 *issue335HostID 形态，实得 %T", m.UnmaskValue(got))
	}
	if *back != issue335HostID("10.9.8.7") {
		t.Fatalf("UnmaskValue 应无损还原且保型，实得 %q", string(*back))
	}
}

// TestRedactValueNamedStringPointer 指针命名 string：RedactValue 必须过文本
// 规则且保形（凭据不落原文）。
func TestRedactValueNamedStringPointer(t *testing.T) {
	pw := issue335Secret("token=ghp_abcdefghijklmnopqrstuvwxyz0123456789")
	out := RedactValue(&pw)
	got, ok := out.(*issue335Secret)
	if !ok {
		t.Fatalf("RedactValue(*issue335Secret) 应保持 *issue335Secret 形态，实得 %T", out)
	}
	if strings.Contains(string(*got), "ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatalf("指针命名 string 的凭据应被脱敏，实得 %q", string(*got))
	}
	if pw != issue335Secret("token=ghp_abcdefghijklmnopqrstuvwxyz0123456789") {
		t.Fatalf("入参指针不得被污染: %q", string(pw))
	}
	// 非敏感命名 string 指针仍保形（不因还型引入改动）。
	plain := issue335Secret("safe")
	if p, ok := RedactValue(&plain).(*issue335Secret); !ok || !reflect.DeepEqual(p, &plain) {
		t.Fatalf("无凭据命名 string 指针应原样保形，实得 %#v", RedactValue(&plain))
	}
}
