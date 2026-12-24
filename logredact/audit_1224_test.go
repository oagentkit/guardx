// audit_1224_test.go —— 2026-12-24 对抗审计两项回归：
//
//  1. 文本面裸复数 tokens：JSON 面（^tokens$）与文本面词表须一起改（#52 约定），
//     此前文本面漏改——整键就是 "tokens" 的 kv 对原文落盘。修法 `\btokens`：
//     下划线是构词字符（prompt_tokens 无词边界，#52 计量键口径保住），
//     连字符不是（my-tokens 一并命中——over-mask 是安全方向的错）。
//  2. hostSegmentRe 的分隔符弹性：QuoteMeta 不转义 `-`（specialBytes 只含
//     \.+*?()|[]{}^$），此前 replacer 盯 `\-` 的分支是死代码——kebab 词元
//     （access-token）对 snake 键（access_token）整类失配，宿主按自家 kebab
//     键书写的词表漏掩（漏脱敏方向）。
package logredact

import (
	"testing"
)

// TestTextFaceBareTokensKey 文本面裸 tokens 键（修复前原文落盘）。
func TestTextFaceBareTokensKey(t *testing.T) {
	cases := []struct{ in, want string }{
		{"tokens=9f27ac4d", "tokens=****"},
		{`{"tokens": "9f27ac4d"}`, `{"tokens": "****"}`},
		{`tokens: "9f27ac4d"`, `tokens: "****"`},
		// #52 契约不回退：计量键（下划线前缀，无词边界）照旧放行。
		{"prompt_tokens=42", "prompt_tokens=42"},
		{"completion_tokens=7", "completion_tokens=7"},
		{"total_tokens=49", "total_tokens=49"},
		// tokens_ 前缀 ID 字段不是令牌池。
		{"tokens_id=abc", "tokens_id=abc"},
	}
	for _, tc := range cases {
		if got := Redact(tc.in); got != tc.want {
			t.Errorf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestHostSegmentKebabSnakeElasticity kebab 词元 ↔ snake 键双向弹性
// （修复前 kebab 词元只匹配 kebab 键）。
func TestHostSegmentKebabSnakeElasticity(t *testing.T) {
	opts := ValueOptions{KeyTokens: []string{"vault-lease"}, KeyMode: KeyMatchSegment}
	cases := []struct {
		in   string
		want string
	}{
		{`{"vault_lease":"secret123"}`, `{"vault_lease":"****"}`},     // kebab 词元 vs snake 键（修复前漏掩）
		{`{"vault-lease":"secret123"}`, `{"vault-lease":"****"}`},     // 同形
		{`{"vault_lease_id":"lease-1"}`, `{"vault_lease_id":"****"}`}, // 分段口径的后续段
		{`{"other":"secret123"}`, `{"other":"secret123"}`},            // 无关键不误掩
	}
	for _, tc := range cases {
		if got := string(RedactJSONOpts([]byte(tc.in), opts)); got != tc.want {
			t.Errorf("RedactJSONOpts(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 反向：宿主按 snake 键书写词元，kebab 键同样命中（此前已弹性，钉住不回退）。
	opts2 := ValueOptions{KeyTokens: []string{"vault_lease"}, KeyMode: KeyMatchSegment}
	if got := string(RedactJSONOpts([]byte(`{"vault-lease":"secret123"}`), opts2)); got != `{"vault-lease":"****"}` {
		t.Errorf("snake 词元 vs kebab 键 = %q", got)
	}
}
