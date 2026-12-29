package logredact

import (
	"strings"
	"testing"
)

// guardx#363：文本面 kv 分隔段只认 ASCII =/: 与 ASCII \s 时，全角冒号/全角
// 等号/NBSP 等 Unicode 空白分隔的凭证键值对整值原文落盘。表驱动覆盖等价分隔
// 形态（掩码保留原分隔符）与非凭据负对照（不得误伤正常文本）。
func TestIssue363UnicodeKVSeparators(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		// issue 原文复现矩阵
		{"fullwidth-colon", "password\uFF1Ahunter2", "password\uFF1A****"},
		{"fullwidth-equal", "password\uFF1Dhunter2", "password\uFF1D****"},
		{"nbsp-around-equal", "password\u00a0=\u00a0hunter2", "password\u00a0=\u00a0****"},
		{"yaml-fullwidth-colon-space", "password\uFF1A hunter2", "password\uFF1A ****"},
		// 其他 Unicode 空白与分隔符组合
		{"ideographic-space", "password\u3000=\u3000hunter2", "password\u3000=\u3000****"},
		{"narrow-nbsp", "password\u202F:\u202Fhunter2", "password\u202F:\u202F****"},
		{"nbsp-before-fullwidth-colon", "token\u00a0\uFF1A\u00a0abc123secret", "token\u00a0\uFF1A\u00a0****"},
		{"api-key-fullwidth-equal", "api_key\uFF1Dcustom-value-42", "api_key\uFF1D****"},
		// 对照：ASCII 分隔符原行为不变
		{"ascii-equal", "password=hunter2", "password=****"},
		{"ascii-colon-space", "password: hunter2", "password: ****"},
		// authorization 裸值分隔段同样兼容
		{"authorization-fullwidth-colon", "Authorization\uFF1ABearer abc123secret", "Authorization\uFF1A****"},
	}
	for _, c := range cases {
		got := Redact(c.in)
		if got != c.want {
			t.Errorf("%s：Redact(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
		if strings.Contains(got, "hunter2") || strings.Contains(got, "abc123secret") || strings.Contains(got, "custom-value-42") {
			t.Errorf("%s：原文泄漏，输入=%q 输出=%q", c.name, c.in, got)
		}
		if again := Redact(got); again != got {
			t.Errorf("%s：二次脱敏不幂等：%q -> %q", c.name, got, again)
		}
	}

	// 负对照：非凭据键/普通文本/无 secret 的 key=value 不得被误伤。
	unchanged := []string{
		"host=localhost",
		"user\uFF1Abob",
		"标题\uFF1A这是正文",
		"page=12 timeout=30",
		"note: hello world",
		"foo\u00a0=\u00a0bar",
		"host\uFF1Alocalhost",
		"database\uFF1Dpostgres",
		"time\uFF1A12:30",
		"password strength: strong",
	}
	for _, in := range unchanged {
		if got := Redact(in); got != in {
			t.Errorf("误伤正常文本 %q -> %q", in, got)
		}
	}
}
