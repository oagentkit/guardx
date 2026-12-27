package logredact

import (
	"fmt"
	"strings"
	"testing"
)

const auditSecret = "S3CRET-VALUE-7f3a"

func assertNoLeak(t *testing.T, label, in, out string) {
	t.Helper()
	if strings.Contains(out, auditSecret) {
		t.Errorf("%s：原文泄漏，输入=%q 输出=%q", label, in, out)
	}
	if !strings.Contains(out, "****") {
		t.Errorf("%s：未看到掩码，输入=%q 输出=%q", label, in, out)
	}
}

// #324 文本面凭证键词表与 JSON 面口径对齐：credential(s)/authorization 同步收编。
func TestCredentialKeyParityTextAndJSON(t *testing.T) {
	for _, in := range []string{
		"credential=" + auditSecret,
		"credentials=" + auditSecret,
		"aws_credentials=" + auditSecret,
		"authorization=" + auditSecret,
	} {
		out := Redact(in)
		assertNoLeak(t, "Redact", in, out)
	}
	for _, key := range []string{"credential", "credentials", "authorization"} {
		raw := fmt.Sprintf("{\"%s\":\"%s\"}", key, auditSecret)
		out := string(RedactJSON([]byte(raw)))
		assertNoLeak(t, "RedactJSON "+key, raw, out)
		m := RedactValue(map[string]any{key: auditSecret})
		out = fmt.Sprint(m)
		assertNoLeak(t, "RedactValue "+key, key, out)
	}
}

// #325 cookie / session / Set-Cookie 键族在文本、JSON、结构化三面都要打码。
func TestCookieSessionKeysMasked(t *testing.T) {
	for _, in := range []string{
		"cookie=" + auditSecret,
		"Cookie: sessionid=" + auditSecret,
		"Set-Cookie: sid=" + auditSecret + "; Path=/; HttpOnly",
		"session=" + auditSecret,
	} {
		out := Redact(in)
		assertNoLeak(t, "Redact", in, out)
	}
	for _, key := range []string{"cookie", "set_cookie", "session", "sessionid"} {
		raw := fmt.Sprintf("{\"%s\":\"%s\"}", key, auditSecret)
		out := string(RedactJSON([]byte(raw)))
		assertNoLeak(t, "RedactJSON "+key, raw, out)
		m := RedactValue(map[string]any{key: auditSecret})
		out = fmt.Sprint(m)
		assertNoLeak(t, "RedactValue "+key, key, out)
	}
	// 对照：session_token 既有命中保持。
	in := "session_token=" + auditSecret
	assertNoLeak(t, "Redact control", in, Redact(in))
}

// #326 vendor-token-prefix 补齐 Stripe / GitHub / npm / HuggingFace 裸 token。
func TestVendorTokenPrefixExpanded(t *testing.T) {
	cases := []struct {
		label string
		in    string
	}{
		{"stripe sk_live", "using key sk_live_LIVE7f3a9c11e5d2b4a60c8d from env"},
		{"stripe rk_live", "using key rk_live_RESTRICTED7f3a9c11e5d2b4a60c8d from env"},
		{"github ghu", "token ghu_USER7f3a9c11e5d2b4a60c8d3e6f1a2b"},
		{"github ghs", "token ghs_SERVER7f3a9c11e5d2b4a60c8d3e6f"},
		{"github ghr", "token ghr_REFRESH7f3a9c11e5d2b4a60c8d3e6f1"},
		{"npm", "token npm_NPM7f3a9c11e5d2b4a60c8d3e6f1a2b3c4d"},
		{"huggingface", "token hf_HF7f3a9c11e5d2b4a60c8d3e6fAaBb"},
	}
	for _, c := range cases {
		out := Redact(c.in)
		if strings.Contains(out, c.in) || !strings.Contains(out, "****") {
			t.Errorf("%s：未打码，输入=%q 输出=%q", c.label, c.in, out)
		}
	}
	// 对照：既有前缀保持命中。
	for _, in := range []string{
		"token ghp_PAT0123456789abcdefghijklmnop",
		"token glpat-01234567890123456789",
		"using key sk-ant-api03-abcdef0123456789",
	} {
		if out := Redact(in); !strings.Contains(out, "****") {
			t.Errorf("既有 vendor 前缀必须保持命中：%q → %q", in, out)
		}
	}
}
