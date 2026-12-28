package logredact

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// guardx#345：敏感信息识别面盘点里 logredact 侧的可落地项——
// 国产云 AccessKey 前缀（阿里 LTAI / 腾讯 AKID / 火山 AKLT）、飞书/Lark
// webhook 路径段 token、host/vendor 扩展点与「两处词表一起改」测试夹具，
// 以及误杀面负样本对照表。
const (
	// issue 原文复现样本（22 位：LTAI + 18）。issue 口径称阿里 AK 24 位，
	// 规则按「容错适当长度」覆盖该样本与典型 24 位形态。
	issue345AliyunSample = "LTAI5tBcRcFExample1234"
	// 腾讯云 AKID 40 位（AKID + 36 alnum）。
	issue345TencentSample = "AKID0123456789abcdefghijklmnopqrstuvwxyz"
	// 火山引擎 AKLT（容错长度样本）。
	issue345VolcSample = "AKLTMTZiYmUzNzg5MDEyMzQ1Njc4"

	issue345WebhookToken = "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
	issue345HexToken     = "0123456789abcdef0123456789abcdef"
)

// TestIssue345CloudVendorPrefixes 国产云 AK 前缀：文本散文、kv、JSON 值与
// RedactValue 结构化四面命中，且二次脱敏幂等。
func TestIssue345CloudVendorPrefixes(t *testing.T) {
	cases := []struct {
		label string
		in    string
		leak  string
	}{
		{"aliyun issue sample kv", "AccessKeyId=" + issue345AliyunSample, issue345AliyunSample},
		{"aliyun prose", "using key " + issue345AliyunSample + " from env", issue345AliyunSample},
		{"tencent kv", "SecretId=" + issue345TencentSample, issue345TencentSample},
		{"tencent prose", "credential " + issue345TencentSample + " loaded", issue345TencentSample},
		{"volcengine prose", "ak " + issue345VolcSample + " ready", issue345VolcSample},
	}
	for _, c := range cases {
		out := Redact(c.in)
		if strings.Contains(out, c.leak) {
			t.Errorf("%s：原文泄漏，输入=%q 输出=%q", c.label, c.in, out)
		}
		if !strings.Contains(out, "****") {
			t.Errorf("%s：未看到掩码，输入=%q 输出=%q", c.label, c.in, out)
		}
		if again := Redact(out); again != out {
			t.Errorf("%s：二次脱敏不幂等：%q -> %q", c.label, out, again)
		}
	}

	// issue 原文样本精确形态：key 保留、值打码。
	if got := Redact("AccessKeyId=" + issue345AliyunSample); got != "AccessKeyId=****" {
		t.Errorf("issue 样本应掩为 AccessKeyId=****，实得 %q", got)
	}

	// JSON 文本行（文本规则）与结构化值两面（中性键 note，确保是值规则兜住）。
	for _, s := range []string{issue345AliyunSample, issue345TencentSample, issue345VolcSample} {
		raw := `{"note":"` + s + `"}`
		out := Redact(raw)
		if strings.Contains(out, s) || !strings.Contains(out, "****") {
			t.Errorf("文本规则对 JSON 行未打码 %s：%q -> %q", s, raw, out)
		}
		if again := Redact(out); again != out {
			t.Errorf("JSON 行二次脱敏不幂等：%q -> %q", out, again)
		}

		outJSON := string(RedactJSON([]byte(raw)))
		if strings.Contains(outJSON, s) || !strings.Contains(outJSON, `"****"`) {
			t.Errorf("RedactJSON 未打码 %s：%q -> %q", s, raw, outJSON)
		}
		if again := string(RedactJSON([]byte(outJSON))); again != outJSON {
			t.Errorf("RedactJSON 二次不幂等：%q -> %q", outJSON, again)
		}

		v := RedactValue(map[string]any{"note": s})
		if got := fmt.Sprint(v); strings.Contains(got, s) || !strings.Contains(got, "****") {
			t.Errorf("RedactValue 未打码 %s：%v", s, v)
		}
		if again := RedactValue(v); fmt.Sprint(again) != fmt.Sprint(v) {
			t.Errorf("RedactValue 二次不幂等：%v -> %v", v, again)
		}
	}

	// 键名面：AccessKeyId 不在内置凭证键词表（Id 无分隔符），值由值规则兜住。
	rawAK := `{"AccessKeyId":"` + issue345AliyunSample + `"}`
	if out := string(RedactJSON([]byte(rawAK))); strings.Contains(out, issue345AliyunSample) {
		t.Errorf("RedactJSON AccessKeyId 值应打码：%q", out)
	}
}

// TestIssue345WebhookPathToken 飞书/Lark webhook 路径段 token：保留
// scheme/host/path 结构，文本与 JSON 字符串两面覆盖，二次脱敏幂等。
func TestIssue345WebhookPathToken(t *testing.T) {
	const tok = issue345WebhookToken
	cases := []struct {
		label string
		in    string
		want  string
	}{
		{
			"feishu url",
			"https://open.feishu.cn/open-apis/bot/v2/hook/" + tok,
			"https://open.feishu.cn/open-apis/bot/v2/hook/****",
		},
		{
			"feishu url in prose",
			"notify https://open.feishu.cn/open-apis/bot/v2/hook/" + tok + " failed",
			"notify https://open.feishu.cn/open-apis/bot/v2/hook/**** failed",
		},
		{
			"larksuite url",
			"https://open.larksuite.com/open-apis/bot/v2/hook/" + tok,
			"https://open.larksuite.com/open-apis/bot/v2/hook/****",
		},
		{
			"larkoffice url",
			"https://open.larkoffice.com/open-apis/bot/v2/hook/" + tok,
			"https://open.larkoffice.com/open-apis/bot/v2/hook/****",
		},
		{
			"http scheme",
			"http://open.feishu.cn/open-apis/bot/v2/hook/" + tok,
			"http://open.feishu.cn/open-apis/bot/v2/hook/****",
		},
		{
			"hex token",
			"https://open.feishu.cn/open-apis/bot/v2/hook/" + issue345HexToken,
			"https://open.feishu.cn/open-apis/bot/v2/hook/****",
		},
		{
			"short/truncated token",
			"https://open.feishu.cn/open-apis/bot/v2/hook/tok123",
			"https://open.feishu.cn/open-apis/bot/v2/hook/****",
		},
		{
			"bare path in access log",
			"POST /open-apis/bot/v2/hook/" + tok + " HTTP/1.1",
			"POST /open-apis/bot/v2/hook/**** HTTP/1.1",
		},
		{
			"json line text rule",
			`{"url":"https://open.feishu.cn/open-apis/bot/v2/hook/` + tok + `"}`,
			`{"url":"https://open.feishu.cn/open-apis/bot/v2/hook/****"}`,
		},
	}
	for _, c := range cases {
		got := Redact(c.in)
		if got != c.want {
			t.Errorf("%s：%q -> %q，期望 %q", c.label, c.in, got, c.want)
		}
		if again := Redact(got); again != got {
			t.Errorf("%s：二次脱敏不幂等：%q -> %q", c.label, got, again)
		}
	}

	// JSON 结构化路径（RedactJSON / RedactValue）两面同口径。
	raw := `{"url":"https://open.feishu.cn/open-apis/bot/v2/hook/` + tok + `"}`
	outJSON := string(RedactJSON([]byte(raw)))
	if strings.Contains(outJSON, tok) || !strings.Contains(outJSON, "/open-apis/bot/v2/hook/****") {
		t.Errorf("RedactJSON 应打码 webhook 路径 token 并保结构：%q", outJSON)
	}
	if again := string(RedactJSON([]byte(outJSON))); again != outJSON {
		t.Errorf("RedactJSON 二次不幂等：%q -> %q", outJSON, again)
	}
	outVal := fmt.Sprint(RedactValue(map[string]any{"url": "https://open.larksuite.com/open-apis/bot/v2/hook/" + tok}))
	if strings.Contains(outVal, tok) || !strings.Contains(outVal, "/open-apis/bot/v2/hook/****") {
		t.Errorf("RedactValue 应打码 webhook 路径 token 并保结构：%q", outVal)
	}
	// 文本讲多个 URL：两条都要掩。
	two := "a=https://open.feishu.cn/open-apis/bot/v2/hook/" + tok +
		" b=https://open.larksuite.com/open-apis/bot/v2/hook/" + tok
	if out := Redact(two); strings.Contains(out, tok) {
		t.Errorf("同一行多条 webhook URL 应全部打码：%q", out)
	}
}

// TestIssue345NoFalsePositives 误杀面负样本（issue 矩阵对照行）：全部原样保留，
// 文本、RedactJSON 与 RedactValue 三面都不得误命中。
func TestIssue345NoFalsePositives(t *testing.T) {
	const uuid = "550e8400-e29b-41d4-a716-446655440000"
	samples := []struct {
		label string
		in    string
	}{
		{"13 位毫秒时间戳 kv", "ts=1766899200000"},
		{"13 位毫秒时间戳 prose", "event at 1766899200000 recorded"},
		{"18 位订单号", "order 202612281234567890 shipped"},
		{"带连字符 UUID", "trace " + uuid + " ok"},
		{"语义版本", "version v0.34.8 (semver 1.2.3-beta.1+build.5)"},
		{"IPv4", "peer 192.168.1.10:5432 connected"},
		{"MOD 31-3 合法社会信用代码", "统一社会信用代码 91350100M000100Y43"},
		{"ISBN-13", "isbn 978-7-111-12345-6 and 9787111123456"},
		{"ISBN-10", "isbn 0-306-40615-2"},
		{"普通 URL 路径", "https://example.com/api/v2/hook/" + uuid},
		{"普通 URL 路径 同前缀换资源", "https://example.com/open-apis/bot/v2/message/" + uuid},
		{"hook 路径变体", "https://example.com/open-apis/bot/v2/hook-other/" + uuid},
		{"无 token 的 webhook 路径", "https://open.feishu.cn/open-apis/bot/v2/hook/"},
		{"裸前缀 LTAI", "prefix LTAI alone"},
		{"裸前缀 AKID", "prefix AKID alone"},
		{"裸前缀 AKLT", "prefix AKLT alone"},
	}
	for _, c := range samples {
		if out := Redact(c.in); out != c.in {
			t.Errorf("%s：文本面不应误伤，%q -> %q", c.label, c.in, out)
		}
		raw, err := json.Marshal(map[string]string{"note": c.in})
		if err != nil {
			t.Fatalf("%s：构造 JSON 失败：%v", c.label, err)
		}
		outJSON := string(RedactJSON([]byte(raw)))
		if strings.Contains(outJSON, "****") {
			t.Errorf("%s：RedactJSON 不应误伤，%q -> %q", c.label, string(raw), outJSON)
		}
		outVal := fmt.Sprint(RedactValue(map[string]any{"note": c.in}))
		if strings.Contains(outVal, "****") {
			t.Errorf("%s：RedactValue 不应误伤：%q -> %q", c.label, c.in, outVal)
		}
	}
}

// TestIssue345ExtensionPoints host/vendor 词表扩展点走既有机制（Rule 注入：
// RedactWith / NewRedactor / ValueOptions.ExtraRules / KeyTokens /
// IsCredentialKey），不另造新 API；零值 ValueOptions 保持向后兼容。
func TestIssue345ExtensionPoints(t *testing.T) {
	const custom = "CORPK_ABCDEF0123456789XYZ"
	extra := []Rule{{
		Name: "corp-vendor-prefix",
		Re:   regexp.MustCompile(`\bCORPK_[A-Za-z0-9]{16,}\b`),
		Repl: "****",
	}}

	// 内置表不应含自定义厂商前缀（扩展规则确实由调用方提供）。
	if out := Redact("token " + custom); out != "token "+custom {
		t.Fatalf("内置表不应命中自定义厂商前缀：%q", out)
	}
	if got := RedactWith("token "+custom, extra); got != "token ****" {
		t.Errorf("RedactWith 扩展规则未生效：%q", got)
	}
	if got := NewRedactor(extra)("token " + custom); got != "token ****" {
		t.Errorf("NewRedactor 扩展规则未生效：%q", got)
	}

	raw := `{"note":"token ` + custom + `"}`
	outJSON := string(RedactJSONOpts([]byte(raw), ValueOptions{ExtraRules: extra}))
	if strings.Contains(outJSON, custom) || !strings.Contains(outJSON, "****") {
		t.Errorf("RedactJSONOpts.ExtraRules 未生效：%q", outJSON)
	}
	outVal := fmt.Sprint(RedactValueOpts(map[string]any{"note": "token " + custom}, ValueOptions{ExtraRules: extra}))
	if strings.Contains(outVal, custom) || !strings.Contains(outVal, "****") {
		t.Errorf("RedactValueOpts.ExtraRules 未生效：%q", outVal)
	}

	// 键名面扩展：KeyTokens / IsCredentialKey（既有机制）。
	keyTokenOut := RedactValueOpts(map[string]any{"corp_secret_id": "v1"}, ValueOptions{KeyTokens: []string{"corp_secret_id"}})
	if fmt.Sprint(keyTokenOut) != "map[corp_secret_id:****]" {
		t.Errorf("KeyTokens 键名扩展未生效：%v", keyTokenOut)
	}
	keyCbOut := RedactValueOpts(map[string]any{"custom_field": "v1"}, ValueOptions{IsCredentialKey: func(k string) bool { return k == "custom_field" }})
	if fmt.Sprint(keyCbOut) != "map[custom_field:****]" {
		t.Errorf("IsCredentialKey 键名扩展未生效：%v", keyCbOut)
	}

	// 零值 ValueOptions 向后兼容：与无选项入口一致。
	in := map[string]any{"password": "hunter2", "note": "token " + custom}
	if fmt.Sprint(RedactValueOpts(in, ValueOptions{})) != fmt.Sprint(RedactValue(in)) {
		t.Errorf("零值 ValueOptions 行为应等同 RedactValue：%v vs %v", RedactValueOpts(in, ValueOptions{}), RedactValue(in))
	}

	// Rules() 暴露新增内置规则名（可检查/组合/诊断）。
	names := map[string]bool{}
	for _, r := range Rules() {
		names[r.Name] = true
	}
	for _, n := range []string{"vendor-token-prefix", "webhook-path-token"} {
		if !names[n] {
			t.Errorf("Rules() 应暴露内置规则 %q", n)
		}
	}
}

// TestIssue345CredentialWordlistParity 「两处词表一起改」的测试夹具：文本面
// credentialSuffixGeneral 与 JSON 键名面 jsonCredentialSuffixGeneral 归一
// 分隔符写法后必须逐字同词同序；代表键在文本 kv / JSON 键名 / JSON 行三面
// 行为同口径。只改一处（例如只往文本面加词）本测试即红。
func TestIssue345CredentialWordlistParity(t *testing.T) {
	norm := strings.NewReplacer("[_-]?", "", "[-_]?", "", "_?", "")
	if got, want := norm.Replace(jsonCredentialSuffixGeneral), norm.Replace(credentialSuffixGeneral); got != want {
		t.Fatalf("文本面与 JSON 面凭证词表漂移（两处词表必须一起改）：\n文本面=%s\nJSON面=%s", want, got)
	}

	keys := []string{
		"secret", "secrets", "pass", "password", "passwd", "pwd", "passphrase",
		"key", "keys", "api_key", "api-key", "access_key", "access-key",
		"private_key", "private-key", "secret_key", "secret-key",
		"client_key", "client-key", "auth", "authorization", "credential",
		"credentials", "cookie", "cookies", "set_cookie", "set-cookie",
		"session", "sessions", "session_id", "session-id", "kubeconfig",
	}
	for _, k := range keys {
		if !IsCredentialKey(k) {
			t.Errorf("JSON 键名面应命中 %q", k)
		}
		in := k + "=" + auditSecret
		if out := Redact(in); strings.Contains(out, auditSecret) || !strings.Contains(out, "****") {
			t.Errorf("文本面应命中 %q：%q -> %q", k, in, out)
		}
		raw := fmt.Sprintf(`{"%s":"%s"}`, k, auditSecret)
		if out := string(RedactJSON([]byte(raw))); strings.Contains(out, auditSecret) {
			t.Errorf("JSON 行应命中 %q：%q", k, out)
		}
	}
}
