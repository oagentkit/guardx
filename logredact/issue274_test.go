package logredact

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

type myBytes []byte

type rawEnvelope struct {
	Payload json.RawMessage `json:"payload"`
	Plain   json.RawMessage `json:"plain"`
}

// TestRedactValueRawMessageTopLevel 顶层 json.RawMessage 必须脱敏且保持类型（guardx#274）。
func TestRedactValueRawMessageTopLevel(t *testing.T) {
	in := json.RawMessage(`{"password":"hunter2","note":"keep"}`)
	out, ok := RedactValue(in).(json.RawMessage)
	if !ok {
		t.Fatalf("顶层 json.RawMessage 应还回 json.RawMessage，实得 %T", RedactValue(in))
	}
	if strings.Contains(string(out), "hunter2") {
		t.Fatalf("顶层 json.RawMessage 中的 password 原样泄漏: %s", out)
	}
	if !json.Valid(out) {
		t.Fatalf("脱敏结果应仍是合法 JSON: %s", out)
	}
	if !strings.Contains(string(out), "keep") {
		t.Errorf("非敏感字段应保留: %s", out)
	}
}

// TestRedactValueNamedByteSlice 命名 []byte 类型保持类型并脱敏（guardx#274）。
func TestRedactValueNamedByteSlice(t *testing.T) {
	jsonIn := myBytes(`{"token":"secret-token"}`)
	out, ok := RedactValue(jsonIn).(myBytes)
	if !ok {
		t.Fatalf("命名 []byte 应还回同类型，实得 %T", RedactValue(jsonIn))
	}
	if strings.Contains(string(out), "secret-token") {
		t.Fatalf("命名 []byte（JSON）未脱敏: %s", out)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("命名 []byte（JSON）脱敏结果应是合法 JSON: %s", out)
	}

	textIn := myBytes("token=ghp_namedsecret&x=1")
	out2, ok := RedactValue(textIn).(myBytes)
	if !ok {
		t.Fatalf("命名 []byte 文本应还回同类型，实得 %T", RedactValue(textIn))
	}
	if strings.Contains(string(out2), "ghp_namedsecret") {
		t.Fatalf("命名 []byte（文本）未脱敏: %s", out2)
	}
}

// TestRedactValueByteArray 字节数组保持数组类型且不泄漏原文（guardx#274）。
func TestRedactValueByteArray(t *testing.T) {
	var in [64]byte
	copy(in[:], `{"password":"hunter2"}`)
	out, ok := RedactValue(in).([64]byte)
	if !ok {
		t.Fatalf("[64]byte 应还回 [64]byte，实得 %T", RedactValue(in))
	}
	if bytes.Contains(out[:], []byte("hunter2")) {
		t.Fatalf("[64]byte 中的 password 原样泄漏: %q", out)
	}
	// 非 JSON 文本的字节数组同样不得泄漏凭据。
	var text [48]byte
	copy(text[:], "token=ghp_arraysecret&a=1")
	out2, ok := RedactValue(text).([48]byte)
	if !ok {
		t.Fatalf("[48]byte 应还回 [48]byte，实得 %T", RedactValue(text))
	}
	if bytes.Contains(out2[:], []byte("ghp_arraysecret")) {
		t.Fatalf("[48]byte 中的 token 原样泄漏: %q", out2)
	}
}

// TestRedactValueRawMessageNested 嵌套在 struct / map 中的 json.RawMessage 必须脱敏
// 且类型可回填（此前 walkAssignable 类型失配兜底成原值 ⇒ 原样泄漏，guardx#274）。
func TestRedactValueRawMessageNested(t *testing.T) {
	in := rawEnvelope{
		Payload: json.RawMessage(`{"password":"hunter2"}`),
		Plain:   json.RawMessage(`{"note":"keep"}`),
	}
	out, ok := RedactValue(in).(rawEnvelope)
	if !ok {
		t.Fatalf("struct 应还回同类型，实得 %T", RedactValue(in))
	}
	if strings.Contains(string(out.Payload), "hunter2") {
		t.Fatalf("struct 内 json.RawMessage 字段原样泄漏: %s", out.Payload)
	}
	if !json.Valid(out.Payload) {
		t.Fatalf("struct 内 json.RawMessage 脱敏结果应是合法 JSON: %s", out.Payload)
	}
	if string(out.Plain) != string(in.Plain) {
		t.Errorf("非敏感 RawMessage 应保持内容: got %s want %s", out.Plain, in.Plain)
	}

	m := map[string]json.RawMessage{
		"body": json.RawMessage(`{"password":"hunter2"}`),
		"fine": json.RawMessage(`{"note":"keep"}`),
	}
	mout, ok := RedactValue(m).(map[string]json.RawMessage)
	if !ok {
		t.Fatalf("map[string]json.RawMessage 应还回同类型，实得 %T", RedactValue(m))
	}
	if strings.Contains(string(mout["body"]), "hunter2") {
		t.Fatalf("map 内 json.RawMessage 原样泄漏: %s", mout["body"])
	}
	if !json.Valid(mout["body"]) {
		t.Fatalf("map 内 json.RawMessage 脱敏结果应是合法 JSON: %s", mout["body"])
	}

	type nested struct {
		Bytes myBytes         `json:"bytes"`
		Raw   json.RawMessage `json:"raw"`
	}
	nin := nested{
		Bytes: myBytes(`{"api_key":"k-nested"}`),
		Raw:   json.RawMessage(`{"api_key":"k-raw"}`),
	}
	nout, ok := RedactValue(nin).(nested)
	if !ok {
		t.Fatalf("嵌套命名类型应还回同类型，实得 %T", RedactValue(nin))
	}
	if strings.Contains(string(nout.Bytes), "k-nested") {
		t.Fatalf("struct 内命名 []byte 原样泄漏: %s", nout.Bytes)
	}
	if strings.Contains(string(nout.Raw), "k-raw") {
		t.Fatalf("struct 内 json.RawMessage 原样泄漏: %s", nout.Raw)
	}
}

// TestRedactValuePlainByteSliceKeepsBehavior 普通 []byte 的既有语义保持：UTF-8
// JSON→键感知打码、非 JSON 文本→文本规则、非 UTF-8 二进制原样（guardx#274）。
func TestRedactValuePlainByteSliceKeepsBehavior(t *testing.T) {
	jout, ok := RedactValue([]byte(`{"password":"hunter2"}`)).([]byte)
	if !ok {
		t.Fatalf("[]byte（JSON）应还回 []byte，实得 %T", RedactValue([]byte(`{"password":"hunter2"}`)))
	}
	if strings.Contains(string(jout), "hunter2") || !json.Valid(jout) {
		t.Fatalf("[]byte（JSON）脱敏不符合预期: %s", jout)
	}
	tout, ok := RedactValue([]byte("token=ghp_plainsecret")).([]byte)
	if !ok {
		t.Fatalf("[]byte（文本）应还回 []byte，实得 %T", RedactValue([]byte("token=ghp_plainsecret")))
	}
	if strings.Contains(string(tout), "ghp_plainsecret") {
		t.Fatalf("[]byte（文本）未脱敏: %s", tout)
	}
	bin := []byte{0x00, 0xff, 0xfe}
	if got, ok := RedactValue(bin).([]byte); !ok || !bytes.Equal(got, bin) {
		t.Fatalf("非 UTF-8 二进制应原样保留: %#v", RedactValue(bin))
	}
}
