package logredact

import "testing"

// 同长度秘密必须按字典序决胜（总序），否则互相重叠的两个同长度秘密会因输入
// 顺序不同产出不同掩码结果。RedactSecrets 按实参逆序传入也要得到同一答案。
func TestRedactSecretsEqualLengthTieBreak(t *testing.T) {
	if got := RedactSecrets("abc", "bc", "ab"); got != "***c" {
		t.Fatalf("同长度秘密应按字典序决胜（ab 先于 bc），实得 %q", got)
	}
	if got := RedactSecrets("abc", "ab", "bc"); got != "***c" {
		t.Fatalf("实参顺序不应改变同长度秘密的结果，实得 %q", got)
	}
}

// Masker 的 origins 来自 map（遍历顺序随机）：没有字典序决胜时，同一份状态
// 对同一输入会随机产出不同掩码（«T1»c 或 a«T2»）。多次调用必须恒得同一结果。
func TestMaskerEqualLengthSecretsDeterministic(t *testing.T) {
	m := NewMasker()
	t1 := m.AddSecret("ab")
	m.AddSecret("bc")
	want := t1 + "c" // "ab" 字典序先于 "bc"
	for i := 0; i < 200; i++ {
		if got := m.Mask("abc"); got != want {
			t.Fatalf("第 %d 次 Mask 结果不稳定：got %q want %q（同长度秘密须按字典序决胜）", i, got, want)
		}
	}
}
