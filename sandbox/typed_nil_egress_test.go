package sandbox

import "testing"

// SatisfiedVerdict 的 provider 参数是 any：typed-nil 后端在类型断言上会命中
// EgressVerifier / EgressEnforcer，随后在 nil 接收者的方法里 panic。必须与
// 「未声明出口能力」同判（判不满足），不得 panic。
func TestSatisfiedVerdictRejectsTypedNilProvider(t *testing.T) {
	spec := EgressSpec{Mode: EgressProxy, Proxy: "http://127.0.0.1:3128"}

	var enf *fakeEnforcer
	if _, err := spec.SatisfiedVerdict(enf); err == nil {
		t.Fatal("typed-nil EgressEnforcer 必须判不满足")
	}
	if err := spec.SatisfiedBy(enf); err == nil {
		t.Fatal("SatisfiedBy 与 SatisfiedVerdict 判定必须一致")
	}

	var ver *fakeVerifier
	if _, err := spec.SatisfiedVerdict(ver); err == nil {
		t.Fatal("typed-nil EgressVerifier 必须判不满足")
	}
}
