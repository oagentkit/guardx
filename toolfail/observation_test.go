package toolfail

import (
	"strings"
	"testing"
)

// TestObservationCoversAllKinds 词表全覆盖：每个分类都有缺省文案，且措辞
// 钉住「副作用未施加」这一共同事实（防误读为已执行——措辞漂移即行为漂移）。
func TestObservationCoversAllKinds(t *testing.T) {
	kinds := AllNotApplied()
	if len(kinds) != 3 {
		t.Fatalf("词表应 3 值: %v", kinds)
	}
	for _, k := range kinds {
		if !k.Valid() {
			t.Errorf("%q 应在词表内", k)
		}
		text := Observation(k)
		if text == "" {
			t.Errorf("%q 缺观察文案", k)
			continue
		}
		// 共同事实必须显式说出：没做的不能读成做了
		if !strings.Contains(text, "未施加") {
			t.Errorf("%q 文案未显式声明「副作用未施加」: %q", k, text)
		}
	}
}

// TestObservationUnknownKind 词表外不猜措辞（返回空串）。
func TestObservationUnknownKind(t *testing.T) {
	if got := Observation(NotApplied("mystery")); got != "" {
		t.Fatalf("词表外应返回空串（不猜）: %q", got)
	}
	if NotApplied("mystery").Valid() {
		t.Fatal("词表外应 Valid=false")
	}
}

// TestObservationTextsFrozen 缺省文案逐字钉住——它们是下游兼容基线
// （runtime 三处回填曾逐字使用这些文本；改表=改下游模型看到的措辞）。
func TestObservationTextsFrozen(t *testing.T) {
	want := map[NotApplied]string{
		NotAppliedApprovalDenied: "工具调用被人工审批拒绝，副作用未施加；请调整方案或改用其他工具。",
		NotAppliedBudgetDenied:   "工具调用被额度闸拒绝（预算用尽），副作用未施加；请基于已有证据给出结论，不要再请求已超额的工具。",
		NotAppliedContended:      "工具未执行：资源正被其他执行者占用（本次未施加任何副作用），请稍后重试或改用其他方案。",
	}
	for k, w := range want {
		if got := Observation(k); got != w {
			t.Errorf("%q 文案漂移:\n got: %q\nwant: %q", k, got, w)
		}
	}
}
