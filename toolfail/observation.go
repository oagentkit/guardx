package toolfail

import "slices"

// observation.go —— 「未施加类结果 → 模型观察」生成面（guardx#237 下沉件）。
//
// 工具调用有一族结果**不是失败**：副作用确定未施加（审批拒绝、额度闸拒绝、
// 资源竞争）。它们必须回喂模型一条观察——不回填，模型侧就悬着一条没有
// 结果的工具请求（协议上不成立，且历史完整性判定会把整份会话判成半截）。
// 回填措辞又极易被误读为「已执行」——这族文案的共同事实是**副作用没有
// 施加**，措辞漂移会直接变成模型行为漂移（把「没做」当「做了」继续往下走）。
//
// 与本包 Remediation/Guidance 的分工：那族回答「失败了下一步怎么办」，
// 本族回答「没做也没失败，如实告诉模型发生了什么」——同为面向模型的
// 生成判据，单源防措辞分叉。
//
// 生命周期: Experimental（随本包定级；初值如实记为不承诺兼容）。

// NotApplied 未施加类结果的分类（副作用确定未施加的到达路径）。
type NotApplied string

const (
	// NotAppliedApprovalDenied 人工审批拒绝（准入闸判「不获准」）。
	NotAppliedApprovalDenied NotApplied = "approval_denied"
	// NotAppliedBudgetDenied 额度/预算闸拒绝（预算用尽，配额闸判「不放行」）。
	NotAppliedBudgetDenied NotApplied = "budget_denied"
	// NotAppliedContended 资源竞争未施加（连执行权都没拿到——多副本常态路径，
	// 不是故障）。
	NotAppliedContended NotApplied = "contended"
)

// notAppliedAll 词表全集（判定与枚举同源，不另写清单）。
var notAppliedAll = map[NotApplied]bool{
	NotAppliedApprovalDenied: true,
	NotAppliedBudgetDenied:   true,
	NotAppliedContended:      true,
}

// notAppliedObservations 缺省观察文案表。
//
// 措辞纪律（改表前读）：每条必须让模型无法误读为「已执行」——「副作用
// 未施加」是这族的共同事实，必须显式说出；下一步指令按分类给（改方案 /
// 基于已有证据收口 / 稍后重试）。宿主如需按业务措辞覆盖，在自己的装配
// 层覆盖（本表是框架缺省，不是唯一出口）。
var notAppliedObservations = map[NotApplied]string{
	NotAppliedApprovalDenied: "工具调用被人工审批拒绝，副作用未施加；请调整方案或改用其他工具。",
	NotAppliedBudgetDenied:   "工具调用被额度闸拒绝（预算用尽），副作用未施加；请基于已有证据给出结论，不要再请求已超额的工具。",
	NotAppliedContended:      "工具未执行：资源正被其他执行者占用（本次未施加任何副作用），请稍后重试或改用其他方案。",
}

// Valid 报告分类是否在词表内。
func (k NotApplied) Valid() bool { return notAppliedAll[k] }

// AllNotApplied 返回词表全部取值（排序后的新切片）。
func AllNotApplied() []NotApplied {
	out := make([]NotApplied, 0, len(notAppliedAll))
	for k := range notAppliedAll {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Observation 未施加类结果回喂模型的观察文本（缺省文案表单源）。
// 词表外的分类返回空串——不猜措辞（猜出来的文案没人校对过，比空更危险）。
func Observation(k NotApplied) string {
	return notAppliedObservations[k]
}
