// egress_spec.go —— 出口策略的**声明面与兑现判据**（自 goagent-kernel/egress 下沉，guardx#233）。
//
// # 它补的是哪一段
//
// `egressmode.go` 已在本包立了三档词表（EgressMode）与后端能力声明接口
// （EgressEnforcer）；但「声明一次执行要求哪一档」「生成子进程环境」「对照
// 实际 env 有没有兑现」「问后端能否兑现与兑现强度」这半边此前留在下游
// goagent-kernel/egress——导致类型与判据分家两仓。本文件与 egress_strength.go
// 把声明面与判据面一并收回本包，与 egressmode.go 同处（词表与判据单源）。
//
// # 本组给什么、不给什么
//
// **给**：① 声明结构体 [EgressSpec]（档位 / 代理地址 / Allow / Bypass）；
// ② 自检 [EgressSpec.Validate]；③ 子进程环境生成 [EgressSpec.Env]；
// ④ 声明 vs 实际 env 对照 [EgressSpec.Verify] / [EgressSpec.VerifyVerdict]；
// ⑤ 后端能力与实测判据 [EgressSpec.SatisfiedBy] / [EgressSpec.SatisfiedVerdict]。
//
// **不给**：代理本体与网络强制实现——代理强制件在本仓 `egressproxy`，URL
// 字面量 SSRF 围栏在本仓 `egress`。三者互补不重叠：
//   - `guardx/egress`：判「这个 URL 能不能出」（字面量 SSRF）；
//   - `guardx/egressproxy`：本地强制代理本体（真拦流量）；
//   - 本组 `sandbox.EgressSpec`：判「这次执行要求哪一档、环境与后端兑现了没」。
//
// # 为什么环境变量这条路对「禁网」不成立
//
// 环境变量只是**建议**：HTTP_PROXY 可以被子进程忽略，静态链接的二进制、
// UDP、原始 socket 都绕得过去。故 EgressDenied 的 Env 与 Verify **直接报错**，
// 而不是伪造一组「看起来禁了」的变量——伪造成功比拒绝更危险：它会让
// 「声明了禁网」在报告里显示为已兑现。
package sandbox

import (
	"fmt"
	"slices"
	"strings"

	"github.com/oekit/pkg/errors"
	"github.com/oekit/pkg/slicex"
)

// EgressSpec 一次执行对出口策略的要求。
type EgressSpec struct {
	// Mode 要求的档位（零值 = EgressUnrestricted）。
	Mode EgressMode
	// Proxy 代理地址（EgressProxy 时必填），形如 "http://127.0.0.1:3128"。
	Proxy string
	// Allow 允许访问的目标（由**代理**判定，本包只原样携带给兑现者）。
	//
	// 刻意**不**写进 NO_PROXY：NO_PROXY 的语义是「绕过代理直连」，与「允许经
	// 代理访问」正好相反。写进去会让允许名单变成豁免名单——代理的拒绝名单、端口
	// 白名单、只读档对它全部失效，而报告里那条声明仍然显示「已兑现」。需要「不经
	// 代理」的目标请写 Bypass，别借 Allow 表达相反的语义。
	Allow []string
	// Bypass 明确**不经代理直连**的目标（写进 NO_PROXY / no_proxy）。
	//
	// 默认空：整条变量都不出现。空值 "NO_PROXY=" 在部分客户端里会被读成「所有
	// 主机都不经代理」，那是比不写更危险的一种形式。
	Bypass []string
}

// Validate 自检声明本身是否可兑现（配置写错即报错，不静默降级）。
func (s EgressSpec) Validate() error {
	if !s.Mode.Valid() {
		return fmt.Errorf("egress: 未知档位 %d", int(s.Mode))
	}
	if s.Mode != EgressProxy {
		return nil
	}
	if strings.TrimSpace(s.Proxy) == "" {
		return errors.New("egress: 要求经代理但没给代理地址（这条声明兑现不了）")
	}
	if !strings.Contains(s.Proxy, "://") {
		return fmt.Errorf("egress: 代理地址 %q 缺少 scheme（形如 http://host:port）", s.Proxy)
	}
	return nil
}

// errEnvCannotEnforce 「禁网」这一档无法用环境变量兑现。
//
// 单独一个哨兵（而不是内联报错文案）：调用方需要区分「这个档位根本不能靠
// 环境变量兑现」（是声明写错了，还是执行环境缺能力）与「变量没下对」
// （拼装问题）——两者的处置完全不同。
var errEnvCannotEnforce = errors.New("egress: 禁网无法从环境变量验证（必须由带能力声明的后端强制）")

// proxyVars 是代理类环境变量的完整清单（大小写各一份：不同运行时的读法不同）。
var proxyVars = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}

// Env 生成子进程应携带的环境（在 base 之上叠加）。
//
// 为什么必须**通过环境显式下发**而不是靠子进程自觉：这是「声明 → 兑现」
// 的唯一可判定通道——Verify 判的就是这份 env。
func (s EgressSpec) Env(base []string) ([]string, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	switch s.Mode {
	case EgressUnrestricted:
		return base, nil
	case EgressDenied:
		// 不伪造「看起来禁网」的变量：环境变量拦不住静态二进制与原始 socket。
		return nil, errors.New("egress: 禁网无法用环境变量兑现，必须由执行后端强制（见 EgressEnforcer）")
	}
	out := make([]string, 0, len(base)+len(proxyVars)+1)
	for _, kv := range base {
		if isProxyVar(kv) {
			continue // 旧值一律覆盖，避免「声明换了、env 还是旧的」
		}
		out = append(out, kv)
	}
	for _, k := range proxyVars {
		out = append(out, k+"="+s.Proxy)
	}
	if len(s.Bypass) > 0 {
		bypass := append([]string(nil), s.Bypass...)
		slices.Sort(bypass) // 确定性：同一份声明必须产出同一份 env
		out = append(out, "NO_PROXY="+strings.Join(bypass, ","))
		out = append(out, "no_proxy="+strings.Join(bypass, ","))
	}
	return out, nil
}

// Verify 判据：实际下发给子进程的 env 是否真的兑现了声明。
//
// 这是本组判据存在的理由——**声明与实际的对照**。env 由调用方在真正 spawn 之前
// 取到，判不过即不执行（而不是执行完再补一句「好像没生效」）。
//
// # 兑现强度看 VerifyVerdict
//
// 本函数只给「成立/不成立」。「以什么强度成立」（建议型 vs 强制型）看
// [EgressSpec.VerifyVerdict]——环境变量兑现出来的**永远是建议型**，这一点不该只
// 写在注释里，而该出现在判据返回值上。
//
// 两项判据（绕过名单 / 代理变量）各只有一个实现、各覆盖全部大小写变体——
// 绕过名单按大小写变体并集判语义等价（防小写 no_proxy=* 绕过）；代理变量
// 六个变量一个不缺、一个不歪（防只配 HTTP_PROXY 而 HTTPS 裸奔）。
func (s EgressSpec) Verify(env map[string]string) error {
	_, err := s.VerifyVerdict(env)
	return err
}

// bypassVars 绕过名单变量的两个大小写变体：客户端读哪个不可知，任何只查一个
// 变体的判据都留了另一条绕过道。
var bypassVars = []string{"NO_PROXY", "no_proxy"}

// verifyBypass 绕过名单判据（单实现）：对两个大小写变体取**并集**后判与声明的
// 语义等价——
//
//   - 两个变体都缺席：声明了绕过 ⇒ 红（名单没兑现）；声明无绕过 ⇒ 绿；
//   - 任一变体在场：并集必须与声明语义等价（顺序与空白无语义），否则红并点名
//     变体与实际值。
//
// 并集口径同时封住两个方向的洞：大写正确而小写携带 `*`（并集多出 `*` ⇒ 红）；
// 只有小写且正确（并集=声明 ⇒ 绿）。空串变体折成空集（视同缺席，与 Env 生成的
// 「整条不出现」形态兼容）。Bypass 为空时并集须为空集，即「无绕过声明不得携带
// NO_PROXY」——同一份实现，不再两份口径各查一半。
func (s EgressSpec) verifyBypass(env map[string]string) error {
	want := normList(s.Bypass)
	var present, union []string
	for _, k := range bypassVars {
		v, ok := env[k]
		if !ok {
			continue
		}
		present = append(present, fmt.Sprintf("%s=%q", k, v))
		union = append(union, strings.Split(v, ",")...)
	}
	if slices.Equal(want, normList(union)) {
		return nil
	}
	if len(want) == 0 {
		return fmt.Errorf("egress: 声明无绕过但环境携带 %s——代理将被绕过架空", strings.Join(present, "、"))
	}
	if len(present) == 0 {
		return fmt.Errorf("egress: 绕过名单未兑现（要求 %v，实际 NO_PROXY/no_proxy 两个变体都缺席）", want)
	}
	return fmt.Errorf("egress: 绕过名单未兑现（要求 %v，实际 %v）", want, present)
}

// verifyProxyVars 代理变量判据：六个变量**一个不缺、一个不歪**。
//
// Env 自己写的就是全部六个（proxyVars），而客户端各读各的——curl 读
// http_proxy、多数 SDK 读 HTTPS_PROXY、Go 的 ProxyFromEnvironment 小写优先。
// 于是「缺一个」意味着某一类流量根本没代理（HTTPS 裸奔），「指到别处」意味着
// 流量走了一条声明从未授权的链路。两种形态都点名列出：缺失与异值的处置不同
// （补变量 vs 查污染源）。
func (s EgressSpec) verifyProxyVars(env map[string]string) error {
	var missing, wrong []string
	for _, k := range proxyVars {
		v, ok := env[k]
		switch {
		case !ok:
			missing = append(missing, k)
		case v != s.Proxy:
			wrong = append(wrong, fmt.Sprintf("%s=%s", k, v))
		}
	}
	if len(missing) == 0 && len(wrong) == 0 {
		return nil
	}
	return fmt.Errorf("egress: 子进程环境未兑现代理声明（要求 %s；缺失 %v；异值 %v）", s.Proxy, missing, wrong)
}

// normList 折成「去空白、去空条目、排序、去重」的形态（比较目标清单前先归一）。
//
// 去重是并集判据的前提：同一目标出现在两个大小写变体里时，折半后的清单须与
// 单次声明的清单等价，重复项会把等价判成失配。
func normList(items []string) []string {
	out := slicex.Filter(slicex.Map(items, strings.TrimSpace), func(x string) bool { return x != "" })
	slices.Sort(out)
	return slices.Compact(out)
}

func isProxyVar(kv string) bool {
	i := strings.IndexByte(kv, '=')
	if i <= 0 {
		return false
	}
	name := kv[:i]
	for _, v := range proxyVars {
		if name == v {
			return true
		}
	}
	return name == "NO_PROXY" || name == "no_proxy"
}

// SatisfiedBy 判一个后端能否兑现本声明。
//
// 未实现 [EgressEnforcer] 的后端一律判**不满足**：它没有做出任何声明，
// 而「没声明」不等于「不受限」——在安全判据里，沉默必须按最弱处理。
//
// # 兑现强度看 SatisfiedVerdict
//
// 本函数只给「成立/不成立」；「以什么强度成立」（后端强制 vs 仅环境变量建议）
// 看 [EgressSpec.SatisfiedVerdict]——判据同一份，差别只在返回值多带了强度。
func (s EgressSpec) SatisfiedBy(provider any) error {
	_, err := s.SatisfiedVerdict(provider)
	return err
}
