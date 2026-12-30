// Package permgate 工具调用许可判定链：谁在什么模式下对什么输入得到
// allow/ask/deny。对标 ZCode permission/service.ts 的优先级状态机——顺序是
// 踩坑固化的，别调换：
//
// 生命周期: Experimental——未过一个 minor 无 breaking 窗口（api-compat.md 晋级条件一），初值如实记为不承诺兼容。
//
//	requiresUserInteraction → ask（交互型工具天然要用户）
//	alwaysAsk 硬阻断段 → disallowed/project-deny 仍压过「问」（被硬禁的
//	  工具不能退化成「弹窗一点就能跑」）
//	alwaysAsk 只读拦截段 → 只读档的非只读工具直接拒——「禁」压过会话钥匙
//	  （guardx#182：会话授权对普通写工具在只读档同样被拦，两路径同参，
//	  敏感度倒挂的钥匙旁路不复存在）
//	alwaysAsk 会话授权段 → 命中即放行（钥匙是本会话的授权；只读档例外见上）
//	disallowed → deny
//	project deny → deny
//	配置白名单 → allow（break-glass 位次，issue #58：运维显式加白是「比模式
//	  更强的信任」，压过只读档与 project ask；硬禁仍在它前面——白名单不是
//	  绕禁的后门）
//	只读拦截 → deny（只读档的非只读工具直接拒——「禁」压过「问」）
//	yolo → 放行（alwaysAsk 与一切「禁」都在它前面——yolo 跳过的是「问」不是「禁」）
//	project ask → ask
//	只读模式 → 只读工具放行、其余拦下
//	project allow → allow
//	预批钩子 → allow（WebFetch URL 白名单类）
//	兜底 → 会话授权、只读工具放行，其余 ask
//
// 「只读拦截」段是「只读模式」段的前置影子：只读档对非只读工具是「禁」不是
// 「问」——它必须压过 alwaysAsk 与 project ask 两处「问」，否则只读退化成
// 「换个姿势问」（issue #24）。它与后段同 RuleID/Reason，审计口径不变；
// mode 之间互斥，故它与 yolo 段无交集。唯一的例外是配置白名单（#58 的
// break-glass）：只读档默认禁写，但运维对单个工具的显式加白压得过模式档
// （下游不再需要在 permgate 之外私设一层本地 override，授权真相只有一份）。
//
// 与 agentkit policy（操作审计门：四模式裁决矩阵）正交：policy 裁「业务操作
// 该不该做」，permgate 裁「这次工具调用要不要人确认」。
//
// 规则内容匹配（对标 matchesRuleContent）：精确 / `prefix:*` 前缀（prefix 或
// prefix+空白开头——空白含换行，换行同属命令分隔）/ `*` 通配（跨行透明）。
// 三形态不可混用（guardx#183）：`:*` 前缀里又写 `*` 的写法判定期退化为整串
// 通配并经 OnConfigWarn 告警，规则不得静默死字。
// deny/ask 侧另做两层匹配前归一（#340/#362/#364）：段面引号/续行/命令词大小写、
// 参数区短旗写法（-Rf / -fR / -fr / -f -r 折成同一短旗簇）与规则 Content 的
// 不可见/兼容字符（NBSP/零宽空格/全角标点等折成 ASCII）；allow 侧只做 #340
// 的段归一，旗标与规则内容保持字面严格（allow 规则按字面匹配旗标，-r ≠ -R）。
// 匹配对象从工具输入提取（字段名按 Service.SubjectKeys 清单，缺省
// command/url/file_path/path/pattern/patch_text，或字符串输入本身）；类型化
// 输入（map[string]string、struct 及其字段/json tag）同样参与提取（#65/#72：
// 此前这些形态静默落空，内容级 deny 对类型化调用方全部失配——fail-open）。
//
// ⚠️ subject 键清单是 ZCode 的领域词汇惯例（#86）：上述 6 键只是缺省值，不是
// 普遍契约。工具输入 schema 用其他字段名（cmd/script/target …）的宿主**必须**
// 配置 Service.SubjectKeys 声明自己的匹配对象字段——清单外字段是匹配盲区，
// 内容级 deny 规则对它们静默失效（规则还在配置里、审计显示「未命中 deny」，
// 实为死字且零报错，是 deny 规则最坏的失效形态）。为此 deny 档的失配另有
// fail-loud 出口：输入是 map/struct 形态却提取不出任何 subject 面时，经
// Service.OnConfigWarn 回调显式暴露（allow/ask 失配落 ask 兜底本就保守，
// 不告警）。工具名等价（Edit 规则匹配 Write 的写面特例）同样外置：
// Service.ToolEquivalence 钩子，nil = DefaultToolEquivalence（即原特例）。
//
// 复合命令（#62/#71/#129）：command 形态的匹配对象先按 shell 操作符（`&`
// 含 `&&`、`||` `;` `|` 换行，引号内不拆）拆段，段级命中的量词按规则极性取
// fail-closed 侧
// ——allow/会话授权要求**每段**都命中（`git status && curl evil` 不得搭
// `git status:*` 的车），deny/ask 只要**任一段**命中（复合命令里混进一段
// 危险命令即拦）。不追求完整 shell 语法：真 AST 形态（引号嵌套、算术展开等）
// 归 tools/bashguard，本包只做 stdlib 操作符切分，拆不动的形态宁可让 allow
// 失配（落 ask），不得让操作符后的命令搭车放行。
// 命令替换（#144/#181）：段内含未引用化的 `$(`、反引号、`${` 时该段 allow
// 恒失配（单引号内为字面；双引号内照样执行/展开，不豁免）——替换体的真实
// 命令运行期才展开，字面前缀核对不了它，宁可落 ask（hasCommandSubstitution）；
// deny/ask 侧同面（#181）：替换体段**视为命中**——替换体不可字面核对而 deny
// 是最后一道硬闸，yolo/白名单下 deny 失配即无确认放行（漏放方向），宁可误拦。
// 派发器（#181/#241）：`eval`、`sh|bash|zsh|dash|ksh -c` 形态的首操作数/-c 值是
// 运行期真实执行的脚本，splitCommand 把它递归拆段并入（原段保留）——deny
// 的「任一段命中」由此看见派发器内层，allow 的「每段命中」只更严。
// 词法面单源是 UnwrapDispatch（#241）：此前本包与 tools/bashguard 各持一份
// 实现且覆盖面漂移（前缀派发链与「选项间夹裸 operand」只在 bashguard 侧有）
// ——漂的那份决定了门禁拦什么；现两处共用同一份。依赖方向使单源只能落在
// 本仓：tools 反向依赖 guardx（tier 2 → tier 0），guardx 不得 import tools。
// 重定向（#161）：段内含未加引号包裹的 `>` `<`（覆盖 `>>` `2>` `2>&1` `<<` 等）
// 时该段 allow 恒失配——重定向目标路径不在任何规则的审视面内，
// `git status > /etc/passwd` 不得搭 `git status:*` 的车放行；与替换体守门
// 语义有一处不同：单、双引号内都是字面（双引号内的 `>` 不构成重定向，
// `git status "a>b"` 不得误伤），反斜杠转义 `\>` 亦为字面（hasRedirect）。
// 目标程序自派发（#309）：`find -exec/-execdir/-ok/-okdir` 与 `xargs` 的执行
// operand 是目标程序自身的参数语法、不进 UnwrapDispatch 段面——allow 侧含
// 这类形态的段恒失配（与 hasRedirect 同方向：`find:*` / `xargs:*` 不得放行
// 内层命令），deny/ask 侧视为命中（与命令替换守门同方向：yolo/白名单下
// deny 失配即无确认放行，宁可误拦；hasSelfDispatch）。
package permgate

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/oekit/pkg/cache"
)

// Behavior 判定行为。
type Behavior string

const (
	Allow Behavior = "allow"
	Ask   Behavior = "ask"
	Deny  Behavior = "deny"
)

// Mode 会话模式。
type Mode string

const (
	// ModeDefault 正常模式（兜底：只读放行、其余问）。
	ModeDefault Mode = "default"
	// ModeYolo 直通模式（跳过确认——但压不过 alwaysAsk 与硬禁）。
	ModeYolo Mode = "yolo"
	// ModeReadOnly 只读模式（plan 类：只放行只读工具）。
	ModeReadOnly Mode = "read_only"
)

// Capability 工具能力自报（注册期声明）。
type Capability struct {
	// ReadOnly 只读工具（读后无副作用）。
	ReadOnly bool
	// AlwaysAsk 工具自报必须逐次确认（不可被模式/白名单绕过，只可被硬阻断
	// 与会话授权短路）。
	AlwaysAsk bool
	// RequiresUserInteraction 用户交互型工具（AskUserQuestion 类）。
	RequiresUserInteraction bool
}

// Rule 单条许可规则。
type Rule struct {
	// ToolName 工具名；等价工具名按 Service.ToolEquivalence 判定（nil =
	// DefaultToolEquivalence：Edit 规则匹配 Write 的写面等价，ZCode 特例）。
	ToolName string
	// Content 输入内容模式（command/url/路径）：空 = 该工具全部调用；
	// "git status:*" 前缀（空白边界，命令形态专用）；含 * 通配；否则精确等值。
	// ⚠ 三种形态不可混用（guardx#183）：`:*` 前缀里又写 `*`（如
	// "*/etc/passwd:*"）的混用写法此前是静默死字（字面前缀与通配两个分支都
	// 不命中）——现判定期退化为 glob 前缀匹配并经 OnConfigWarn 告警，但正确
	// 写法是单一形态：前缀意图写作 "prefix:*"，通配意图写作 "*prefix*"。
	// deny/ask 档的 Content 匹配前会折叠不可见/兼容字符并归一短旗写法（#362/#364）；
	// allow 档按字面匹配（-r 与 -R 不等价）。
	// ⚠ 路径规则用 wildcard 形态（"/repo/data/*"）而非前缀形态——前缀边界是
	// 空白/制表符，对路径子树形同虚设；路径 subject 匹配前会 filepath.Clean
	//（`..` 穿越不命中），符号链接围栏归执行器——单源见 sandbox.FSFence
	//（文本严格档 + EvalSymlinks 落地 + cwd 语义，guardx#117）。
	Content string
}

// Ruleset 三档规则集。
type Ruleset struct {
	Allow []Rule
	Ask   []Rule
	Deny  []Rule
}

// Decision 判定结果（RuleID 结构化审计）。
type Decision struct {
	Behavior Behavior
	RuleID   string
	Reason   string
}

// Service 许可判定器。零值可用（全部走兜底档）。
//
// 并发契约（issue #66）：Check/AllowForSession/ResetSession/Update/SessionAllows
// 之间并发安全——Check 全程只读锁内快照，Update 在锁内整体换配置。导出的
// 配置字段（AllowedTools/DisallowedTools/ProjectRules/Preapprove/SubjectKeys/
// ToolEquivalence/OnConfigWarn）视为**装配期字段**：直接赋值只允许发生在并发
// 使用开始前；运行期热更新一律经 Update 换**新值**（不得原地改切片元素——
// 快照共享底层数组，原地改与并发读仍构成竞争），也不得在 Update 回调里再调
// 本包方法（非重入锁，会死锁）。
type Service struct {
	// AllowedTools 配置级白名单（工具名集合）。break-glass 位次（#58）：
	// 运维显式加白压过只读档与 project ask，但压不过 disallowed/project deny。
	AllowedTools map[string]bool
	// DisallowedTools 配置级黑名单（压过 yolo、alwaysAsk 的确认段与白名单）。
	DisallowedTools map[string]bool
	// ProjectRules 项目/产品级规则集。
	ProjectRules Ruleset
	// Preapprove 预批钩子（WebFetch URL 白名单类）：返回非空 ruleID 即放行。
	// 判定位次在项目 allow 之后、配置白名单之后（plan 拦截压得过预批）。
	Preapprove func(ctx context.Context, tool string, input any) (ruleID string, ok bool)
	// SubjectKeys 工具输入里参与内容匹配的字段名清单（#86）。零值/空 = 内置
	// 6 键 command/url/file_path/path/pattern/patch_text（ZCode 领域词汇惯例，
	// 向后兼容）。⚠️ 工具输入 schema 用其他字段名（cmd/script/target …）的
	// 宿主**必须**配置本清单：清单外字段是匹配盲区，内容级规则对它们静默
	// 失配；deny 规则的这类失配经 OnConfigWarn fail-loud。清单按声明顺序
	// 提取；形态特判跟随键名本身——名为 command 的键仍按复合命令拆段、
	// file_path/path 仍先 filepath.Clean，清单里的自定义键按单段原样匹配
	// （命令形态的字段建议沿用内置名 command，或由宿主拆段后匹配）。
	SubjectKeys []string
	// ToolEquivalence 工具名等价钩子（#86）：a 为规则声明的工具名、b 为实际
	// 调用的工具名，等价（规则应覆盖该调用）返回 true——精确相等无需钩子。
	// nil = DefaultToolEquivalence（Edit 规则匹配 Write 的写面等价，ZCode
	// 特例降级为缺省实现）。宿主工具命名不同（EditFile/ApplyPatch …）时
	// 声明自己的写面等价，不必为每个变体名重复配规则。钩子是**替换**不是
	// 叠加：配置后 ZCode 特例不再自动生效，需要就写进自己的实现里。
	ToolEquivalence func(a, b string) bool
	// OnConfigWarn 配置疑点告警回调（#86 fail-loud）：本包无日志依赖，宿主
	// 经它接自己的日志/计数面。告警点：deny 内容规则在「输入是 map/struct 形态
	// 但提取不出清单内任何 subject 字段」的调用上无法评估（该规则对此调用形同
	// 虚设，而后续档位可能放行）；混用 `:*` 与 `*` 的规则（#183）；规则 Content
	// 携带不可见/兼容字符（#364，Check 与 Update 装配点均告警）。默认 no-op（零值可用）。
	// 回调在 Check 路径上同步触发且可能并发，必须轻量并自行保证并发安全；
	// 告警频度（同一规则反复触发）由宿主去重。allow/ask 失配落 ask 兜底
	// 本就保守，不告警。
	OnConfigWarn func(msg string)

	mu           sync.Mutex
	sessionRules Ruleset
}

// config Check 全程持有的配置快照（#66）：锁内取，锁外只读——热更新经 Update
// 整体换值后，进行中的判定仍基于取快照时刻的一致视图。subjectKeys/equiv/warn
// 是三个可配置面（#86）的**解析结果**：零值已在 snapshot 落到缺省实现
// （defaultSubjectKeys / DefaultToolEquivalence / no-op），判定路径上不再做
// 零值分叉。
type config struct {
	allowed     map[string]bool
	disallowed  map[string]bool
	project     Ruleset
	preapprove  func(context.Context, string, any) (string, bool)
	subjectKeys []string
	equiv       func(a, b string) bool
	warn        func(msg string)
}

// snapshot 锁内拷贝配置（map 引用 + 三个 slice 头，浅拷贝即可——Update 语义
// 要求换新值而非原地改）。#86 的三个可配置面在这里一并解析零值。
// 同时收集规则内容的字符形态疑点（#364）：调用方在解锁后经 OnConfigWarn 发出
// （回调不在锁内触发，避免宿主回调重入本包方法死锁）。
func (s *Service) snapshot() (config, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := s.SubjectKeys
	if len(keys) == 0 {
		keys = defaultSubjectKeys
	}
	equiv := s.ToolEquivalence
	if equiv == nil {
		equiv = DefaultToolEquivalence
	}
	cfg := config{
		allowed:     s.AllowedTools,
		disallowed:  s.DisallowedTools,
		project:     s.ProjectRules,
		preapprove:  s.Preapprove,
		subjectKeys: keys,
		equiv:       equiv,
		warn:        s.OnConfigWarn,
	}
	return cfg, ruleContentWarns(s.ProjectRules)
}

// Update 运行期配置热更新（#66）：fn 在锁内拿到 Service 本体，对配置字段
// **整体赋新值**；与并发 Check 安全交错（Check 持锁内快照）。约束见类型注释。
// 规则内容字符形态疑点（#364）在解锁后经 OnConfigWarn 告警，装配即 fail-loud。
func (s *Service) Update(fn func(*Service)) {
	s.mu.Lock()
	var warn func(string)
	var warns []string
	func() {
		defer s.mu.Unlock()
		fn(s)
		warn = s.OnConfigWarn
		warns = ruleContentWarns(s.ProjectRules)
	}()
	emitConfigWarns(warn, warns)
}

// emitConfigWarns 把装配期规则疑点转交宿主告警回调（nil = no-op）。
func emitConfigWarns(warn func(string), msgs []string) {
	if warn == nil {
		return
	}
	for _, msg := range msgs {
		warn(msg)
	}
}

// Check 判定一次工具调用。input 为工具入参（string、map[string]any、
// map[string]string 或 struct 等类型化形态——内容字段按 subjectKeys 名单提取）。
// 分段优先级见包注释——顺序是踩坑固化的，别调换。
func (s *Service) Check(ctx context.Context, tool string, input any, mode Mode, cap Capability) Decision {
	cfg, cfgWarns := s.snapshot()
	emitConfigWarns(cfg.warn, cfgWarns)
	switch {
	case cap.RequiresUserInteraction:
		return s.checkUserInteraction(cfg, tool, input)
	case cap.AlwaysAsk:
		return s.checkAlwaysAsk(cfg, tool, input, mode, cap)
	default:
		return s.checkStandard(ctx, cfg, tool, input, mode, cap)
	}
}

// decision 构造判定结果（RuleID 结构化审计）。
func decision(b Behavior, ruleID, reason string) Decision {
	return Decision{Behavior: b, RuleID: ruleID, Reason: reason}
}

// checkUserInteraction 交互型工具：硬禁与项目 deny 压过交互段——被 deny 的
// 交互型工具不该退化成「弹窗一点就能跑」（与 alwaysAsk 段同纪律）。
func (s *Service) checkUserInteraction(cfg config, tool string, input any) Decision {
	if d, hit := hardDeny(cfg, tool, input); hit {
		return d
	}
	return decision(Ask, "tool.userInteraction", "交互型工具需要用户参与: "+tool)
}

// checkAlwaysAsk 逐次确认工具：先走硬阻断，再看只读拦截，最后会话授权与问——
// 不可被模式/白名单放行。
//
// 只读拦截插在会话授权**之前**（guardx#182）：只读档对非只读工具是「禁」
// 不是「问」，也压过会话钥匙——否则敏感度倒挂（#182 修前：会话授权对
// AlwaysAsk 写工具先于只读拦截放行、对普通写工具却被只读拦截拒绝，同一把
// 钥匙两条路径方向相反）。会话授权在只读档之外保持「不看模式」的既有语义。
// 配置白名单不在此段放行（Capability 注释：AlwaysAsk 不可被白名单绕过）。
func (s *Service) checkAlwaysAsk(cfg config, tool string, input any, mode Mode, cap Capability) Decision {
	if d, hit := hardDeny(cfg, tool, input); hit {
		return d
	}
	if readonlyWrite(mode, cap) {
		return readonlyDeny(tool)
	}
	if matchRules(s.sessionRuleSet().Allow, Allow, tool, input, cfg) {
		return decision(Allow, "rule.session.allow", "本会话已授权: "+tool)
	}
	return decision(Ask, "tool.alwaysAsk", "工具要求逐次确认: "+tool)
}

// readonlyWrite 只读档里的非只读工具（写入类）——只读模式对它是「禁」。
//
// 判据与 checkStandard 的只读段同源：只有 cap.ReadOnly 的工具在只读档放行。
// mode 之间互斥，故本判据与 yolo 段永不同真。唯一例外是配置白名单
// （checkStandard 的 break-glass 位次，#58）——本段不含白名单短路：
// AlwaysAsk 工具本就不可被白名单绕过。
func readonlyWrite(mode Mode, cap Capability) bool {
	return mode == ModeReadOnly && !cap.ReadOnly
}

// readonlyDeny 只读拦截的裁决（单源）：与 checkStandard 只读段的 Deny 分支
// 同 RuleID/Reason——审计口径不因拦截位次而变。
func readonlyDeny(tool string) Decision {
	return decision(Deny, "mode.read_only", "只读模式拦下写入: "+tool)
}

// hardDeny 硬阻断单源（checkUserInteraction/checkAlwaysAsk/checkStandard 三段
// 此前逐字重复）：显式禁用工具与项目 deny 规则压过一切（含配置白名单的
// break-glass 位次——白名单不是绕禁的后门）——交互型/逐次确认类工具被 deny
// 时是 Deny 而非退化为「一点就能跑」的 ask（v0.10.30 审计语义，收口轮单源化）。
func hardDeny(cfg config, tool string, input any) (Decision, bool) {
	if cfg.disallowed[tool] {
		return decision(Deny, "rule.disallowedTools", "工具被显式禁用: "+tool), true
	}
	if matchRules(cfg.project.Deny, Deny, tool, input, cfg) {
		return decision(Deny, "rule.project.deny", "项目规则拒绝: "+tool), true
	}
	return Decision{}, false
}

// checkStandard 常规判定主干：与 ZCode 的历史差异——一切「禁」压过 yolo
// （其源码注释自述 yolo 先于硬禁是兼容遗留——新装配没有这个包袱）。
// yolo 跳过的是「问」，不是「禁」。
func (s *Service) checkStandard(ctx context.Context, cfg config, tool string, input any, mode Mode, cap Capability) Decision {
	switch {
	case cfg.disallowed[tool]:
		return decision(Deny, "rule.disallowedTools", "工具被显式禁用: "+tool)
	case matchRules(cfg.project.Deny, Deny, tool, input, cfg):
		return decision(Deny, "rule.project.deny", "项目规则拒绝: "+tool)
	case cfg.allowed[tool]:
		// 配置白名单 break-glass（#58）：运维显式加白是「比模式更强的信任」
		// ——压过只读档与 project ask（只读巡检/演示下仍放行单个显式信任的
		// 写工具）。硬禁（disallowed/project deny）在它前面。RuleID 标
		// rule.allowedTools 而非模式放行，审计可辨。
		return decision(Allow, "rule.allowedTools", "白名单放行: "+tool)
	case readonlyWrite(mode, cap):
		// 只读拦截：只读档对非只读工具是「禁」不是「问」——必须压过
		// project ask，否则只读退化成「换个姿势问」（issue #24）。
		return readonlyDeny(tool)
	case mode == ModeYolo:
		return decision(Allow, "mode.yolo", "yolo 模式直通")
	case matchRules(cfg.project.Ask, Ask, tool, input, cfg):
		return decision(Ask, "rule.project.ask", "项目规则要求确认: "+tool)
	case mode == ModeReadOnly:
		if cap.ReadOnly {
			return decision(Allow, "mode.read_only", "只读模式放行只读工具")
		}
		return readonlyDeny(tool)
	case matchRules(cfg.project.Allow, Allow, tool, input, cfg):
		return decision(Allow, "rule.project.allow", "项目规则放行: "+tool)
	}
	if ruleID, ok := preapproved(ctx, cfg, tool, input); ok {
		return decision(Allow, ruleID, "预批放行: "+tool)
	}
	return s.checkFallback(cfg, tool, input, cap)
}

// checkFallback 兜底段：会话授权 → 只读放行 → 默认确认。
// （配置白名单已前移至 checkStandard 的 break-glass 位次。）
func (s *Service) checkFallback(cfg config, tool string, input any, cap Capability) Decision {
	switch {
	case matchRules(s.sessionRuleSet().Allow, Allow, tool, input, cfg):
		// 会话授权同样覆盖普通工具的 ask 兜底（比 ZCode 只在 alwaysAsk 段查
		// 会话规则更完整——用户点了「总是允许」不该再被问）
		return decision(Allow, "rule.session.allow", "本会话已授权: "+tool)
	case cap.ReadOnly:
		return decision(Allow, "cap.readOnly", "只读工具放行")
	default:
		return decision(Ask, "mode.default", "默认确认: "+tool)
	}
}

func preapproved(ctx context.Context, cfg config, tool string, input any) (string, bool) {
	if cfg.preapprove == nil {
		return "", false
	}
	ruleID, ok := cfg.preapprove(ctx, tool, input)
	return ruleID, ok && ruleID != ""
}

// AllowForSession 会话级授权登记（用户对 ask 选择「本会话总是允许」时调用）。
// 同 (tool, content) 重复登记折叠（#70）：规则表=授权真相——N 次「总是允许」
// 不该积累 N 条相同规则（线性膨胀稀释审计面）。
func (s *Service) AllowForSession(tool, content string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.sessionRules.Allow {
		if r.ToolName == tool && r.Content == content {
			return
		}
	}
	s.sessionRules.Allow = append(s.sessionRules.Allow, Rule{ToolName: tool, Content: content})
}

// SessionAllows 本会话已授权清单快照（#70 审计面）：锁内深拷贝，调用方可安全
// 遍历/导出；空清单返回 nil。
func (s *Service) SessionAllows() []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessionRules.Allow) == 0 {
		return nil
	}
	out := make([]Rule, len(s.sessionRules.Allow))
	copy(out, s.sessionRules.Allow)
	return out
}

// ResetSession 会话结束清空会话授权（实例消亡语义的显式形态）。
func (s *Service) ResetSession() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionRules = Ruleset{}
}

func (s *Service) sessionRuleSet() *Ruleset {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.sessionRules
	return &r
}

// matchRules 任一规则命中即 true。pol 为规则所在档位：决定复合命令拆段后的
// 段级量词（Allow=每段命中，Deny/Ask=任一段命中——各自的 fail-closed 侧）。
//
// #86 fail-loud：deny 档且规则带内容、而输入是 map/struct 形态却提取不出任何
// subject 面（字段名全在 SubjectKeys 清单外——宿主 schema 与清单脱节）时，
// 该规则对此调用形同虚设且判定会流向后续档位——这是 deny 规则最坏的失效形态
// （静默死字），经 cfg.warn 显式暴露。allow/ask 失配落 ask 兜底本就保守，
// 不告警；字符串/nil 输入不告警（前者本身即匹配对象，后者根本没带内容，
// 「带内容的规则对它们失配」是规则与工具形态的正常错位，不是清单盲区）。
func matchRules(rules []Rule, pol Behavior, tool string, input any, cfg config) bool {
	faces := subjects(input, cfg.subjectKeys)
	for _, r := range rules {
		if !matchToolName(r.ToolName, tool, cfg.equiv) {
			continue
		}
		// #183 fail-loud：混用形态（`:*` 前缀里又写了 `*`）此前两分支都不
		// 命中、规则静默死字且零告警。判定期已退化为 glob 前缀匹配
		// （wildcardPrefixMatch），退化语义宽于作者的前缀意图，经 cfg.warn
		// 显式暴露；频度由宿主去重。
		if mixedGlobContent(r.Content) && cfg.warn != nil {
			cfg.warn(fmt.Sprintf(
				"permgate: 规则 Content %q 混用了 `:*` 前缀形态与 `*` 通配（前缀自身含 *）——已退化为 glob 前缀匹配；"+
					"请改用单一形态（前缀写作 %q 或通配），混用写法此前是静默死字（guardx#183）",
				r.Content, strings.TrimSuffix(r.Content, ":*")))
		}
		if matchRuleContent(r.Content, faces, pol) {
			return true
		}
		if pol == Deny && r.Content != "" && len(faces) == 0 && structuredInput(input) && cfg.warn != nil {
			cfg.warn(fmt.Sprintf(
				"permgate: 工具 %s 的 deny 内容规则 %q 无法评估——输入不含 subject 清单内任何字段（清单=%v）；"+
					"若输入 schema 用其他字段名，请配置 Service.SubjectKeys",
				tool, r.Content, cfg.subjectKeys))
		}
	}
	return false
}

// matchToolName 工具名匹配：精确相等，或等价钩子判定。钩子已在 snapshot 解析
// （nil → DefaultToolEquivalence，即原「Edit 规则匹配 Write」ZCode 特例，#86
// 把它从判定链烘焙改为宿主可配）。
func matchToolName(ruleTool, tool string, equiv func(a, b string) bool) bool {
	if ruleTool == tool {
		return true
	}
	return equiv(ruleTool, tool)
}

// DefaultToolEquivalence 写面等价的缺省实现（#86 外置；对标 ZCode 同款特例）：
// Edit 规则匹配 Write 调用——两个工具是同一「写文件」入口的两种形态，针对
// Edit 书写的规则对 Write 同样生效。**单向**：Write 规则不匹配 Edit（规则按
// 其声明的入口书写）。a 为规则声明的工具名，b 为实际调用的工具名；精确相等
// 不经本函数（matchToolName 先判）。宿主工具命名不同（EditFile/ApplyPatch …）
// 时经 Service.ToolEquivalence 换上自己的等价语义。
func DefaultToolEquivalence(ruleTool, tool string) bool {
	return ruleTool == "Edit" && tool == "Write"
}

// structuredInput 输入是否为字段化形态（map / struct，解指针后判断）。
// #86 的失配告警只看这类输入：字符串输入本身即匹配对象（永远有面），nil/标量
// 输入根本没带内容——「带内容的 deny 规则对它们失配」是规则与工具形态的正常
// 错位，告警只会制造噪音；只有「输入带了字段、字段名却全在清单外」才是
// SubjectKeys 脱节的信号。
func structuredInput(input any) bool {
	switch input.(type) {
	case map[string]any, map[string]string:
		return true
	}
	rv := reflect.ValueOf(input)
	for rv.IsValid() && rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return false
		}
		rv = rv.Elem()
	}
	if !rv.IsValid() {
		return false
	}
	switch rv.Kind() {
	case reflect.Map, reflect.Struct:
		return true
	}
	return false
}

// defaultSubjectKeys Service.SubjectKeys 零值对应的缺省清单（与 ruleSubjects
// 清单同步）。⚠️ 这是 ZCode 的领域词汇惯例（#86），不是普遍契约：工具输入
// schema 用其他字段名的宿主必须配置 Service.SubjectKeys，否则清单外字段是
// 匹配盲区（deny 规则静默失效——该失效形态的 fail-loud 出口见 matchRules）。
// file_path/path 类 subject 先 filepath.Clean 再匹配：wildcard 路径规则
// （"/repo/data/*"）可被 `..` 穿越与重复分隔符绕过，Clean 后
// "/repo/data/../../etc/passwd" 归一为 "/etc/passwd"，不再误命中（fail-closed；
// 第六轮审计）。符号链接绕过须执行器侧 EvalSymlinks 治理——本包不做文件系统
// 访问，保持纯函数判定；该治理的单源见 sandbox.FSFence（guardx#117）。
// command 字段按复合命令拆段（#62），其余字段单段。
var defaultSubjectKeys = []string{"command", "url", "file_path", "path", "pattern", "patch_text"}

// pathSubjectKeys 匹配前须 Clean 的路径类字段。
var pathSubjectKeys = map[string]bool{"file_path": true, "path": true}

// commandKey 按复合命令操作符拆段的命令形态字段。
const commandKey = "command"

// subjectFace 一个匹配面：command 形态是复合命令拆出的段（≥1），其余形态恒
// 单段。面内多段来自同一条 shell 命令串的拆分，量词语义见 matchRuleContent。
type subjectFace []string

// subjects 从工具输入提取匹配对象（对标 ruleSubjects 的字段清单，键名按 keys
// ——Check 路径传 snapshot 解析后的清单；keys 为空时落缺省，直调兜底）。
// 多面语义（v0.10.38）：同一输入的 command/url/file_path/… 全部参与匹配——
// 此前命中首个字段即返回，含 command+file_path 的输入里路径规则永不生效。
// 类型化输入（#65/#72）：map[string]string 与 struct（含指针、匿名嵌入、
// json tag）同样按字段名提取——此前静默落 nil，内容级 deny 对类型化调用方
// 全部失配（fail-open，实测 deny 绕过）。
func subjects(input any, keys []string) []subjectFace {
	if len(keys) == 0 {
		keys = defaultSubjectKeys
	}
	switch v := input.(type) {
	case string:
		// 字符串输入本身即命令形态（bash 类工具的主通道）——同样拆段，
		// 否则 #62/#71 的复合形态从主入口绕过。
		return []subjectFace{subjectFace(splitCommand(v))}
	case map[string]any:
		return mapSubjects(keys, func(key string) (string, bool) { s, ok := v[key].(string); return s, ok })
	case map[string]string:
		return mapSubjects(keys, func(key string) (string, bool) { s, ok := v[key]; return s, ok })
	}
	return reflectSubjects(input, keys)
}

// mapSubjects 按 keys 顺序（确定性遍历，command 优先）从 lookup 提取。
func mapSubjects(keys []string, lookup func(string) (string, bool)) []subjectFace {
	var faces []subjectFace
	for _, key := range keys {
		if s, ok := lookup(key); ok && s != "" {
			faces = append(faces, keyFace(key, s))
		}
	}
	return faces
}

// keyFace 按字段形态构造匹配面：command 拆段；路径类先 Clean；其余单段原样。
func keyFace(key, s string) subjectFace {
	if key == commandKey {
		return subjectFace(splitCommand(s))
	}
	if pathSubjectKeys[key] {
		s = filepath.Clean(s)
	}
	return subjectFace{s}
}

// reflectSubjects 类型化输入的兜底提取（#65）：struct（解指针、含匿名嵌入）
// 按 json tag/字段名对 keys 提取 string 字段；string 键的 map 提取 string 值。
// 提取不到返回 nil（该输入确实不含内容字段）。
func reflectSubjects(input any, keys []string) []subjectFace {
	rv := reflect.ValueOf(input)
	for rv.IsValid() && rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	if !rv.IsValid() {
		return nil
	}
	switch rv.Kind() {
	case reflect.Struct:
		return structSubjects(rv, keys, 3) // 限深防病态自嵌套
	case reflect.Map:
		if rv.Type().Key().Kind() != reflect.String {
			return nil
		}
		return mapSubjects(keys, func(key string) (string, bool) {
			mv := rv.MapIndex(reflect.ValueOf(key))
			if !mv.IsValid() {
				return "", false
			}
			return stringValue(mv)
		})
	}
	return nil
}

// structSubjects 按 keys 顺序提取 struct 的 string 字段。
func structSubjects(rv reflect.Value, keys []string, depth int) []subjectFace {
	if depth <= 0 {
		return nil
	}
	var faces []subjectFace
	for _, key := range keys {
		if s, ok := structFieldString(rv, key, depth); ok {
			faces = append(faces, keyFace(key, s))
		}
	}
	return faces
}

// structFieldString 找到与 key 匹配的字段（json tag 优先，字段名去下划线
// 小写比对——Command/COMMAND/file_path/FilePath 均命中）并取 string 值。
// 匿名嵌入 struct 递归查找。
func structFieldString(rv reflect.Value, key string, depth int) (string, bool) {
	norm := normalizeFieldName(key)
	t := rv.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			if s, ok := structFieldString(rv.Field(i), key, depth-1); ok {
				return s, true
			}
			continue
		}
		if f.PkgPath != "" {
			continue // 未导出字段不读
		}
		name := f.Name
		if tag, ok := f.Tag.Lookup("json"); ok {
			if n, _, _ := strings.Cut(tag, ","); n != "" {
				if n == "-" {
					continue
				}
				name = n
			}
		}
		if normalizeFieldName(name) != norm {
			continue
		}
		if s, ok := stringValue(rv.Field(i)); ok && s != "" {
			return s, true
		}
	}
	return "", false
}

// stringValue 解出 reflect 值的 string 形态（解接口/指针；非 string 返回 false）。
func stringValue(v reflect.Value) (string, bool) {
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return "", false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.String {
		return "", false
	}
	return v.String(), true
}

// normalizeFieldName 字段名归一比对：小写、去下划线（file_path ↔ FilePath）。
func normalizeFieldName(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "_", "")
}

// splitCommand 按 shell 复合命令操作符拆段（#62/#71/#129）+ 派发器解包
// （#181/#241）。**词法面单源是 UnwrapDispatch**（见 dispatch.go）：本函数
// 是包内别名，不再自持一份拆段/解包实现——此前本包与 tools/bashguard 各持
// 一份且覆盖面漂移（#241），漂的那份决定了门禁拦什么。
//
// 拆段口径：`;` `&`（含 `&&`——后台控制操作符，不带引号时真实 shell 在此分
// 命令）`||` `|` 与换行；引号内（'…' / "…"，反斜杠转义）不拆；段首尾空白
// 剥除、空段丢弃。无操作符时返回单段（首尾空白已剥）。不实现完整 shell
// 语法（命令替换、heredoc 等真 AST 形态归 tools/bashguard）——本切分的
// 目标是 fail-closed：让 allow 侧「每段都在名单里才放行」，操作符后的命令
// 不得搭车；deny 侧「任一段命中即拦」，换行不再把 `rm\n-rf /` 藏过前缀规则。
//
// 派发器解包（#181）：`eval x`、`bash -c 'x'`（含 `-lc` 等含 c 的选项簇、
// `/bin/bash` 路径形态）的脚本体递归拆段并入返回——内层命令运行期真实执行，
// 必须成为独立的「一段」（deny 任一段命中才看得见它）。
// #241 起覆盖面与 tools/bashguard 对齐：前缀派发链（env/sudo/nohup/setsid）
// 与「选项间夹裸 operand」（`bash --rcfile x -c 'cmd'`）也解——deny 侧因此
// 看得见内层危险段，allow 侧因此更严（多段须段段命中）。
func splitCommand(cmd string) []string {
	return UnwrapDispatch(cmd)
}

// matchRuleContent 内容模式匹配：空模式=全匹配（该工具全部调用）。
// 每个匹配面（face）是一组段——command 形态复合命令按操作符拆段，其余单段。
// 面内量词按极性取 fail-closed 侧（#62）：Allow 要求**每段**命中（任一段不在
// 名单即整体失配——操作符后的命令不得搭车放行）；Deny/Ask 只要**任一段**命中
// （复合命令混进一段危险命令即拦/即问）。任一面命中即规则命中（多面语义
// v0.10.38 不变）。
// ruleView 一条规则在一次匹配中的形态：原文视图 +（deny/ask 侧）字符折叠
// 与短旗归一后的规范视图（guardx#362/#364）。allow 侧只保留原文视图——
// 精确放行宁可窄，allow 规则按字面匹配旗标。
type ruleView struct {
	content   string
	prefix    string
	isPrefix  bool
	mixedGlob bool
}

func newRuleView(content string) ruleView {
	prefix := strings.TrimSuffix(content, ":*")
	return ruleView{content: content, prefix: prefix, isPrefix: prefix != content, mixedGlob: mixedGlobContent(content)}
}

func matchRuleContent(content string, faces []subjectFace, pol Behavior) bool {
	if content == "" {
		return true
	}
	views := []ruleView{newRuleView(content)}
	if pol != Allow {
		canonical := canonicalizeRuleContent(foldRuleContent(content))
		if canonical != content {
			views = append(views, newRuleView(canonical))
		}
	}
	for _, face := range faces {
		if len(face) == 0 {
			continue
		}
		if faceMatch(face, views, pol) {
			return true
		}
	}
	return false
}

// mixedGlobContent 报告 content 是否为「`:*` 前缀形态且前缀自身含 `*`」的
// 混用写法（guardx#183）：字面前缀比对按含 `*` 的字面文本核对（sub 永不以
// 这类文本开头）、通配分支又被 isPrefix 跳过——两个分支都不命中，规则静默
// 死字且零告警（#86 自述 deny 规则最坏的失效形态）。
// foldRuleContent 规则 Content 的不可见/兼容字符折叠（guardx#364）：deny/ask 侧
// 规则文本可能由 LLM 会话复制粘贴而来，空格被渲染成 NBSP/U+3000、词边界混入
// 零宽字符/软连字符/BOM/双向控制符，或把 ASCII 标点写成全角兼容形态——按字节
// 字面核对会恒失配（规则静默死字）。本函数把这类字符折回可见 ASCII 等价物：
//   - Cf 格式类（U+200B–U+200F、U+00AD、U+FEFF、U+202A–U+202E、U+2060–U+206F 等）删去；
//   - 非 ASCII Unicode 空白（NBSP、U+3000、U+202F…）折成 ASCII 空格；
//   - Halfwidth/Fullwidth Forms 块的全角 ASCII 形态映射回半角（U+FF01–U+FF5E → 减 0xFEE0）。
//
// 只做这些可证明等价的兼容折叠，不做通用 NFKC（本仓零第三方依赖，stdlib 无
// 归一化表）；无法折叠的兼容字符仍由 ruleContentWarns 告警暴露。
func foldRuleContent(content string) string {
	var b strings.Builder
	b.Grow(len(content))
	changed := false
	for _, r := range content {
		switch {
		case r > 0x7F && unicode.IsSpace(r):
			b.WriteByte(' ')
			changed = true
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
			changed = true
		case r > 0x7F && (unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cc, r)):
			changed = true
		default:
			b.WriteRune(r)
		}
	}
	if !changed {
		return content
	}
	return b.String()
}

// isSuspectRuleRune 报告 rune 是否属于规则 Content 的「不可见/兼容字符」告警面
// （guardx#364）：Unicode 空白类（不含 ASCII 空白）、Cf 格式类（零宽/软连字符/
// BOM/双向控制）、Cc 控制类、Halfwidth/Fullwidth Forms 兼容块、变体选择符。
// CJK 等正常可见字符不在此列（规则文本可合法包含非 ASCII 路径/词）。
func isSuspectRuleRune(r rune) bool {
	if r <= 0x7F {
		return false
	}
	switch {
	case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Cc, r):
		return true
	case unicode.IsSpace(r):
		return true
	case r >= 0xFF00 && r <= 0xFFEF:
		return true
	case r >= 0xFE00 && r <= 0xFE0F:
		return true
	}
	return false
}

// suspectRuleRunes 返回规则 Content 中按首现顺序去重的不可见/兼容字符。
func suspectRuleRunes(content string) []rune {
	var out []rune
	seen := make(map[rune]bool)
	for _, r := range content {
		if !isSuspectRuleRune(r) || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out
}

// ruleContentWarns 配置装配期的规则内容字符形态检查（guardx#364）：规则 Content
// 携带不可见/兼容字符时，按字节字面的前缀/通配核对会与明文命令恒失配——规则
// 还在配置里、审计显示「未命中 deny」，是 deny 硬闸最坏的失效形态。判定期已按
// foldRuleContent 折叠（不再死字），装配期仍经 OnConfigWarn 告警 fail-loud，
// 让作者把规则改成可见 ASCII。频度由宿主去重（与 matchRules 的告警同口径）。
func ruleContentWarns(rs Ruleset) []string {
	var out []string
	add := func(label string, rules []Rule) {
		for _, r := range rules {
			if r.Content == "" {
				continue
			}
			sus := suspectRuleRunes(r.Content)
			if len(sus) == 0 {
				continue
			}
			names := make([]string, 0, len(sus))
			for _, c := range sus {
				names = append(names, fmt.Sprintf("U+%04X", c))
			}
			out = append(out, fmt.Sprintf(
				"permgate: %s 规则 %q 的 Content 含不可见/兼容字符（%s）——此前与明文命令恒失配（静默死字）；"+
					"判定期已按 ASCII 兼容折叠，请改用可见 ASCII 字符书写规则（guardx#364）",
				label, r.Content, strings.Join(names, " ")))
		}
	}
	add("deny", rs.Deny)
	add("ask", rs.Ask)
	add("allow", rs.Allow)
	return out
}

func mixedGlobContent(content string) bool {
	if !strings.HasSuffix(content, ":*") {
		return false
	}
	return strings.Contains(strings.TrimSuffix(content, ":*"), "*")
}

// faceMatch 单面命中：Allow 全段命中（universal），Deny/Ask 任一段命中
// （existential）——两个方向都是各自的保守侧。
// Allow 侧另有三道守门（guardx#144/#161/#309）：段内含命令替换/参数展开面
// （$(`、反引号、`${`）、未加引号包裹的重定向操作符（`>` `<`）或目标程序
// 自派发形态（`find -exec…` / `xargs`）时该段恒失配
// ——allow 前缀按字面文本核对，替换体的真实命令在运行期才展开、重定向目标
// 路径与自派发内层命令不在规则审视面内（`git status $(curl evil)` /
// `git status > /etc/passwd` / `find . -exec rm -rf / {} \;` 搭
// `git status:*` / `find:*` 的车曾原样放行，与「拆不动的形态宁可失配」的
// 包注释承诺相反）。
// Deny/Ask 侧的替换体守门方向相反（guardx#181）：段内含命令替换面（含引号外
// 进程替换 `<(`/`>(`，guardx#285）、目标程序自派发形态（#309）或脚本体不在
// 段面字面可见的裸 shell / . / source（#341：stdin 重定向、管道喂入、脚本
// 文件）时**视为命中**——替换体/自派发内层/未展开脚本体不可字面核对，deny
// 是最后一道硬闸，yolo/白名单下 deny 失配即无确认放行（漏放方向），宁可误拦；
// ask 同侧（不可解析的段强制问）。
// 混用形态（#183）退化为 glob 前缀匹配（wildcardPrefixMatch）：宽于字面前缀
// 意图的部分由 OnConfigWarn 告警兜底（见 matchRules）。
func faceMatch(face subjectFace, views []ruleView, pol Behavior) bool {
	if pol == Allow {
		for _, seg := range face {
			if hasCommandSubstitution(seg) || hasRedirect(seg) || hasSelfDispatch(seg) || !matchSegmentCandidates(views, segmentCandidates(seg, pol)) {
				return false
			}
		}
		return true
	}
	prevSeg := ""
	for _, seg := range face {
		// 不可核对段（deny/ask 侧与命令替换/自派发同向，视同命中）：
		//   - 裸 shell / . / source（#341：脚本体来自 stdin/管道/脚本文件）；
		//   - 解释器内联代码/元命令/解释器 stdin 脚本（#370/#377/#378/#380）；
		//   - shell 函数定义+调用同串（#375：调用实参对定义体不可核对）；
		//   - git 以参数/环境携带命令（#379：alias ! / core.editor / GIT_EDITOR）。
		// 第四批载体（#385）：man/less/vim/ex/ed/make 的命令承载旗值与
		// BASH_ENV/ENV、命令承载环境赋值值匹配（PAGER/LESSOPEN/LESSCLOSE…）。
		// 登记面（#397）：写入启动文件 / crontab / at / git config 定义的载荷。
		if isUnverifiableBareShell(seg) || hasCommandSubstitution(seg) || hasSelfDispatch(seg) ||
			isInterpreterSelfDispatch(seg) || isInterpreterStdinScript(seg) ||
			isShellFuncDef(seg) || isGitCommandDispatch(seg) ||
			isToolArgCarriedCommand(views, seg, pol) || envAssignmentsCommandHit(views, seg, pol) ||
			isSinkRegisteredCommand(views, prevSeg, seg, pol) {
			return true
		}
		if matchSegmentCandidates(views, segmentCandidates(seg, pol)) {
			return true
		}
		// 花括号展开（guardx#369/#376）：枚举有界展开产物（含完整词展开 argv）
		// 逐个核对，任一命中即命中；无法安全展开时不可核对，按 fail-closed
		// 视同命中（allow 侧不走此路径）。
		variants, braceOK := braceSegmentVariants(seg)
		if !braceOK {
			return true
		}
		for _, v := range variants {
			if v == seg {
				continue
			}
			if matchSegmentCandidates(views, segmentCandidates(v, pol)) {
				return true
			}
		}
		// 参数携带内层命令的载体（#382 第三批：toybox/cmake -E/gdb/lldb/capsh/
		// script FILE cmd）：后续任一 token 起的后缀命中规则即命中。
		if matchCarriedCommand(views, seg, pol) {
			return true
		}
		prevSeg = seg
	}
	return false
}

// segmentCandidates 单段参与规则核对的候选文本：原文、匹配用归一文本
// （#340：去续行/脱壳/命令词小写），deny/ask 侧再加短旗归一文本（#362：
// 参数区短旗小写+排序+分离短旗合并）。任一候选命中即命中——deny/ask 侧多拦
// 是安全方向；allow 侧只取原文与 #340 归一（旗标保持字面，ls -r ≠ ls -R）。
func segmentCandidates(seg string, pol Behavior) []string {
	cands := []string{seg}
	norm := normalizeMatchSegment(seg)
	if norm != seg {
		cands = append(cands, norm)
	}
	if pol != Allow {
		canon := canonicalizeMatchSegment(seg)
		dup := false
		for _, c := range cands {
			if c == canon {
				dup = true
				break
			}
		}
		if !dup {
			cands = append(cands, canon)
		}
	}
	return cands
}

// matchSegmentCandidates 单段候选文本与规则视图（原文 / 规范）逐个核对：
// 任一组合命中即命中。
func matchSegmentCandidates(views []ruleView, cands []string) bool {
	for _, v := range views {
		for _, sub := range cands {
			if segMatch(v.content, v.prefix, v.isPrefix, v.mixedGlob, sub) {
				return true
			}
		}
	}
	return false
}

// segMatch 单段匹配：`p:*` 前缀（空白边界；前缀含 `*` 的混用形态退化见
// mixedGlobHit，#183）/ 含 * 通配 / 精确。
func segMatch(content, prefix string, isPrefix, mixedGlob bool, sub string) bool {
	switch {
	case isPrefix && mixedGlob && mixedGlobHit(content, prefix, sub):
		return true
	case isPrefix && prefixBoundary(sub, prefix):
		return true
	case !isPrefix && strings.Contains(content, "*") && wildcardMatch(content, sub):
		return true
	case !isPrefix && sub == content:
		return true
	}
	return false
}

// mixedGlobHit 混用形态的退化匹配（guardx#183）：写法 `p:*` 且 p 含 `*` 时
// 作者意图有两种读法——「glob 前缀 + 空白边界」（把尾缀 `:*` 当形态标记）与
// 「含 `p:` 字样的整串通配」（把尾缀 `:*` 当 `:`+通配字面）。deny/ask 侧取
// 两种读法的**并集**（只多拦，保守方向；allow 侧宽出意图的部分由
// OnConfigWarn 告警兜底，见 matchRules）。
func mixedGlobHit(content, prefix, sub string) bool {
	return wildcardPrefixMatch(prefix, sub) || wildcardMatch(content, sub)
}

// wildcardPrefixMatch 混用形态的 glob 前缀匹配（guardx#183）：pattern 里的
// `*` 跨任意字符（含换行，(?s)——与 wildcardMatch 同口径），锚定 sub 的
// **开头**，命中后要求其后是空白或结尾（与 prefixBoundary 同款边界）——
// 即「带 glob 的前缀」语义：`*/etc/passwd:*` 命中 `cat /etc/passwd` 及其任意
// 后续，不命中不含该前缀形态的散文。与 wildcardMatch 共用编译缓存（键加
// 前缀域防两种 pattern 形态互相污染）。缓存键带域前缀，编译源闭包 pattern
// 本体（loader 的入参是完整缓存键，不能直接当 pattern 用）。
func wildcardPrefixMatch(pattern, sub string) bool {
	re, err := wildcardCache.GetOrLoadWithSource(context.Background(), "glob-prefix\x00"+pattern, func(_ context.Context, _ string) (*regexp.Regexp, error) {
		quoted := regexp.QuoteMeta(pattern)
		return regexp.Compile(`(?s)^` + strings.ReplaceAll(quoted, `\*`, ".*"))
	})
	if err != nil || re == nil {
		return false
	}
	m := re.FindStringIndex(sub)
	if m == nil || m[0] != 0 {
		return false
	}
	rest := sub[m[1]:]
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return unicode.IsSpace(r)
}

// hasCommandSubstitution 报告段内是否存在命令替换/参数展开面（`$(`、反引号、
// `${`、引号外进程替换 `<(`/`>(`——guardx#144 的 allow 守门 / #181 deny 守门 /
// #285 进程替换）。扫描口径：
//   - 单引号内是字面（不计数）——shell 语义，`'$(x)'` 原样传递；
//   - 双引号内 `$(…)` 与反引号**照样执行**、`${…}` 照样展开（双引号不是
//     护身符，计数）；但双引号内的 `'` 是普通字面字符，**不得**开启单引号区
//     （否则 `" '" $(cmd) " '"` 会让扫描状态卡死、替换面隐身，guardx#284）；
//   - 进程替换 `<(`/`>(` 只在引号外成立（引号内是字面），在引号外计数
//     （guardx#285）；
//   - 反斜杠转义的 `\$`、`\“、`\${`、`\<(` 为字面（不计数）。
func hasCommandSubstitution(seg string) bool {
	// 命令词位置的不带花括号参数展开（guardx#343）：`X='rm -rf'; $X /` 的段
	// `$X /` 自身不以规则前缀开头，只认 $(、${、反引号的展开面守门拦不住它。
	// 只判命令词位置，参数位置的 `echo $HOME` / `ls $DIR` 不受影响。
	if commandWordUnbracedExpansion(seg) {
		return true
	}
	inSingle := false
	inDouble := false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
		case inDouble:
			switch c {
			case '\\':
				i++ // 双引号内反斜杠转义下一字符（\" 不提前收尾，\$( 为字面）
			case '"':
				inDouble = false
			case '$':
				if i+1 < len(seg) && (seg[i+1] == '(' || seg[i+1] == '{') {
					return true
				}
			case '`':
				return true
			}
		case c == '\\':
			i++ // 转义下一字符（与 splitCommand 的 \x 字面化同口径）
		case c == '\'':
			inSingle = true
		case c == '"':
			inDouble = true
		case c == '$' && i+1 < len(seg) && (seg[i+1] == '(' || seg[i+1] == '{'):
			return true
		case (c == '<' || c == '>') && i+1 < len(seg) && seg[i+1] == '(':
			return true
		case c == '`':
			return true
		}
	}
	return false
}

// hasSelfDispatch 报告段内是否出现目标程序自派发形态（guardx#309）：
//   - `find` 族带执行旗标 `-exec` / `-execdir` / `-ok` / `-okdir`（其后 operand
//     是运行期真实执行的内核命令，如 `find . -exec rm -rf / {} \;`）；
//   - `xargs` 族（执行参数化/标准输入构造出的命令，任意 xargs 都可能执行
//     不在规则审视面内的内核，宁可误拦）。
//
// 词法口径与 UnwrapDispatch 同源：先跳前导 KEY=VAL 赋值与前缀派发链
// （env/sudo/nohup/setsid，剥到内核候选），再看内核名（basename + 剥对称
// 引号 + 小写）是否为 find/xargs；find 的执行旗标按 token 判（同样剥引号）。
// 只认段首内核——`echo find -exec rm` 这类把 find 当数据参数的形态不触发。
// 与 hasCommandSubstitution/hasRedirect 同款的词法守门：解不开的形态取保守侧
// （allow 恒失配、deny/ask 视为命中）。
func hasSelfDispatch(seg string) bool {
	toks := lexSegTokens(seg)
	if len(toks) == 0 {
		return false
	}
	tokText := func(i int) string { return seg[toks[i].start:toks[i].end] }
	i := 0
	for i < len(toks) {
		t := tokText(i)
		if strings.HasPrefix(t, "-") || !strings.Contains(t, "=") || !isEnvAssign(t) {
			break
		}
		i++
	}
	if i >= len(toks) {
		return false
	}
	for {
		prof, isPrefix := dispatchPrefixes[dispatchName(tokText(i))]
		if !isPrefix {
			break
		}
		next, ok := skipPrefixArgs(seg, toks, i+1, prof)
		if !ok {
			return false
		}
		i = next
	}
	switch dispatchName(tokText(i)) {
	case "xargs":
		return true
	case "find":
		for j := i + 1; j < len(toks); j++ {
			switch strings.ToLower(trimSymmetricQuotes(tokText(j))) {
			case "-exec", "-execdir", "-ok", "-okdir":
				return true
			}
		}
	}
	return false
}

// isInterpreterSelfDispatch 报告段是否为「解释器内联代码/元命令自派发」形态
// （guardx#370/#377/#378）：python -c / perl -e / ruby -e / node -e / php -r /
// lua -e 之类把代码当参数传给解释器的调用、awk 程序文本里的 system() 或命令
// 管线（`|`）、osascript/expect/psql/pwsh/Rscript/julia/gnuplot 的内联代码
// 旗标（-e/-c/-Command…）、sqlite3 的 `.shell`/`.system` dot-command、GNU sed
// 的 e 命令 / s///e 旗标。载荷不是 shell 词法，拆段/规则匹配看不见内层命令
// （python3 -c 'os.system("rm -rf /")' 的 rm 不在任何 shell 段面里），
// deny/ask 侧按 #309/#341 同口径 fail-closed：视为「载荷不可 shell 核对」
// ⇒ 视同命中（宁可误拦）。allow 侧不调用本函数（允许解释器即接受其载荷，
// 维持现状）。
//
// ⚠️ 词表边界（guardx#377）：interpreterFamily 是**白名单**——未登记的
// 「参数携带可执行文本」工具不在此守门面内（判定失明、deny 失配即 yolo 下
// 放行）；新载体须在 interpreterFamily 显式登记并补回归用例。
func isInterpreterSelfDispatch(seg string) bool {
	name, idx, toks, ok := shellCoreName(seg)
	if !ok {
		return false
	}
	fam := interpreterFamily(name)
	if fam == "" {
		return false
	}
	args := toks[idx+1:]
	switch fam {
	case "awk":
		return awkProgramSelfDispatch(seg, args)
	case "sqlite3":
		return sqlite3SelfDispatch(seg, args)
	case "sed":
		return sedSelfDispatch(seg, args)
	}
	for _, t := range args {
		w := shellWordValue(strings.TrimSpace(seg[t.start:t.end]))
		if w == "" {
			continue
		}
		if w == "--" {
			break
		}
		if strings.HasPrefix(w, "--") {
			if interpreterLongFlagHasPayload(fam, strings.ToLower(w)) {
				return true
			}
			continue
		}
		if !strings.HasPrefix(w, "-") || len(w) < 2 {
			break // 首个非旗操作数（脚本文件/表达式参数）之后不再有内联代码旗标
		}
		if shortFlagHasInterpreterPayload(fam, w[1:]) {
			return true
		}
	}
	return false
}

// interpreterLongFlagHasPayload 报告长旗标（含 `--flag=值` 形态，flag 已小写）
// 是否为本族的「代码即参数」旗标。
func interpreterLongFlagHasPayload(fam, flag string) bool {
	has := func(names ...string) bool {
		for _, n := range names {
			if flag == n || strings.HasPrefix(flag, n+"=") {
				return true
			}
		}
		return false
	}
	switch fam {
	case "node":
		return has("--eval", "--print")
	case "julia":
		return has("--eval")
	case "pwsh":
		return has("--command", "--encodedcommand")
	}
	return false
}

// interpreterFamily 解释器内核名归一（dispatchName 已取 basename + 小写；
// python3.11 / lua5.4 这类版本后缀归到同族）。未知内核返回 ""。
//
// 前七族来自 #370；#377 补齐 osascript/expect/sqlite3/psql/pwsh/Rscript/julia/
// gnuplot，#378 补 sed；#396 补 Tcl 族（tclsh/tcl/wish）、调试器族（gdb/lldb，
// stdin 即命令流且带 shell 逃逸）、dc（! 执行 shell）以及 node 族的
// js/deno/bun/tsx。仍是白名单：词表外工具不守门。
func interpreterFamily(name string) string {
	switch {
	case name == "python" || name == "python2" || name == "python3" ||
		strings.HasPrefix(name, "python2.") || strings.HasPrefix(name, "python3."):
		return "python"
	case name == "perl":
		return "perl"
	case name == "ruby":
		return "ruby"
	case name == "node" || name == "nodejs" || name == "js" || name == "deno" || name == "bun" || name == "tsx":
		return "node"
	case name == "php":
		return "php"
	case name == "lua" || name == "luajit" || strings.HasPrefix(name, "lua5") || strings.HasPrefix(name, "lua-"):
		return "lua"
	case name == "awk" || name == "gawk" || name == "mawk" || name == "nawk":
		return "awk"
	case name == "osascript":
		return "osascript"
	case name == "expect":
		return "expect"
	case name == "sqlite3" || strings.HasPrefix(name, "sqlite3."):
		return "sqlite3"
	case name == "psql":
		return "psql"
	case name == "pwsh" || name == "powershell":
		return "pwsh"
	case name == "rscript":
		return "rscript"
	case name == "julia":
		return "julia"
	case name == "gnuplot":
		return "gnuplot"
	case name == "sed" || name == "gsed":
		return "sed"
	case name == "tclsh" || name == "tcl" || name == "wish" ||
		strings.HasPrefix(name, "tclsh") || strings.HasPrefix(name, "wish"):
		return "tcl"
	case name == "gdb" || name == "lldb":
		return "debugger"
	case name == "dc":
		return "dc"
	}
	return ""
}

// shortFlagHasInterpreterPayload 报告短旗簇（`-` 后的 body）是否含该解释器
// 族的「代码即参数」旗标：python -c、perl/ruby/lua -e（perl 另有 -E）、
// node -e/-p、php -r。支持簇写法（`-uc`、`-ne`）与紧贴值（`-c…`）。
func shortFlagHasInterpreterPayload(fam, body string) bool {
	if body == "" {
		return false
	}
	isAlpha := func(s string) bool {
		for i := 0; i < len(s); i++ {
			c := s[i]
			isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isLetter {
				return false
			}
		}
		return true
	}
	letter := func(ch byte) bool {
		if strings.HasPrefix(body, string(ch)) {
			return true
		}
		return isAlpha(body) && strings.IndexByte(body, ch) >= 0
	}
	switch fam {
	case "python":
		return letter('c')
	case "perl":
		return letter('e') || letter('E')
	case "ruby", "lua":
		return letter('e')
	case "node":
		return letter('e') || letter('p')
	case "php":
		return letter('r')
	case "osascript", "rscript", "julia", "gnuplot":
		return letter('e')
	case "expect", "psql":
		return letter('c')
	case "pwsh":
		return pwshPayloadFlag(body)
	}
	return false
}

// pwshPayloadFlag 报告 PowerShell 单横线旗（`-Command` / `-EncodedCommand`）
// 或短旗 `-c` 是否为代码载荷入口（大小写不敏感，整词匹配——避免
// `-ExecutionPolicy` 这类含 c 字样的旗被簇启发式误判，guardx#377）。
func pwshPayloadFlag(body string) bool {
	switch strings.ToLower(body) {
	case "c", "command", "encodedcommand":
		return true
	}
	return false
}

// awkProgramSelfDispatch 报告 awk 调用是否为自派发形态：程序文本（首个非旗
// 操作数，`-F/-v/-f` 及其值跳过）含 system( 调用或命令管线 `|`。`-f` 脚本
// 文件形态不在此列。
func awkProgramSelfDispatch(seg string, args []segTok) bool {
	for i := 0; i < len(args); i++ {
		w := shellWordValue(strings.TrimSpace(seg[args[i].start:args[i].end]))
		if w == "--" {
			continue
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			switch w[1] {
			case 'f':
				return false // 程序来自脚本文件：无内联程序可核对（不在此守门面）
			case 'F', 'v':
				if len(w) == 2 && i+1 < len(args) {
					i++ // 值在下一 token
				}
			}
			continue
		}
		return awkProgramSpawns(w)
	}
	return false
}

// awkProgramSpawns 报告 awk 程序文本是否含 system() 或命令管线 `|`（`||`
// 逻辑或保守地一并视同命中，deny/ask 侧宁可误拦）。
func awkProgramSpawns(prog string) bool {
	if strings.Contains(prog, "|") {
		return true
	}
	const kw = "system"
	for i := 0; i < len(prog); {
		k := strings.Index(prog[i:], kw)
		if k < 0 {
			return false
		}
		j := i + k + len(kw)
		for j < len(prog) && (prog[j] == ' ' || prog[j] == '\t') {
			j++
		}
		if j < len(prog) && prog[j] == '(' {
			return true
		}
		i = i + k + len(kw)
	}
	return false
}

// sqlite3SelfDispatch 报告 sqlite3 调用参数是否含 dot-command 的 shell 出口
// （`.shell CMD` / `.system CMD` 经 shell 执行，guardx#377）：载荷不是 shell
// 词法，deny/ask 侧按不可核对视同命中。
func sqlite3SelfDispatch(seg string, args []segTok) bool {
	for _, t := range args {
		w := shellWordValue(strings.TrimSpace(seg[t.start:t.end]))
		for _, line := range strings.Split(w, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, ".shell") || strings.HasPrefix(line, ".system") {
				return true
			}
		}
	}
	return false
}

// sedSelfDispatch 报告 sed 调用是否为 GNU sed 的 e 命令 / s///e 旗标形态
// （guardx#378）：s 命令末尾的 e 旗标把替换结果当 shell 命令执行，e 命令把
// 模式空间（输入行）当 shell 命令执行——载荷可能是参数也可能是 stdin 输入。
// 脚本从 -e/--expression 的值或首个非旗操作数取；-f/--file 脚本文件不在此
// 守门面。
func sedSelfDispatch(seg string, args []segTok) bool {
	var scripts []string
	sawFileScript := false
	argWord := func(k int) string {
		return shellWordValue(strings.TrimSpace(seg[args[k].start:args[k].end]))
	}
	for i := 0; i < len(args); i++ {
		w := argWord(i)
		if w == "" {
			continue
		}
		if w == "--" {
			// -- 之后全是操作数：首个即脚本（若无 -e/-f）。
			if i+1 < len(args) && len(scripts) == 0 && !sawFileScript {
				scripts = append(scripts, argWord(i+1))
			}
			break
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			switch {
			case w == "-e" || w == "--expression":
				if i+1 < len(args) {
					scripts = append(scripts, argWord(i+1))
					i++
				}
			case strings.HasPrefix(w, "--expression="):
				scripts = append(scripts, strings.TrimPrefix(w, "--expression="))
			case strings.HasPrefix(w, "-e") && len(w) > 2:
				scripts = append(scripts, strings.TrimPrefix(w, "-e"))
			case w == "-f" || w == "--file":
				sawFileScript = true
				if i+1 < len(args) {
					i++
				}
			case strings.HasPrefix(w, "--file=") || (strings.HasPrefix(w, "-f") && len(w) > 2):
				sawFileScript = true
			case w == "-l" || w == "--line-length":
				if i+1 < len(args) {
					i++ // 值在下一 token
				}
			}
			continue
		}
		if len(scripts) == 0 && !sawFileScript {
			scripts = append(scripts, w)
			continue
		}
		break // 之后是输入文件
	}
	for _, s := range scripts {
		if sedScriptRunsCommands(s) {
			return true
		}
	}
	return false
}

// sedScriptRunsCommands 报告 sed 脚本文本是否含 GNU 的 e 命令或 s 命令的 e
// 旗标（guardx#378）。按 sed 命令语法扫描：跳过空白/分隔符/注释/可选地址
// （行号、$、/regex/、\,regex,），再读命令词——e 即命中；s 按定界符跳过正则
// 与替换串后检查旗标串里是否含 e；其余命令跳到下一个分隔符。
func sedScriptRunsCommands(script string) bool {
	i, n := 0, len(script)
	for i < n {
		c := script[i]
		if c == ' ' || c == '\t' || c == ';' || c == '\n' {
			i++
			continue
		}
		if c == '#' {
			for i < n && script[i] != '\n' {
				i++
			}
			continue
		}
		// 可选地址（最多两个，逗号分隔）。
		for addr, addrDone := 0, false; addr < 2 && i < n && !addrDone; addr++ {
			switch {
			case script[i] == '/':
				i = skipSedDelimited(script, i+1, '/')
			case script[i] == '\\' && i+1 < n:
				delim := script[i+1]
				i = skipSedDelimited(script, i+2, delim)
			case script[i] == '$' || (script[i] >= '0' && script[i] <= '9'):
				for i < n {
					ch := script[i]
					if ch != '$' && (ch < '0' || ch > '9') && ch != '~' && ch != '+' {
						break
					}
					i++
				}
			default:
				addrDone = true
			}
			if addrDone {
				break
			}
			// 地址修饰旗（I/M）与范围逗号。
			if i < n && (script[i] == 'I' || script[i] == 'M') {
				i++
			}
			if i < n && script[i] == ',' {
				i++
				for i < n && (script[i] == ' ' || script[i] == '\t') {
					i++
				}
				continue
			}
			break
		}
		for i < n && (script[i] == ' ' || script[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		cmd := script[i]
		i++
		switch cmd {
		case 'e':
			return true // GNU e 命令：模式空间（或其后文本）即 shell 命令
		case 's':
			if i >= n {
				return false
			}
			delim := script[i]
			i = skipSedDelimited(script, i+1, delim)
			i = skipSedDelimited(script, i, delim)
			start := i
			for i < n && script[i] != ';' && script[i] != '\n' && script[i] != ' ' && script[i] != '\t' {
				i++
			}
			if strings.IndexByte(script[start:i], 'e') >= 0 {
				return true // s///e：替换结果当 shell 命令执行
			}
		case 'y':
			if i >= n {
				return false
			}
			delim := script[i]
			i = skipSedDelimited(script, i+1, delim)
			i = skipSedDelimited(script, i, delim)
		case 'a', 'i', 'c', 'r', 'R', 'w', 'W':
			// 其后是文本到行尾（可能是任意字面），跳过该行剩余。
			for i < n && script[i] != '\n' {
				i++
			}
		default:
			for i < n && script[i] != ';' && script[i] != '\n' {
				i++
			}
		}
	}
	return false
}

// skipSedDelimited 从 i 起越过 sed 定界文本，返回闭合 delim 之后的下标（转义
// 的 \<delim> 不算闭合）；未闭合返回 len。
func skipSedDelimited(s string, i int, delim byte) int {
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == delim {
			return i + 1
		}
		i++
	}
	return i
}

// isInterpreterStdinScript 报告段是否为「解释器族从 stdin 读脚本」的不可核对
// 形态（guardx#380）：脚本操作数为 `-`（python3 - / perl - / ruby - …），或无
// 脚本文件操作数且段内带 stdin 重定向（`<<` heredoc / `< 文件`）——脚本
// 正文来自 heredoc/管道或整个 stdin，规则匹配看不见脚本体。deny/ask 侧按
// #341 同口径视同命中（宁可误拦）；脚本文件形态（python3 script.py）与
// `-m 模块`（首个非旗操作数是模块名而非 `-`）不在此列。
func isInterpreterStdinScript(seg string) bool {
	name, idx, toks, ok := shellCoreName(seg)
	if !ok {
		return false
	}
	fam := interpreterFamily(name)
	if fam == "" {
		return false
	}
	if fam == "awk" || fam == "sed" {
		// #396：awk/sed 的脚本并非总在参数面——-f/--file 取值指向 stdin 时
		// 脚本正文来自管道/重定向，与 python3 - 同口径按不可核对处理。
		return awkSedStdinScript(seg, fam, toks[idx+1:])
	}
	hasRedirect := false
	sawOperand := false
	skipTarget := false
	for _, t := range toks[idx+1:] {
		w := shellWordValue(strings.TrimSpace(seg[t.start:t.end]))
		if skipTarget {
			skipTarget = false // 上一 token 是孤立重定向操作符，本 token 是目标
			continue
		}
		if w == "" {
			continue
		}
		if isRedirect, needsTarget := redirectTokenNeedsTarget(w); isRedirect {
			hasRedirect = true
			skipTarget = needsTarget
			continue
		}
		if w == "--" {
			continue
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			continue
		}
		if w == "-" && !sawOperand {
			return true // 解释器从 stdin 读脚本
		}
		sawOperand = true
	}
	return !sawOperand && hasRedirect
}

// awkSedStdinScript 报告 awk / sed 段的 -f / --file 取值是否指向 stdin
// （guardx#396）：`-f -`、`-f-`、`-f /dev/stdin`、`--file=/dev/stdin`、
// `-sf /dev/stdin`、`-f /dev/fd/N` 时脚本正文来自管道/重定向，与 `python3 -`
// 同口径按不可核对处理。支持选项簇（sed `-sf`）并跳过吃值旗（awk `-F/-v`、
// sed `-e/-l`）。
func awkSedStdinScript(seg, fam string, args []segTok) bool {
	argWord := func(k int) string {
		return shellWordValue(strings.TrimSpace(seg[args[k].start:args[k].end]))
	}
	for i := 0; i < len(args); i++ {
		w := argWord(i)
		if w == "" {
			continue
		}
		if w == "--" {
			return false
		}
		if !strings.HasPrefix(w, "-") || len(w) < 2 {
			return false // 首个非旗操作数：程序文本/脚本/输入文件，其后无读脚本旗
		}
		if strings.HasPrefix(w, "--") {
			flag, val, hasVal := strings.Cut(w, "=")
			switch strings.ToLower(flag) {
			case "--file":
				if !hasVal {
					if i+1 >= len(args) {
						return false
					}
					i++
					val = argWord(i)
				}
				if isStdinScriptFile(val) {
					return true
				}
			case "--expression", "--line-length", "--field-separator", "--assign":
				if !hasVal && i+1 < len(args) {
					i++
				}
			}
			continue
		}
		body := w[1:]
		for k := 0; k < len(body); k++ {
			c := body[k]
			if c == 'f' {
				val := body[k+1:]
				if val == "" {
					if i+1 >= len(args) {
						return false
					}
					i++
					val = argWord(i)
				}
				if isStdinScriptFile(val) {
					return true
				}
				break // f 之后的本 token 余部/下一 token 已是其值
			}
			// 带值短旗：值吃掉本 token 余部或下一 token，不再逐字母扫描。
			valueFlag := (fam == "awk" && (c == 'F' || c == 'v')) || (fam == "sed" && (c == 'e' || c == 'l'))
			if valueFlag {
				if k+1 >= len(body) && i+1 < len(args) {
					i++
				}
				break
			}
		}
	}
	return false
}

// isStdinScriptFile 报告脚本文件值是否指向 stdin（`-` / `/dev/stdin` / `/dev/fd/N`）。
func isStdinScriptFile(v string) bool {
	t := strings.TrimSpace(v)
	if t == "-" || t == "/dev/stdin" {
		return true
	}
	const fdPrefix = "/dev/fd/"
	if !strings.HasPrefix(t, fdPrefix) {
		return false
	}
	rest := t[len(fdPrefix):]
	if rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// redirectTokenNeedsTarget 报告 token 是否为重定向操作符形态，以及目标是否落在
// 下一个 token（孤立操作符 `<` / `>>` / `<<` / `<<<` / `>&` 等）。紧贴目标的
// 形态（`<file` / `2>&1` / `>/dev/null`）由本 token 自包含。重定向目标不是
// 解释器的脚本操作数，不可计入 operand（guardx#396：tclsh < p.tcl）。
func redirectTokenNeedsTarget(w string) (isRedirect, needsTarget bool) {
	s := w
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	switch {
	case i > 0 && i < len(s) && (s[i] == '<' || s[i] == '>'):
		s = s[i:] // 跳过 fd 前缀（2> / 1>>）
	case strings.HasPrefix(s, "&>"):
		s = s[1:]
	}
	if s == "" || (s[0] != '<' && s[0] != '>') {
		return false, false
	}
	j := 0
	for j < len(s) && (s[j] == '<' || s[j] == '>' || s[j] == '|' || s[j] == '&') {
		j++
	}
	return true, j == len(s)
}

// gitShellConfigKeys 经 shell 执行取值的 git 配置键（guardx#379/#390）：core.editor /
// core.pager / core.sshCommand 等配置值由 git 交给 sh -c 执行，值本身即命令行；
// #390 补 diff.external（与 GIT_EXTERNAL_DIFF 对称）与 credential.helper。
var gitShellConfigKeys = setOf("core.editor", "core.pager", "core.sshcommand", "core.askpass", "core.fsmonitor",
	"sequence.editor", "diff.external", "credential.helper")

// gitShellConfigKeyPatterns 经 shell 执行取值的 git 配置键**通配族**（guardx#390）：
// diff.<t>.textconv / diff.<t>.command（外部 diff 驱动，git 经 shell 执行）；
// filter.<t>.clean|smudge|process（过滤器，经 shell 执行）；
// difftool.<t>.cmd / mergetool.<t>.cmd（工具命令）；credential.<url>.helper。
// #398 补四族：merge.<d>.driver（合并驱动）、browser.<t>.cmd / man.<t>.cmd
// （browser.<t>.cmd / man.<t>.cmd 自定义命令）、pager.<cmd>（分页器，无固定
// 后缀——前缀 + 非空段名单边形态）。
var gitShellConfigKeyPatterns = []struct{ prefix, suffix string }{
	{"diff.", ".textconv"},
	{"diff.", ".command"},
	{"filter.", ".clean"},
	{"filter.", ".smudge"},
	{"filter.", ".process"},
	{"difftool.", ".cmd"},
	{"mergetool.", ".cmd"},
	{"credential.", ".helper"},
	{"merge.", ".driver"},
	{"browser.", ".cmd"},
	{"man.", ".cmd"},
	{"pager.", ""},
}

// isGitShellConfigKey 判小写配置键是否属于「值经 shell 执行」的 git 配置键族
// （精确键 + 通配族，guardx#390）。
func isGitShellConfigKey(lowerKey string) bool {
	if gitShellConfigKeys[lowerKey] {
		return true
	}
	for _, p := range gitShellConfigKeyPatterns {
		if strings.HasPrefix(lowerKey, p.prefix) && strings.HasSuffix(lowerKey, p.suffix) &&
			len(lowerKey) > len(p.prefix)+len(p.suffix) {
			return true
		}
	}
	return false
}

// gitConfigEntryShellExec 判 git 配置项 key=val（键已小写）是否为经 shell
// 执行命令的形态：外部命令别名（alias.* 且值以 ! 开头，! 余部经 shell 执行）
// 或 shell 执行键族（isGitShellConfigKey）。
func gitConfigEntryShellExec(lowerKey, val string) bool {
	if strings.HasPrefix(lowerKey, "alias.") && strings.HasPrefix(strings.TrimSpace(val), "!") {
		return true
	}
	return isGitShellConfigKey(lowerKey)
}

// splitGitConfigParams 拆 GIT_CONFIG_PARAMETERS 的 'key=value' 列表（git 私有
// 格式：空格分隔、单引号包裹项、反斜杠转义），返回去引号后的逐项文本。
func splitGitConfigParams(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
		case c == '\'':
			inSingle = true
		case c == ' ' || c == '\t' || c == '\n':
			flush()
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// gitConfigParamsCommand 判 GIT_CONFIG_PARAMETERS 值（已去外层引号）是否携带
// 经 shell 执行的配置项（alias.*=! / shell 执行键族）。
func gitConfigParamsCommand(raw string) bool {
	for _, entry := range splitGitConfigParams(raw) {
		key, val, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if gitConfigEntryShellExec(strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)) {
			return true
		}
	}
	return false
}

// gitShellEnvVars 经 shell 执行取值的 git 环境变量（guardx#379）：GIT_EDITOR /
// GIT_SEQUENCE_EDITOR / GIT_PAGER 等编辑器与分页器值由 git 交给 sh -c 执行。
var gitShellEnvVars = setOf("GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH", "GIT_SSH_COMMAND",
	"GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "GIT_PROXY_COMMAND")

// isGitCommandDispatch 报告段是否为 git 以参数/环境携带 shell 命令的形态
// （guardx#379）：外部命令别名（`git -c alias.X='!cmd'`，`!` 余部经 shell 一步
// 执行）、`git -c core.editor=…` 与 `GIT_EDITOR=… git commit`（编辑器值经 sh
// 执行）。载荷在段面之外，deny/ask 侧按不可核对视同命中（宁可误拦）；allow
// 侧维持字面核对。
func isGitCommandDispatch(seg string) bool {
	name, idx, toks, ok := shellCoreName(seg)
	if !ok {
		return false
	}
	// 内核之前的环境赋值（含前缀链 env/sudo 里的 KEY=VAL）若命中 shell 执行类
	// git 变量即不可核对。#398：同时收集前缀环境赋值表，供 --config-env 解析
	// 引用变量的取值（alias.* 要看值是否以 ! 开头）。
	prefixEnv := make(map[string]string, idx)
	for j := 0; j < idx; j++ {
		t := seg[toks[j].start:toks[j].end]
		if !strings.Contains(t, "=") || !isEnvAssign(t) {
			continue
		}
		k, v, _ := strings.Cut(t, "=")
		prefixEnv[k] = strings.TrimSpace(shellWordValue(v))
		if gitShellEnvVars[k] && strings.TrimSpace(shellWordValue(v)) != "" {
			return true
		}
		// GIT_CONFIG_PARAMETERS 是 git 私有的 'key=value' 列表格式（guardx#390）：
		// 载荷落在键中段（'core.sshCommand=rm …'），值匹配看不到——解析列表后复用
		// 同一套 shell 执行键族判定（'user.name=x' 这类普通配置不触发）。
		if k == "GIT_CONFIG_PARAMETERS" {
			if pv := strings.TrimSpace(shellWordValue(v)); pv != "" && gitConfigParamsCommand(pv) {
				return true
			}
		}
	}
	if name != "git" {
		return false
	}
	argWord := func(k int) string {
		return shellWordValue(strings.TrimSpace(seg[toks[k].start:toks[k].end]))
	}
	for j := idx + 1; j < len(toks); j++ {
		w := argWord(j)
		// #398：--config-env=<key>=<envvar> 的 key 走同一键族判定（与 -c 同口径）。
		switch {
		case w == "--config-env":
			if j+1 < len(toks) {
				j++
				if gitConfigEnvCarrier(prefixEnv, argWord(j)) {
					return true
				}
			}
			continue
		case strings.HasPrefix(w, "--config-env="):
			if gitConfigEnvCarrier(prefixEnv, strings.TrimPrefix(w, "--config-env=")) {
				return true
			}
			continue
		}
		var kv string
		switch {
		case w == "-c":
			if j+1 >= len(toks) {
				continue
			}
			j++
			kv = argWord(j)
		case strings.HasPrefix(w, "-c") && len(w) > 2:
			kv = w[2:]
		default:
			continue
		}
		key, val, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		if gitConfigEntryShellExec(lowerKey, val) {
			return true
		}
	}
	// #397：git config 定义面（git config <key> <value> 写配置，值与 -c 同口径
	// 经 shell 执行）——tools#347 已把同一份文本当载荷，permgate 对齐。
	return gitConfigDefinitionCarrier(argWord, toks, idx+1)
}

// gitConfigEnvCarrier 判 --config-env=<key>=<envvar> 是否把 shell 执行键族绑定到
// 环境变量（guardx#398）：键走同一键族判定（isGitShellConfigKey 即命中）；
// alias.* 看不看得到变量取值——取值以 ! 开头即命中，引用变量在段内取不到即
// 不可核对（fail-closed 视同命中）。
func gitConfigEnvCarrier(prefixEnv map[string]string, kv string) bool {
	key, envName, ok := strings.Cut(kv, "=")
	if !ok {
		return false
	}
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	envName = strings.TrimSpace(envName)
	if lowerKey == "" || envName == "" {
		return false
	}
	if isGitShellConfigKey(lowerKey) {
		return true
	}
	if strings.HasPrefix(lowerKey, "alias.") {
		val, found := prefixEnv[envName]
		if !found {
			return true
		}
		return strings.HasPrefix(strings.TrimSpace(val), "!")
	}
	return false
}

// gitGlobalValueFlags git 子命令之前的全局带值长旗（guardx#397）：--opt=value
// 自包含，--opt value 形态需跳过下一个 token 才能定位子命令。
var gitGlobalValueFlags = setOf("--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--attr-source")

// gitConfigDefinitionCarrier 报告 git 段是否为「写 git 配置定义且值经 shell
// 执行」（guardx#397）：git config [--global|--system|--file F|…] <key> <value>。
// 键族判定与 git -c 同源（gitConfigEntryShellExec：shell 执行键族 + alias.*=!）；
// 普通配置（user.name 等）与只读查询（--get / 无 value）不触发。
func gitConfigDefinitionCarrier(argWord func(int) string, toks []segTok, from int) bool {
	i := from
	for i < len(toks) {
		w := argWord(i)
		if w == "--" {
			i++
			break
		}
		if !strings.HasPrefix(w, "-") || w == "-" {
			break
		}
		switch {
		case w == "-c" || w == "-C":
			i += 2 // 值在下一个 token（-c key=val / -C path）；悬空时跳出循环
		case strings.HasPrefix(w, "--") && !strings.Contains(w, "=") && gitGlobalValueFlags[w] && i+1 < len(toks):
			i += 2
		default:
			i++
		}
	}
	if i >= len(toks) || argWord(i) != "config" {
		return false
	}
	i++
	var positional []string
	for i < len(toks) && len(positional) < 2 {
		w := argWord(i)
		if w == "--" {
			i++
			for ; i < len(toks) && len(positional) < 2; i++ {
				positional = append(positional, argWord(i))
			}
			break
		}
		if strings.HasPrefix(w, "-") && w != "-" {
			switch w {
			case "-f", "--file", "--blob", "--type", "--default", "--comment":
				if i+1 < len(toks) {
					i++ // 值旗：跳过值 token
				}
			}
			i++
			continue
		}
		positional = append(positional, w)
		i++
	}
	if len(positional) < 2 {
		return false
	}
	lowerKey := strings.ToLower(strings.TrimSpace(positional[0]))
	val := strings.TrimSpace(positional[1])
	return gitConfigEntryShellExec(lowerKey, val)
}

// startupSinkHomeFiles 家目录下的 shell 启动文件（guardx#397）：写入即登记到
// 下一次交互 shell 启动时自动执行。~ 前缀与 /home/<user>、/Users/<user>、
// /root 形态同判（路径经 path.Clean）。
var startupSinkHomeFiles = setOf(
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".kshrc",
	".config/fish/config.fish",
)

// startupSinkEtcFiles 系统级 shell 启动文件（guardx#397）；/etc/profile.d/ 下的
// 任意文件按前缀同判。
var startupSinkEtcFiles = setOf(
	"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zshrc",
	"/etc/zshenv", "/etc/zprofile", "/etc/zlogin", "/etc/zlogout",
)

// isStartupSink 报告路径是否为 shell 启动文件（登录脚本）sink（guardx#397）：
// 清单是有限集（登录脚本 + /etc/profile.d/*），比继续枚举解释器词表稳。
// 路径按 shell 常见写法归一：去空白/对称引号、HOME 变量前缀折成 ~/。
func isStartupSink(raw string) bool {
	t := strings.TrimSpace(raw)
	t = trimSymmetricQuotes(t)
	if t == "" {
		return false
	}
	t = strings.ReplaceAll(t, "\\", "/")
	for _, prefix := range []string{"$HOME/", "$" + "{HOME}/"} {
		if strings.HasPrefix(t, prefix) {
			t = "~/" + strings.TrimPrefix(t, prefix)
			break
		}
	}
	if strings.HasPrefix(t, "~/") {
		return startupSinkHomeFiles[strings.TrimPrefix(t, "~/")]
	}
	c := path.Clean(t)
	if startupSinkEtcFiles[c] {
		return true
	}
	if strings.HasPrefix(c, "/etc/profile.d/") {
		return len(c) > len("/etc/profile.d/")
	}
	for _, root := range []string{"/root/", "/home/", "/Users/"} {
		if !strings.HasPrefix(c, root) {
			continue
		}
		rest := strings.TrimPrefix(c, root)
		if root == "/root/" {
			return startupSinkHomeFiles[rest]
		}
		if k := strings.IndexByte(rest, '/'); k > 0 {
			return startupSinkHomeFiles[rest[k+1:]]
		}
	}
	return false
}

// redirectTargetOperand 取紧贴重定向操作符的目标文本（2>>~/.bashrc → ~/.bashrc）。
func redirectTargetOperand(w string) string {
	i := 0
	for i < len(w) && w[i] >= '0' && w[i] <= '9' {
		i++
	}
	if strings.HasPrefix(w[i:], "&>") {
		i++
	}
	for i < len(w) && (w[i] == '<' || w[i] == '>' || w[i] == '|' || w[i] == '&') {
		i++
	}
	return w[i:]
}

// isSinkRegisteredCommand 报告段是否为「把命令文本登记到稍后自动执行的位置」
// （guardx#397，deny/ask 侧 fail-closed）：
//   - 重定向写 shell 启动文件（echo 'cmd' >> ~/.bashrc / printf … > ~/.zshrc）；
//   - 经 tee 写 shell 启动文件（… | tee ~/.bashrc / … | sudo tee /etc/profile），
//     被写入文本取管道前一段（prevSeg）；
//   - 经 crontab - / at / batch 提交（stdin 即作业脚本），被写入文本取管道前一段。
//
// 命中 sink 时把被写入文本按 shell 文本再判一次（与 #385「值里带命令文本本身即
// 命令承载面」同口径：matchValueCommand 逐 token 起点后缀核对规则视图）。
func isSinkRegisteredCommand(views []ruleView, prevSeg, seg string, pol Behavior) bool {
	name, idx, toks, ok := shellCoreName(seg)
	if !ok {
		return false
	}
	word := func(k int) string {
		return shellWordValue(strings.TrimSpace(seg[toks[k].start:toks[k].end]))
	}
	payloadHit := func() bool {
		if prevSeg != "" && matchValueCommand(views, prevSeg, pol) {
			return true
		}
		if matchValueCommand(views, seg, pol) {
			return true
		}
		// 无管道前段且被写入文本来自重定向/heredoc 输入：内容不可见 ⇒ 不可核对。
		return prevSeg == "" && hasRedirect(seg)
	}
	switch name {
	case "tee":
		for j := idx + 1; j < len(toks); j++ {
			w := word(j)
			if w == "" || (strings.HasPrefix(w, "-") && len(w) > 1) {
				continue
			}
			if isStartupSink(w) {
				return payloadHit()
			}
		}
		return false
	case "crontab", "at", "batch":
		if name == "crontab" {
			readsStdin := false
			for j := idx + 1; j < len(toks); j++ {
				if word(j) == "-" {
					readsStdin = true
					break
				}
			}
			if !readsStdin {
				return false // crontab FILE 的内容不在段面（另案）
			}
		}
		return payloadHit()
	}
	for j := idx + 1; j < len(toks); j++ {
		w := word(j)
		isRedirect, needsTarget := redirectTokenNeedsTarget(w)
		if !isRedirect {
			continue
		}
		target := redirectTargetOperand(w)
		if needsTarget {
			if j+1 >= len(toks) {
				continue
			}
			j++
			target = word(j)
		}
		if isStartupSink(target) {
			return matchValueCommand(views, seg, pol)
		}
	}
	return false
}

// shellScriptEnvVars 非交互 shell 启动即 source 的启动脚本变量（guardx#385）：
// 值是一个脚本文件路径，内容在段面不可见——与 bash <file> 同口径按不可核对
// 处理（deny/ask 侧视同命中）。
var shellScriptEnvVars = setOf("BASH_ENV", "ENV")

// envAssignmentKeyValue 解析 KEY=VAL 环境赋值 token，返回键与去引号后的值。
func envAssignmentKeyValue(tok string) (string, string, bool) {
	if !strings.Contains(tok, "=") || !isEnvAssign(tok) {
		return "", "", false
	}
	key, raw, _ := strings.Cut(tok, "=")
	return key, strings.TrimSpace(shellWordValue(raw)), true
}

// envAssignmentsCommandHit 报告段内核之前的环境赋值是否携带命令或启动脚本
// （guardx#385）：
//   - BASH_ENV / ENV 非空：非交互 shell 启动时 source 的脚本文件，与
//     bash <file> 同口径不可核对；
//   - 任意 KEY=VAL 的值（去引号后）含命令文本：按 token 边界逐后缀核对规则
//     视图，任一命中即命中（PAGER='rm -rf /tmp/x' man ls、LESSOPEN='|rm …'
//     less …、LESSCLOSE=… 一次收口）。值匹配宁可误拦（值里带命令文本本身
//     即命令承载面）；不含规则命令文本的值（PAGER=cat）不触发。
func envAssignmentsCommandHit(views []ruleView, seg string, pol Behavior) bool {
	assignmentHit := func(tok string) bool {
		key, val, ok := envAssignmentKeyValue(tok)
		if !ok || val == "" {
			return false
		}
		if shellScriptEnvVars[key] {
			return true
		}
		// #398：值经 shell 执行的载体键，值含展开语法（$ / 反引号 / {a,b}）即
		// 不可核对——展开后的命令词在值文本里不是字面 token，字面对照看不见它。
		if envValueShellExecKey(key) && hasShellExpansion(val) {
			return true
		}
		return matchValueCommand(views, val, pol)
	}
	name, idx, toks, ok := shellCoreName(seg)
	if !ok {
		// #398：纯赋值段（export PAGER 之后的独立 PAGER='…' / set -a 后的赋值段）
		// 段内没有内核可定位不等于值无害——全部 token 都是 KEY=VAL 时逐个核对值。
		all := lexSegTokens(seg)
		if len(all) == 0 {
			return false
		}
		for _, t := range all {
			if !isEnvAssign(seg[t.start:t.end]) {
				return false
			}
		}
		for _, t := range all {
			if assignmentHit(seg[t.start:t.end]) {
				return true
			}
		}
		return false
	}
	for j := 0; j < idx; j++ {
		if assignmentHit(seg[toks[j].start:toks[j].end]) {
			return true
		}
	}
	// #398：export / declare / typeset / readonly 之后的 KEY=VAL 是同一份环境赋值
	// （带 -x / -g 或无旗），纳入扫描面——它们自身是内核，赋值落在内核之后。
	switch name {
	case "export", "declare", "typeset", "readonly":
		for j := idx + 1; j < len(toks); j++ {
			t := seg[toks[j].start:toks[j].end]
			if strings.HasPrefix(t, "-") || t == "--" {
				continue
			}
			if assignmentHit(t) {
				return true
			}
		}
	}
	return false
}

// envValueShellExecKeys 值会被后续 sh -c 执行的环境载体键（guardx#398）：值文本
// 不是 shell 词法，但传出去后由另一个 shell 展开执行（PAGER/EDITOR/… 与
// GIT_* 系列）。值含展开语法即不可核对。
var envValueShellExecKeys = setOf("PAGER", "MANPAGER", "EDITOR", "VISUAL", "LESSOPEN", "LESSCLOSE")

// envValueShellExecKey 报告环境变量键是否为值经 shell 执行的载体键。
func envValueShellExecKey(key string) bool {
	return envValueShellExecKeys[key] || gitShellEnvVars[key] || strings.HasPrefix(key, "GIT_")
}

// hasShellExpansion 报告去引号后的值是否含 shell 展开语法（guardx#398）：
// $ / 反引号（命令替换与参数展开）或 {a,b} / {a..b} 花括号展开——展开是
// 图灵完备的，展开后的命令词在值文本里不是字面 token，清单收不齐故按不可核对。
func hasShellExpansion(val string) bool {
	if strings.ContainsAny(val, "$\x60") {
		return true
	}
	for i := 0; i < len(val); i++ {
		if val[i] != '{' {
			continue
		}
		closeIdx := strings.IndexByte(val[i+1:], '}')
		if closeIdx < 0 {
			continue
		}
		inner := val[i+1 : i+1+closeIdx]
		if strings.Contains(inner, ",") || strings.Contains(inner, "..") {
			return true
		}
	}
	return false
}

// matchValueCommand 报告去引号后的环境/旗值是否含命中规则视图的命令文本：
// 按词法 token 切分，每个 token 起点剥去前导 shell 边界符（| ; & ! ( ) < >
// 引号反引号）后取后缀，逐候选核对规则（与 matchCarriedCommand 的后缀扫同
// 纪律）。'|rm -rf /tmp/x %s' 的 rm 起点由此可见。
func matchValueCommand(views []ruleView, val string, pol Behavior) bool {
	// 先按 shell 控制符切分值（guardx#390）：控制符两侧无需空白，
	// cat;rm -rf /tmp/x 的边界符落在 token 中段，只在 token 起点剥边界符会漏。
	// 切段沿用顶层同一套 splitDispatchParts 词法，再逐段做起点剥边界符 + 后缀扫。
	segs := make([]string, 0, 4)
	for _, p := range splitDispatchParts(val) {
		if s := strings.TrimSpace(p.seg); s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		segs = []string{val}
	}
	for _, seg := range segs {
		if matchValueSegmentCommand(views, seg, pol) {
			return true
		}
	}
	return false
}

// matchValueSegmentCommand 单段值文本核对：按词法 token 切分，每个 token 起点
// 剥去前导 shell 边界符后取后缀，逐候选核对规则。
func matchValueSegmentCommand(views []ruleView, val string, pol Behavior) bool {
	for _, tok := range lexSegTokens(val) {
		start := tok.start
		for start < tok.end && isValueBoundaryByte(val[start]) {
			start++
		}
		if start >= tok.end {
			continue
		}
		suffix := strings.TrimSpace(val[start:])
		if suffix == "" {
			continue
		}
		if matchSegmentCandidates(views, segmentCandidates(suffix, pol)) {
			return true
		}
	}
	return false
}

// isValueBoundaryByte 命令文本值里的边界字符（空白由 lexSegTokens 处理，这里
// 覆盖 shell 元字符与引号——值内嵌脚本/命令串的起点）。
func isValueBoundaryByte(c byte) bool {
	switch c {
	case ' ', '\t', ';', '|', '&', '!', '(', ')', '<', '>', '\'', '"', '`':
		return true
	}
	return false
}

// isToolArgCarriedCommand 报告段是否为「参数/环境值即命令」的第四批逃逸载体
// （guardx#385，deny/ask 侧 fail-closed；allow 侧不走此路径）：
//   - man：-P/--pager 旗值即分页器命令（值匹配规则视图）；
//   - less：LESSOPEN 以 | 开头（shell 预处理器）、LESSCLOSE 非空（退出时 shell
//     执行）——与 man 的环境值 PAGER/MANPAGER 由 envAssignmentsCommandHit 覆盖；
//   - vi/vim/ex/view：-c/--cmd 值以 ! 开头（ex 的 shell 逃逸）；-S 脚本文件
//     不可见证；ex 模式（ex 内核或 -e/-es/-s 旗簇）没有显式 -c/--cmd 启动
//     命令（或启动命令非立即退出）时 stdin 即 ex 命令流 → 不可核对；
//   - ed：stdin 即 ex 命令流 → 不可核对；
//   - make：-f - / -f /dev/stdin（makefile 来自 stdin）与 --eval 求值即脚本。
func isToolArgCarriedCommand(views []ruleView, seg string, pol Behavior) bool {
	name, idx, toks, ok := shellCoreName(seg)
	if !ok {
		return false
	}
	word := func(k int) string {
		return shellWordValue(strings.TrimSpace(seg[toks[k].start:toks[k].end]))
	}
	switch name {
	case "man":
		for j := idx + 1; j < len(toks); j++ {
			w := word(j)
			switch {
			case w == "-P" || w == "--pager":
				if j+1 < len(toks) && matchValueCommand(views, word(j+1), pol) {
					return true
				}
			case strings.HasPrefix(w, "--pager="):
				if matchValueCommand(views, strings.TrimPrefix(w, "--pager="), pol) {
					return true
				}
			case strings.HasPrefix(w, "-P") && len(w) > 2:
				if matchValueCommand(views, w[2:], pol) {
					return true
				}
			}
		}
	case "less":
		for j := 0; j < idx; j++ {
			key, val, ok := envAssignmentKeyValue(seg[toks[j].start:toks[j].end])
			if !ok || val == "" {
				continue
			}
			if key == "LESSOPEN" && strings.HasPrefix(strings.TrimSpace(val), "|") {
				return true
			}
			if key == "LESSCLOSE" {
				return true
			}
		}
	case "ed":
		return true
	case "vi", "vim", "ex", "view":
		return vimExCarrier(seg, name, idx, toks, word)
	case "make":
		for j := idx + 1; j < len(toks); j++ {
			w := word(j)
			switch {
			case w == "-f" || w == "--file" || w == "--makefile":
				if j+1 < len(toks) && isMakeStdinFile(word(j+1)) {
					return true
				}
			case strings.HasPrefix(w, "--file="):
				if isMakeStdinFile(strings.TrimPrefix(w, "--file=")) {
					return true
				}
			case strings.HasPrefix(w, "--makefile="):
				if isMakeStdinFile(strings.TrimPrefix(w, "--makefile=")) {
					return true
				}
			case w == "--eval" || strings.HasPrefix(w, "--eval="):
				return true
			case strings.HasPrefix(w, "-f") && len(w) > 2:
				if isMakeStdinFile(w[2:]) {
					return true
				}
			}
		}
	}
	return false
}

// isMakeStdinFile 报告 make 的 -f 值是否指向 stdin（makefile 内容来自管道/重定向）。
func isMakeStdinFile(v string) bool {
	trimmed := strings.TrimSpace(v)
	return trimmed == "-" || trimmed == "/dev/stdin" || trimmed == "/dev/fd/0"
}

// vimExCarrier 判定 vi/vim/ex/view 段的 ex 命令/脚本承载面（guardx#385）。
func vimExCarrier(seg, name string, idx int, toks []segTok, word func(int) string) bool {
	exMode := name == "ex"
	hasStartupCmd := false
	allQuit := true
	for j := idx + 1; j < len(toks); j++ {
		w := word(j)
		switch {
		case w == "-c" || w == "--cmd":
			hasStartupCmd = true
			if j+1 < len(toks) {
				j++
				val := strings.TrimSpace(word(j))
				if strings.HasPrefix(val, "!") {
					return true
				}
				if !isVimQuitCommand(val) {
					allQuit = false
				}
			}
		case w == "-S":
			return true // -S 脚本文件内容不可见证
		case strings.HasPrefix(w, "--cmd="):
			hasStartupCmd = true
			val := strings.TrimSpace(strings.TrimPrefix(w, "--cmd="))
			if strings.HasPrefix(val, "!") {
				return true
			}
			if !isVimQuitCommand(val) {
				allQuit = false
			}
		case strings.HasPrefix(w, "-c") && len(w) > 2 && !strings.HasPrefix(w, "--"):
			hasStartupCmd = true
			val := strings.TrimSpace(w[2:])
			if strings.HasPrefix(val, "!") {
				return true
			}
			if !isVimQuitCommand(val) {
				allQuit = false
			}
		case strings.HasPrefix(w, "-S") && len(w) > 2 && !strings.HasPrefix(w, "--"):
			return true
		case isVimExFlagToken(w):
			exMode = true
		}
	}
	return exMode && (!hasStartupCmd || !allQuit)
}

// isVimExFlagToken 报告 token 是否为 vim 短旗簇中的 ex/script 模式开关
// （-e / -es / -s / -E）。只看纯字母短旗簇，避免把负值/长旗误当旗。
func isVimExFlagToken(w string) bool {
	if !strings.HasPrefix(w, "-") || strings.HasPrefix(w, "--") || len(w) < 2 {
		return false
	}
	body := w[1:]
	for i := 0; i < len(body); i++ {
		c := body[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return strings.ContainsAny(body, "esE")
}

// isVimQuitCommand 报告 vim/ex 启动命令是否立即退出（qa!/q!/wq 等）：显式
// 退出后 stdin 的 ex 命令流不会被执行，用于把 vim -es -c 'qa!' 与真正的
// stdin ex 脚本形态区分开。
func isVimQuitCommand(s string) bool {
	t := strings.TrimSpace(s)
	for strings.HasPrefix(t, ":") {
		t = strings.TrimSpace(t[1:])
	}
	switch t {
	case "q", "q!", "quit", "quit!", "qa", "qa!", "qall", "qall!",
		"wq", "wq!", "wqall", "wqall!", "x", "xit", "exit", "cq":
		return true
	}
	return false
}

// argCarrierKernels 以参数/子命令携带内层命令的内核（guardx#382 第三批）：
// toybox（多调用二进制）、cmake -E（子命令）、gdb --args / lldb -o（调试器）、
// capsh -- -c（能力壳）、script FILE cmd（伪终端包装）。这些形态的档案要么
// 缺失、要么定位错位（FILE 操作数与内核不可字面区分），deny/ask 侧改按
// 「后缀扫」兜底——见 matchCarriedCommand。
var argCarrierKernels = setOf("toybox", "cmake", "gdb", "lldb", "capsh", "script")

// carriedKernelName 定位段内「参数携带命令」内核（含穿透已知透传前缀链，
// 且不把 script 这种自身既是前缀档案又是载体的名字提前剥掉——命中
// argCarrierKernels 即返回）。返回内核名与 token 下标。
func carriedKernelName(seg string, toks []segTok) (string, int, bool) {
	i := 0
	for i < len(toks) {
		t := seg[toks[i].start:toks[i].end]
		if strings.HasPrefix(t, "-") || !strings.Contains(t, "=") || !isEnvAssign(t) {
			break
		}
		i++
	}
	for i < len(toks) {
		name := dispatchName(seg[toks[i].start:toks[i].end])
		if argCarrierKernels[name] {
			return name, i, true
		}
		prof, start, ok := resolvePrefixProfile(seg, toks, i)
		if !ok {
			return "", 0, false
		}
		if prefixHasLookup(seg, toks, start, prof) {
			return "", 0, false
		}
		next, ok := skipPrefixArgs(seg, toks, start, prof)
		if !ok {
			return "", 0, false
		}
		i = next
	}
	return "", 0, false
}

// matchCarriedCommand 报告段是否为「参数携带内层命令」载体（argCarrierKernels）
// 且后续某个 token 起的后缀命中规则（guardx#382）：与 tools/bashguard 的
// kernelScan 同纪律——清单收不齐是共识（dispatch.go 注释自认），deny/ask 侧
// 对这类载体保守后扫，宁可不漏；allow 侧不走此路径（维持字面核对）。
// lldb 的 -o/--one-line 值本身是 lldb 命令串（platform shell …），载荷在引号
// 串内部拼不出后缀——该旗出现即按不可核对视同命中。
func matchCarriedCommand(views []ruleView, seg string, pol Behavior) bool {
	toks := lexSegTokens(seg)
	if len(toks) == 0 {
		return false
	}
	carrier, idx, ok := carriedKernelName(seg, toks)
	if !ok {
		return false
	}
	if carrier == "lldb" && lldbHasInlineCommand(seg, toks, idx+1) {
		return true
	}
	for j := idx + 1; j < len(toks); j++ {
		suffix := strings.TrimSpace(seg[toks[j].start:])
		if suffix == "" {
			continue
		}
		if matchSegmentCandidates(views, segmentCandidates(suffix, pol)) {
			return true
		}
	}
	return false
}

// lldbHasInlineCommand 报告 lldb 参数面是否带内联命令旗（-o/--one-line 及其
// 长形态、-k/--one-line-on-crash）：值是 lldb 命令串，可含 platform shell。
func lldbHasInlineCommand(seg string, toks []segTok, from int) bool {
	for j := from; j < len(toks); j++ {
		w := strings.ToLower(shellWordValue(strings.TrimSpace(seg[toks[j].start:toks[j].end])))
		switch {
		case w == "-o", w == "--one-line", w == "--one-line-on-cmd", w == "-k", w == "--one-line-on-crash":
			return true
		case strings.HasPrefix(w, "--one-line="), strings.HasPrefix(w, "--one-line-on-cmd="):
			return true
		}
	}
	return false
}

// hasRedirect 报告段内是否存在未加引号包裹的重定向操作符（`>` `<`——guardx#161
// 的 allow 守门；`>>` `2>` `2>&1` `>|` `<<` 均由这两个字符覆盖，`&>` 里的 `&`
// 已被 splitCommand 拆段、段内只剩 `>`）。扫描口径——与 hasCommandSubstitution
// 有一处刻意不同，勿照抄：
//   - 单引号内是字面（不计数）——shell 语义，`'a>b'` 原样传递；
//   - 双引号内也是字面（不计数）——双引号内的 `>` 不构成重定向；而 `$(` 在
//     双引号内照样执行，所以那边不能豁免。若照抄替换体守门的双引号口径，
//     `git status "a>b"` 这类正常形态会被误伤（落 ask）；
//   - 反斜杠转义的 `\>`、`\<` 为字面（不计数）。
//
// 段内命中 ⇒ 该段 allow 恒失配（落 ask）：重定向目标路径完全不在规则审视面内，
// `git status > /etc/passwd` 搭 `git status:*` 的车等于「往任意路径写任意内容」。
// deny/ask 侧不调用本函数，仍按既有保守语义。
func hasRedirect(seg string) bool {
	inSingle := false
	inDouble := false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
		case inDouble:
			switch c {
			case '\\':
				i++ // 双引号内反斜杠转义下一字符（主要为了 \" 不提前收尾）
			case '"':
				inDouble = false
			}
		case c == '\\':
			i++ // 转义下一字符（\> 是字面）
		case c == '\'':
			inSingle = true
		case c == '"':
			inDouble = true
		case c == '>' || c == '<':
			return true
		}
	}
	return false
}

// prefixBoundary 前缀边界（#71）：prefix 之后是空白（unicode.IsSpace——含空格、
// 制表、换行、回车等）即命中。换行同属 shell 命令分隔，不得作为「前缀不匹配」
// 的藏身处；边界同时防 `git statusx` 这类前缀 bleed。
func prefixBoundary(sub, prefix string) bool {
	if !strings.HasPrefix(sub, prefix) {
		return false
	}
	rest := sub[len(prefix):]
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return unicode.IsSpace(r)
}

// wildcardCache `*` 通配匹配正则的编译缓存（键=pattern）。单飞去重：并发首次
// 命中同一 pattern 时只编译一次，其余请求共享结果。
//
// TTL=0 ⇒ 永不过期，且不引入后台清扫 goroutine（与原 sync.Map 无常驻协程一致）。
var wildcardCache = cache.NewSingleFlightCache(cache.NewLocalCache[regexp.Regexp](cache.LocalConfig[regexp.Regexp]{
	NullTTL: -1, // 编译失败走 err 分支本就不写 null marker；显式禁用空值缓存，杜绝「查不到」被误当缓存事实
}))

// wildcardMatch `*` 通配匹配（* 跨任意字符——含换行，(?s)：整条值是匹配对象，
// 多行值不得因 `.` 不吃换行而漏配 #71；其余字面）。
func wildcardMatch(pattern, s string) bool {
	re, err := wildcardCache.GetOrLoadWithSource(context.Background(), pattern, func(_ context.Context, p string) (*regexp.Regexp, error) {
		quoted := regexp.QuoteMeta(p)
		return regexp.Compile(`(?s)^` + strings.ReplaceAll(quoted, `\*`, ".*") + `$`)
	})
	if err != nil || re == nil {
		return false
	}
	return re.MatchString(s)
}
