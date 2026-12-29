// Package logredact 日志/审计载荷凭据脱敏：连接串/URL/头中的凭据在落日志前模式化打码。
// 与 fence（Markdown/HTML 注入卫生）正交——本包打码凭据。
//
// # 边界：只做凭据类，与 PII 分工（guardx#345）
//
// 本包只识别**凭据类**（密码/密钥/令牌/连接串/认证头/webhook 路径 token 等）。
// 个人信息识别面（手机号、身份证号、银行卡号等）归 oekit/pkg/pii 负责，**不在本包**；
// 审计链（oagentkit/obs）以本包为单源 logredact，因此**不包含**个人信息识别面——
// 这是既定分工，不是遗漏。需要 PII 掩码的出口须在消费方叠加 pii（或显式声明的
// 例外条款），不要在本包内置地区/产品口径的值模式规则（ValueOptions.ExtraRules
// 只提供注入缝，不替消费方拍板）。
//
// 生命周期: Experimental——未过一个 minor 无 breaking 窗口（api-compat.md 晋级条件一），初值如实记为不承诺兼容。
//
// # 规则表公开且可组合（扩展点）
//
// Rules() 给出内置表副本，RedactWith / NewRedactor 接受调用方自己的扩展规则。
// 下游各家的凭据形态不一样（厂商前缀族、裸 hex、任意 scheme 的 URL、宿主自有
// webhook 路径…），把表关在包内就等于逼下游**重写一整份脱敏器**，或在后面串
// 第二道——两道顺序敏感、掩码风格还不一致。厂商前缀永远枚举不全（guardx#326/
// #345 的教训）：新增 vendor 前缀或宿主路径不必改本包，追加一条 Rule 即可——
// 文本面走 RedactWith / NewRedactor，结构化面的字符串叶子走
// ValueOptions.ExtraRules（同一「先内置、后扩展」顺序），键名面走
// ValueOptions.KeyTokens / IsCredentialKey。
//
// 新增内置凭证词时必须**两侧一起改**：文本面的 credentialSuffixGeneral 与
// JSON 键名面的 jsonCredentialSuffixGeneral（测试
// TestIssue345CredentialWordlistParity 把这条约定钉成夹具，单侧改动即红）。
package logredact

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// MaskStyle 命中后的替换方式。
type MaskStyle int

const (
	// MaskStyleLiteral 按 Repl 字面替换（支持 $1 引用）。内置规则用它**保留结构**：
	// scheme、用户名、键名留着，只有凭据体变成 ****——处置后的文本仍能看出
	// 「是哪一条凭据」。这是默认档。
	MaskStyleLiteral MaskStyle = iota
	// MaskStyleHint 保定位线索的不可逆掩码：保留首尾各 Keep 个字符。
	// 用于「全量打码会让人认不出是哪一条凭据」的场景。
	//
	// 与 MaskStyleLiteral 是**不同档**，不是替代关系：前者给的是「认不出」，
	// 后者给的是「认得出但不还原」。
	MaskStyleHint
)

// Rule 一条脱敏规则。
//
// 命中后按 Style 替换：
//
//	MaskStyleLiteral —— 整段替换为 Repl（字面，支持 $1/$2 引用）；
//	MaskStyleHint    —— 整段替换为保留首尾各 Keep 字符的不可逆掩码（Repl 被忽略）。
//
// 规则表按声明顺序应用；**同一条规则内的多个匹配**由 regexp 一次性替换。
type Rule struct {
	// Name 规则名（诊断用：扩展规则出错时要能指出是哪一条）。
	Name string
	// Re 命中模式。nil 的规则会被跳过（不 panic）。
	Re *regexp.Regexp
	// Repl 字面替换串，支持 $1 引用。Style=MaskStyleHint 时被忽略。
	Repl string
	// Style 替换方式，默认 MaskStyleLiteral。
	Style MaskStyle
	// Keep Style=MaskStyleHint 时保留的首尾字符数（<=0 取 DefaultHintKeep）。
	Keep int
	// Group Style=MaskStyleHint 时，掩码作用在**第几个捕获组**（1 起）；0 = 整段匹配。
	//
	// 默认 0（整段）有个陷阱：规则的匹配范围里若含上下文（如 "password=xxx"），
	// 整段掩码保留的尾部 4 个字符**就是凭据的一部分**——那不是定位线索，是泄露。
	// 所以凭据类规则应当用捕获组圈出凭据本体，再把 Group 指过去。
	//
	// 组捕获失败（Group 越界、可选组未参与匹配）时回退**全量打码**而非整段
	// hint——整段 hint 的尾 4 字符落在凭据上，正是本注释警告的陷阱本身
	// （guardx#69）：宁可丢线索，不留尾巴。
	Group int
	// Guard 可选的命中守卫（guardx#187）：收到本次命中的全文，返回 false 时
	// 该次命中**原样保留**（不替换）。RE2 无环视（先行/后行断言都没有），
	// 「命中了但按上下文豁免」的规则只能经替换函数表达——本字段就是它的
	// 公开形态，两种 Style 下都生效。nil = 无守卫。内置 bare-userinfo 规则
	// 用它豁免 mailto: 形态与 scheme:// 干扰（见该规则注释）；扩展规则同样
	// 可用（守卫里自行解析命中文本，组结构归宿主）。
	Guard func(match string) bool
}

// builtinRules 内置规则表（顺序即应用顺序）。
//
// ⚠️ 顺序是语义的一部分：靠前的规则更精确（能定位到凭据体），
// 靠后的更宽（整段吞掉）。靠后规则看到的是「已被精确处理过」的文本。
// credentialSuffixGeneral 凭证词键的词表（snake/kebab 复合键 + camelCase
// 拼接共用）：前缀允许任意字母数字与 [-_] 分隔段，凭证词锚定键的末词。
// token 单独拆出（credentialKeyToken，见其注释）。
//
// 锚定口径（oagentkit/guardx#132）：凭证词**不要求是键的最后一个段**——
// password_hash（bcrypt 摘要，Laravel/Django/DRF 生态标配字段）、
// api_key_prefix、password_salt 这类「凭证词在中间」的键同样命中（kv 规则
// 在凭证词后允许 [-_] 分隔的后续段）。此前只锚末段，文本 kv 规则因 password
// 后跟 `_` 而非 [=:] 整体失配，值原文落日志。后续段仍要求 [-_] 分隔边界：
// 「author」「passwordless」这类凭证词后直连字母的普通词不误伤。
//
// 覆盖口径（oagentkit/guardx#45）：pwd/pass 这类**常见缩写**与 secret/
// password/key 的复数形态必须命中——值模式脱敏的承诺是「键表内的键，值必被
// 打码」，键表覆盖面就是这个承诺的边界，缺一个常见缩写 = 该形态静默泄漏。
// 已知代价：bypass/surpass 这类以 pass 结尾的普通词会被误伤（over-mask 是
// 安全方向的错，漏 mask 才是事故）。
//
// keys?（oagentkit/guardx#178）：#45 点名的「key 的复数形态必须命中」此前
// 只有带前缀的复合形态（api_keys/access_keys…）与字面 key 规则（只吃恰好
// 等于 key 的键）——裸 keys=、foo_key=/mykey=（末词 key 被复合前缀结构
// 吞掉后凭证词失配）整值原文返回。收编 keys? 后 foo_key/keys/keys 复数
// 一并命中；已知代价与 pass 同款：monkeys/turkeys 这类以 keys 结尾的普通词
// 误伤（over-mask 是安全方向）。JSON 面（jsonredact.go）词表同步收编。
const credentialSuffixGeneral = `(?:secrets?|pass(?:words?|wds?|es)?|pwds?|passphrases?|keys?|api_?keys?|access_?keys?|private[-_]?keys?|secret[-_]?keys?|client[-_]?keys?|auths?|authorization|credentials?|cookies?|set[-_]?cookie|sessions?|session[-_]?ids?|kubeconfig)`

// credTokenPrefix 凭证语义的 token 复合前缀段（v0.18.1 收窄，oagentkit/guardx#52）：
// 复数 tokens 只在「凭证前缀段 + tokens」时命中。
//
// 为什么收窄：旧词表的 tokens? 后缀把 LLM usage 计量字段（prompt_tokens /
// completion_tokens / total_tokens / cached_tokens / reasoning_tokens——结构化
// 日志里的高频合法键）整值打码，事件载荷里用量被毁 = 计价/评测/配额读到掩码
// （数据损坏方向的静默错，比漏打更坏）。计量字段恒为**复数**且前缀无凭证语义
// ⇒ 复数收窄、单数保持全量命中（*_token 单数形态几乎都是凭证，裸 token 亦然）。
// 裸复数 tokens（整键就是 "tokens"）保持命中：token 池/令牌数组是合理凭证形态。
const credTokenPrefix = `(?:access|refresh|auth|api|session|bearer|id|client|device|reset|invite|registration|verification|github|oauth|bot|service|user|app|personal|install|identity|login|sign(?:in|out|up)?|one[_-]?time|activation|confirm|magic|share|webhook|callback|license|csrf|xsrf|secret|admin|sudo|temp)`

// credentialKeyPart 凭证词键的完整匹配段（kv 规则共用，单捕获组 = 键名）：
// 非 token 词走「复合前缀 + 凭证词 + 任意后续段」（guardx#132：凭证词可在
// 键的任意段，不只末段），token 按 credTokenPrefix 注释的收窄口径单列一支。
// 裸复数 tokens（审计 2026-12-24）：`\btokens` 词边界支——JSON 面
// （jsonCredentialKeyRe 的 ^tokens$）与文本面（此处）两侧词表须一起改（#52
// 约定），此前文本面漏改：整键就是 "tokens" 的键值对原文落盘。RE2 无
// lookbehind，`\b` 恰好实现「裸键」语义：下划线是构词字符（prompt_tokens
// 无词边界，#52 的计量键口径原样保住），连字符不是（my-tokens 一并命中——
// over-mask 是安全方向的错，且连字符形态的计量键在主流 provider 词表里
// 不存在）。
const credentialKeyPart = `((?:[A-Za-z0-9]*(?:[-_][A-Za-z0-9]*)*` + credentialSuffixGeneral + `(?:[-_][A-Za-z0-9]*)*)|(?:[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*[-_])?` + credTokenPrefix + `[_-]?tokens|[A-Za-z0-9]*(?:[-_][A-Za-z0-9]*)*token|\btokens)`

// bareValue 裸值形态：可选的 scheme 前缀（RFC 7235 方案词 + 空白）连同凭据体
// 一起算作值——方案词锚定规则先行打码后留下 `key=Bearer ****`，kv 规则若只吃
// `Bearer` 一词会留下孤儿掩码段；整体吞掉后输出收敛为单段 `key=****`。
// 方案词表与 auth-scheme-token 规则同源，两处一起改（guardx#81）。
const bareValue = `((?:(?:Bearer|Basic|Negotiate|Digest)\s+)?[^\s&'"]+)`

// bareValueLine 凭证词键的**未引号值行尾变体**（oagentkit/guardx#177）：凭证
// 词键（password/passphrase/secret/token…）是高置信凭据键，其未引号值允许
// 含空白（口令短语「correct horse battery staple」、YAML 未引号多词值
// `password: horse battery`）——裸值窄形态在空白处收口只掩首词，其余原文
// 落盘。本变体吃满行尾（[^\r\n]*），与引号/括号形态（各行其道，先应用）
// 的分界靠首字符裁决：值以引号开头时不命中（引号形态已由专用规则整值掩，
// 若在这里跨过引号继续吞行尾，会把 `{"password": "****", "user": "bob"}`
// 这类 JSON 行的后续字段一起毁掉——#44 的「打码动作本身破坏行结构」重演）。
// 方案词前缀与 bareValue 同源，两处一起改（guardx#81）。
// 已知代价：凭证键行内其后内容一并被掩（`password=abc # note` 的注释段、
// URL query 的 & 后段）——over-mask 是安全方向的错。
const bareValueLine = `((?:(?:Bearer|Basic|Negotiate|Digest)\s+)?[^\s&'"][^\r\n]*)`

// kvSepSpace 文本面 kv 分隔段的空白类（guardx#363）：RE2 的 \s 只覆盖 ASCII
// [\t\n\f\r ]，不含 NBSP/全角空格等 Unicode 空白——\p{Z} 补全体 Unicode
// 分隔符（NBSP U+00A0、U+3000、U+202F、U+205F、U+1680…）。
const kvSepSpace = `(?:\s|\p{Z})`

// kvSepChar 文本面 kv 分隔符：ASCII =/: 及其全角兼容形态 U+FF1D/：U+FF1A
// （CJK IME 中文标点态下「英文键 + 全角冒号」是日志里的高频真实形态，#363）。
const kvSepChar = `[=:\x{FF1A}\x{FF1D}]`

// kvSeparator 键与值之间的分隔段（含键自身的闭引号）：捕获保留，替换时原样
// 回填——「"key": "v"」打码后仍是「"key": "****"」，JSON 行的结构不再被
// 打码动作本身破坏（oagentkit/guardx#44：此前 Repl 把分隔段吞成 `=`，冒号
// 变等号、引号丢失，日志采集侧的 JSON 解析器整行降级）；Unicode 空白/全角
// 标点形态（#363）同样原样回填。
const kvSeparator = `(["']?` + kvSepSpace + `*` + kvSepChar + kvSepSpace + `*)`

// kvSeparatorBare 无闭引号形态的 kv 分隔段（authorization 头裸值规则用）。
const kvSeparatorBare = `(` + kvSepSpace + `*` + kvSepChar + kvSepSpace + `*)`

var builtinRules = []Rule{
	{
		// URL 内嵌凭据：锚点是 `://user:pass@` 的 userinfo **文法**，不是 scheme
		// 名——scheme 按 RFC 3986 通用形状匹配（guardx#64/#75）：驱动后缀
		// （postgresql+psycopg2://）、加密后缀（rediss://、mqtts://）、私有
		// scheme（sftp://）形形色色，枚举词表永远追不上，词表再全也救不了
		// 文法缺陷（guardx#77 的教训）。用户名段可空（guardx#77）：RFC 3986
		// 允许省略 user 只写密码——`redis://:pass@host` 是 Redis 官方文档
		// 形态，量词 + 会整条失配、密码原文落日志。
		// 刻意**不**掩「纯用户名无密码」形态（ssh://git@github.com）：用户名
		// 不是凭据，该形态是 git clone 日志最高频 URL，整体掩码会毁掉日志
		// 定位；token-作-用户名（ghp_xxx@host）由 vendor-token-prefix 兜住。
		// 密码段允许 `/`（guardx#179）：userinfo 的终止符是 `@` 不是 `/`——
		// 此前 [^\s@/]+ 把密码含 `/` 的连接串（user:p/ass@host、路径式密钥）
		// 整条打失配、凭据原文落日志（guardx#77 同族的文法缺陷）。用户名段
		// 仍排除 `/`，`http://host/a:b@` 这类 path 内嵌 `:` 的形态因用户名段
		// 跨不过 `/` 而整体不命中，不会被误吞。
		Name: "url-embedded-credential",
		Re:   regexp.MustCompile(`(?i)\b([A-Za-z][A-Za-z0-9+.-]*)://([^\s:@/]*):([^\s@]+)@`),
		Repl: "$1://$2:****@",
	},
	{
		// 裸 userinfo 凭据（guardx#187）：无 scheme 的 `user:pass@host` 形态
		// （DSN/连接串——`connection=user:secretpw@10.0.0.9:5432/app`）。
		// url-embedded-credential 按 userinfo **文法**锚定在 `:scheme//` 之后，
		// 这类形态全链路不命中、凭据整串落盘；本规则补裸面。位置必须紧随其
		// 后（同族相邻）：scheme:// 形态先由文法规则处理，本规则在已掩文本上
		// 不再命中（见 guard 豁免 2 与左边界排除 /）。
		//
		// 形态锚定（issue 规格的 `[A-Za-z][\w.+-]*:pass@`）加三道误伤裁决：
		//   1. 用户段首字符 [A-Za-z]——时间戳 `12:34@`（数字开头）整体失配；
		//   2. 左边界 (^|[^/]) 并**消耗**之（Repl 原样回填）——`a/b:c@` 类路径
		//      内冒号（冒号后无凭据体）失配。RE2 非锚定起配下用户段可从词中段
		//      起配（`/objects/user:token@` 以 user="ser" 命中、边界字符回填
		//      重构原文），路径中段嵌入**完整凭据样式**（`段:段@`，冒号后有体）
		//      照样掩——over-mask 方向，该形态本身即凭据样式。已知代价：相邻
		//      两条裸 userinfo 零分隔时第二条失配（首条已消耗边界字符，RE2 无
		//      后行断言补不回）——该形态在真实日志里不存在，首条照样掩；
		//   3. Guard 豁免（见 bareUserinfoGuard）：mailto: 的冒号后是邮箱本地
		//      部不是凭据；pass 段以 `//` 起头是 scheme:// 分隔符（文法规则已
		//      掩文本上不再咬结构——`https://user:****@host` 的 "https:" 候选
		//      匹配经此豁免原样保留）；`:` 后紧跟 `<` 是尖括号地址形态
		//      （Message-ID/References 邮件家族）。已知代价：密码以 `<` 开头的
		//      裸形态被豁免——邮件系日志里尖括号地址高频、裸凭据密码以 `<`
		//      开头且无 scheme 的形态实际不存在（凭据侧走 %-编码/引号/scheme
		//      形态），over/under-mask 两害相权取此。
		// 密码段 [^\s@]+ 与 url-embedded 同口径：允许 `/`（#179：密码含 /
		// 的连接串 user:p/ass@host:5432）与 `:`（user:pa:ss@ 多段密码）。
		// 刻意**不**掩「纯用户名无密码」形态（`ssh git@host`）：用户名不是
		// 凭据（与 url-embedded 同款裁决）。已知代价：字母开头的时间前缀
		// （ISO `T12:34@`）会命中——真凭据面在先，over-mask 是安全方向。
		// kv 词表刻意**不**收 connection：它是中性遥测词（connection=5 /
		// connection_timeout=30ms / connections 池指标），收词表整值打码 =
		// 计量面数据损坏（#52 同款）；凭据面由本规则按**值形态**兜住，与
		// 键名无关。
		Name:  "bare-userinfo-credential",
		Re:    regexp.MustCompile(`(^|[^/])([A-Za-z][\w.+-]*):([^\s@]+)@`),
		Repl:  "$1$2:****@",
		Guard: bareUserinfoGuard,
	},
	{
		// 方案词/jwt/vendor 三组锚定**凭据体自身**（RFC 7235 方案词后的凭据
		// 串、eyJ 三段式、平台特征前缀）——按「精确在前、宽泛在后」的总原则
		// 排在键值对之前：kv 规则吃掉 `auth=Bearer` 的键值形态后，锚点就没了
		// （实测回归：auth 入词表后 `auth=Bearer <JWT>` 的 JWT 反而漏网）。
		// 方案词表（guardx#81）：此前只有 Bearer——Basic <base64> 在非词表
		// 键名（auth_header/proxy_auth）下整段漏网，base64 一解码即明文
		// user:pass。刻意不含 Token：散文里 "tokens 500" 是 LLM usage 计量行
		// （guardx#52 契约：计量字段不误掩），RE2 无环视分不开这两种词形。
		Name: "auth-scheme-token",
		Re:   regexp.MustCompile(`(?i)\b(Bearer|Basic|Negotiate|Digest)\s+[A-Za-z0-9._~+/=-]+`),
		Repl: "$1 ****",
	},
	{
		// JWT（三段式， eyJ 头 + 两段 base64url）：出现在日志散文里的裸 JWT。
		Name: "jwt",
		Re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		Repl: "****JWT****",
	},
	{
		// 平台 API token 特征前缀（裸 token 不带 key= 形态出现在散文/URL 路径时的兜底；
		// 带键形态由后方的键值对规则整值打码，本组先行命中不冲突——kv 规则
		// 对 `key=****` 的二次替换是幂等的）。
		// glpat-（GitLab PAT，guardx#57：v0.19.0 实测泄漏）；AIza（Google API
		// key，官方格式 AIza+35 位，guardx#75 收编，{30,} 容截断残段）。
		// 国产云 AccessKey 前缀（guardx#345，消费面：obs 审计链 + tools/ptc stderr
		// + 工单外发）：阿里云 LTAI（官方 24 位；issue 实测样本
		// `AccessKeyId=LTAI5tBcRcFExample1234` 为 22 位，{12,} 容错覆盖该样本与
		// 16 位以上截断残段）、腾讯云 AKID（issue 口径 40 位，{24,} 容截断与较短
		// 历史形态）、火山引擎 AKLT（{12,} 容错）。三家前缀各异、词表容错取
		// 「宁可多掩一截，不漏原文」——over-mask 是安全方向。华为云 AK 无固定
		// 前缀不可枚举（issue 已说明）；宿主自有厂商前缀经扩展点注入自己的 Rule
		// （见包文档「规则表公开且可组合」一节），厂商前缀永远枚举不全（#326/#345）。
		Name: "vendor-token-prefix",
		Re:   regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj|svcacct|None)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{12,}|AKID[A-Za-z0-9]{24,}|AKLT[A-Za-z0-9]{12,})\b`),
		Repl: "****",
	},
	{
		// 飞书/Lark webhook 路径段 token（guardx#345）：
		// `https://open.feishu.cn/open-apis/bot/v2/hook/<uuid>` 的路径 token 是
		// 凭据（持有 URL 即可向群机器人发消息），此前原样落盘。锚点是**宿主无关**
		// 的完整特征路径 `/open-apis/bot/v2/hook/`：飞书 CN（open.feishu.cn）、
		// Lark 国际（open.larksuite.com / open.larkoffice.com）及企业代理的同路径
		// 形态一并覆盖。scheme/host/path 由 $1 保留，只把 token 换成 ****
		// （`.../hook/****`）。access log 里可能只有相对路径
		// （`POST /open-apis/bot/v2/hook/<uuid> HTTP/1.1`），第二支兜住。
		// 不误伤普通 URL 路径：只认这一条精确路径（/hook/、/webhook/、
		// /api/v2/hook/、/open-apis/bot/v2/message/ 等都不命中）；token 为
		// [A-Za-z0-9_-]+（UUID 含连字符、32 位裸 hex 与截断残段整体吞掉），
		// `.../hook/` 无 token 不命中。钉钉 `?access_token=` 与企微 `?key=` 已由 kv
		// 规则兜住，不在此重复。
		// 宿主自有 webhook 路径（非飞书形态）经扩展点注入自己的 Rule。
		Name: "webhook-path-token",
		Re:   regexp.MustCompile(`(?i)(\bhttps?://[^\s"'<>]+?/open-apis/bot/v2/hook/|(?:^|[\s"'<>(=])/open-apis/bot/v2/hook/)[A-Za-z0-9_-]+`),
		Repl: "$1****",
	},
	{
		// 长十六进制（guardx#75 收编，agent-memory 生产实证）：裸 hex ≥32 是
		// API secret/私钥材料的高频形状（32 位 hex API key 整值泄漏）。与
		// vendor 前缀是不同锚定类（形状 vs 厂商前缀），单列一条。已知代价：
		// SHA 校验和（40/64）与无横线 UUID（32）一并被掩——over-mask 是
		// 安全方向的错，与凭证词表吞 bypass 同款取舍。
		Name: "long-hex-secret",
		Re:   regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`),
		Repl: "****",
	},
	{
		// key 单独留紧邻形态——"user-keynote" 类散文防误伤（\b 后首字符不是
		// [=:'] 即不命中）。键值对按**值形态拆三条**（双引号/单引号/裸）：打码
		// 保留原分隔符与引号形态——JSON 行打码后仍是合法 JSON、YAML 保持
		// `key: '****'` 原貌；引号形态各自回填还能避免「单引号 kv 内嵌在
		// JSON 字符串值里」时向外交错注入双引号（oagentkit/guardx#44：此前
		// Repl 把分隔段吞成 `=`，冒号变等号、引号丢失，采集侧 JSON 解析器
		// 整行降级）。Repl 按形态硬编码引号是刻意为之——单条正则条件回填
		// 引号需要 backreference，ReplaceAll 的 $N 语义做不到。
		Name: "key-value-double-quoted",
		// 双引号值形态含转义引号（\"）——值字符集补「反斜杠转义的任意字符」，
		// 否则 "a\"b" 只掩到内嵌引号、留下 b"} 半截残形（oagentkit/guardx#50）。
		Re:   regexp.MustCompile(`(?i)\b(key)` + kvSeparator + `("(?:\\.|[^"\\\n])*")`),
		Repl: `$1$2"****"`,
	},
	{
		Name: "key-value-single-quoted",
		Re:   regexp.MustCompile(`(?i)\b(key)` + kvSeparator + `('[^'\n]*')`),
		Repl: `$1$2'****'`,
	},
	{
		// 截断值兜底（oagentkit/guardx#50）：日志超长截断落在值的开引号之后
		//（无收尾引号）时，闭引号规则全部失配 ⇒ 整值原文泄漏。掩码保留开
		// 引号（`"****`）——掩值不改引号的有无，下游「值以引号收尾」的模式
		// 仍可匹配。闭引号形态存在时本规则不命中（[^"\n]* 跨不过闭引号）。
		// ⚠️ 锚点必须 (?m)$（guardx#121）：截断不只发生在整段载荷末尾——
		// shipper 按行截断（Loki/Fluentd 行上限、head -c、终端裁剪）后后面
		// 还有行是常态，裸 $ 只认整段末尾，逐行截断形态整值原文泄漏。(?m) 下
		// $ 认行尾；[^"\n]* 本就不跨行，值匹配仍被锁在单行内，语义自洽。
		// 幂等不受影响：已掩行尾 `"****` 二次命中替换为自身。
		Name: "key-value-double-quoted-truncated",
		Re:   regexp.MustCompile(`(?im)\b(key)` + kvSeparator + `("[^"\n]*$)`),
		Repl: `$1$2"****`,
	},
	{
		Name: "key-value-single-quoted-truncated",
		Re:   regexp.MustCompile(`(?im)\b(key)` + kvSeparator + `('[^'\n]*$)`),
		Repl: `$1$2'****`,
	},
	{
		// 整值掩（oagentkit/guardx#51）：凭证值本身是 JSON 数组/对象时，裸值
		// 规则只吃到首个空白/引号（`****"a","b"]` 半截对象）；单层括号平衡
		// 形态（含截断兜底）整值换掉——按字段名整值替换语义。截断兜底的
		// 锚点用 (?m)$（guardx#121，理由同 key-value-*-truncated：逐行截断
		// 后面还有行是常态，裸 $ 只认整段末尾）。
		Name: "key-value-bracket",
		Re:   regexp.MustCompile(`(?im)\b(key)` + kvSeparator + `(\[[^\]\n]*\]|\{[^\}\n]*\}|\[[^\]\n]*$|\{[^\}\n]*$)`),
		Repl: `$1$2****`,
	},
	{
		Name: "key-value",
		Re:   regexp.MustCompile(`(?i)\b(key)` + kvSeparator + bareValue),
		Repl: `$1$2****`,
	},
	{
		// 凭证词键值对（容忍 ": " 空格形态——YAML/缩进 JSON 日志最高频的
		// `password: xxx` 形态；第九轮审计：password/token 此前漏在紧邻词表，
		// 冒号后带空格即整体漏网）。值形态三拆的理由见 key-value 组。
		Name: "credential-kv-double-quoted",
		Re:   regexp.MustCompile(`(?i)` + credentialKeyPart + kvSeparator + `("(?:\\.|[^"\\\n])*")`),
		Repl: `$1$2"****"`,
	},
	{
		Name: "credential-kv-single-quoted",
		Re:   regexp.MustCompile(`(?i)` + credentialKeyPart + kvSeparator + `('[^'\n]*')`),
		Repl: `$1$2'****'`,
	},
	{
		// 截断/括号整值兜底：语义同 key-value 组的同名规则（#50/#51），键面
		// 换凭证词表。截断兜底锚点 (?m)$（guardx#121，理由同上）。
		Name: "credential-kv-double-quoted-truncated",
		Re:   regexp.MustCompile(`(?im)` + credentialKeyPart + kvSeparator + `("[^"\n]*$)`),
		Repl: `$1$2"****`,
	},
	{
		Name: "credential-kv-single-quoted-truncated",
		Re:   regexp.MustCompile(`(?im)` + credentialKeyPart + kvSeparator + `('[^'\n]*$)`),
		Repl: `$1$2'****`,
	},
	{
		Name: "credential-kv-bracket",
		Re:   regexp.MustCompile(`(?im)` + credentialKeyPart + kvSeparator + `(\[[^\]\n]*\]|\{[^\}\n]*\}|\[[^\]\n]*$|\{[^\}\n]*$)`),
		Repl: `$1$2****`,
	},
	{
		// 未引号值走**行尾变体**（bareValueLine，guardx#177）：凭证词键是高
		// 置信凭据键，口令短语/YAML 多词值在裸面只掩首词 = 其余原文泄漏；
		// 通用 key-value 规则保持窄形态（散文里的 key= 不整行吞）。
		//
		// guardx#190：左边界组消费键前一字符——命中段落在 «…» 掩码区内
		// （外来掩码，如 stringx.Masker 的 `«secret-assignment:****»`；掩码
		// 自身的 `kind:****` 恰构成 kv 形态）时由 credentialKvGuard 豁免：
		// 行尾变体会把收尾 » 一并吞掉，掩码括号不配对 ⇒ 下游按掩码形态做
		// 的配对统计/还原/审计全失真。边界**紧贴**键才豁免——法式引号
		// `« password: hunter2 »`（« 后有空格，边界是空格）照常掩，不为
		// 保括号开泄漏口。Repl 回填边界组（$1），命中输出与加组前逐字节一致。
		Name:  "credential-kv",
		Re:    regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])` + credentialKeyPart + kvSeparator + bareValueLine),
		Repl:  `$1$2$3****`,
		Guard: credentialKvGuard,
	},
	{
		// PEM 私钥整段打码（载荷/日志防泄漏的最后兜底）
		Name: "pem-private-key",
		Re:   regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
		Repl: "----PRIVATE KEY ****",
	},
	{
		// 第二条为截断兜底——日志超长截断落在 PEM 中段时无 END，
		// 私钥体无前缀特征会原文泄漏
		Name: "pem-private-key-truncated",
		Re:   regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*$`),
		Repl: "----PRIVATE KEY ****（截断）",
	},
	{
		// Authorization 头：引号值两条保形（JSON 行里的 `"authorization": "v"`
		// 打码后行内其余部分原样保留）；裸值仍吃到行尾——第九轮审计 C 级修复：
		// \S+ 只吃 scheme 名（Basic/Bearer），凭据本体残留且后续 Bearer 规则
		// 失去锚点兜不住（Bearer 组现已在键值对之前，锚点保护双保险）。
		// 裸值吃行尾的代价是散文内嵌形态会把行尾一并吞掉——JSON 键值形态
		// 已被前两条引号规则截住，不受影响。
		Name: "authorization-header-double-quoted",
		Re:   regexp.MustCompile(`(?i)(authorization|www-authenticate)` + kvSeparator + `("[^"\n]*")`),
		Repl: `$1$2"****"`,
	},
	{
		Name: "authorization-header-single-quoted",
		Re:   regexp.MustCompile(`(?i)(authorization|www-authenticate)` + kvSeparator + `('[^'\n]*')`),
		Repl: `$1$2'****'`,
	},
	{
		// 裸值的分隔段捕获回填（guardx#180）：Repl 此前硬编码 `$1=****`，把
		// 原文的 `:` 改写成 `=`——YAML/ini 形态的文本日志行打码后不再匹配按
		// `:` 分隔的采集器，字段整条降级（#44 在裸面的同款失效形态）。
		// 与 key-value 系列同款：捕获分隔段原样回填，只换凭据体。
		Name: "authorization-header",
		Re:   regexp.MustCompile(`(?i)(authorization|www-authenticate)` + kvSeparatorBare + `[^\r\n]*`),
		Repl: "$1$2****",
	},
}

// bareUserinfoGuard 裸 userinfo 规则的命中守卫（guardx#187，豁免依据见
// builtinRules 该规则的注释）。match 是含左边界的完整命中文本；重解析取
// 组失败时保守放行替换（fail-closed）。
func bareUserinfoGuard(match string) bool {
	sub := bareUserinfoRe.FindStringSubmatch(match)
	if sub == nil {
		return true
	}
	if strings.EqualFold(sub[2], "mailto") {
		return false // RFC 6068：mailto: 冒号后是邮箱本地部，不是凭据
	}
	if strings.HasPrefix(sub[3], "//") {
		return false // scheme:// 分隔符——本规则不得吞 URL 结构（文法规则的地盘）
	}
	if strings.HasPrefix(sub[3], "<") {
		return false // 尖括号地址形态（Message-ID / References 邮件家族）
	}
	return true
}

// bareUserinfoRe 裸 userinfo 规则的编译源（Guard 重解析共用同一份）。
var bareUserinfoRe = regexp.MustCompile(`(^|[^/])([A-Za-z][\w.+-]*):([^\s@]+)@`)

// credentialKvRe 是 credential-kv 规则的编译源（Guard 重解析共用同一份，
// 与 bareUserinfoRe 同款纪律——两处各写一份字面量必然漂移）。
var credentialKvRe = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])` + credentialKeyPart + kvSeparator + bareValueLine)

// credentialKvGuard 掩码区豁免（guardx#190）：命中段左边界是 « ⇒ 键落在
// «…» 掩码区内（外来掩码 / 自身令牌区），掩码自身的 `kind:****` 恰是 kv
// 形态——行尾变体再掩一次会把收尾 » 吞掉（括号不配对，下游配对统计/还原/
// 审计全失真）。只认紧贴键的 «：`« password:`（« 后带空格的法式引号）
// 边界是空格，照常掩——不为保括号开泄漏口。重解析失败按「不是掩码区」
// 处理（照常掩：安全方向）。
func credentialKvGuard(match string) bool {
	sub := credentialKvRe.FindStringSubmatch(match)
	if sub == nil {
		return true
	}
	return sub[1] != "«"
}

// Rules 返回内置规则表的**副本**。
//
// 返回副本而不是共享切片：调用方要能自由改自己的表（追加规则、改顺序），
// 共享切片的话改到一半就污染了全进程的内置规则——而这份表是所有日志出口共用的。
// 规则里的 *regexp.Regexp 是不可变的，共享指针是安全的。
func Rules() []Rule {
	out := make([]Rule, len(builtinRules))
	copy(out, builtinRules)
	return out
}

// Redact 返回打码后的文本（无命中原样返回）。
//
// 等价于 RedactWith(s, nil)：只跑内置规则。
func Redact(s string) string {
	return RedactWith(s, nil)
}

// RedactWith 用内置规则 + 扩展规则脱敏。
//
// **并集顺序契约**（guardx#75：两个消费仓各自用注释钉死的顺序纪律，在此升格
// 为可依赖的契约，不是实现细节）：
//
//   - 顺序固定为「先内置、后扩展」，每组内部按声明顺序。需要「扩展先行」的
//     调用方（形态比内置更精确、要抢在粗规则前保线索）用函数组合实现：
//     先跑自己的规则，再过 RedactWith(s, nil)——此时扩展先见原文，与内置的
//     幂等性由调用方自行保证。
//   - 扩展规则看到的是内置规则处理**之后**的文本：内置打码保结构（scheme、
//     用户名、键名留着），扩展规则仍能锚定这些结构；但别指望拿到原始凭据——
//     内置已命中的部分早成 ****。
//   - 二次打码幂等：内置掩码是固定字面 ****，对已掩文本重复 Redact 不再改动；
//     扩展规则也应满足同款幂等（对 **** 无操作的规则天然满足）。
//   - 定位线索保留：MaskStyleHint 档的线索只作用于捕获组（Group>0），组捕获
//     失败回退全量打码——既不丢「认得出哪条凭据」的能力，也不留凭据尾巴。
//
// 为什么是这个顺序：内置规则的打码**保留结构**（"$1://$2:****@" —— scheme 与
// 用户名留着，只有凭据体被替换），它对同一段文本的定位比扩展规则精确。
// 先跑内置，扩展规则面对的就是「已经打过码」的文本，既不会把内置已处理的凭据
// 再脱一次（幂等），也不会让扩展的粗规则先吃掉内置能精确定位的那部分。
//
// 扩展规则里 Re 为 nil 的会被跳过（不 panic）——扩展表是调用方给的，
// 一条写错的规则不该让整条脱敏链路崩掉。
func RedactWith(s string, extra []Rule) string {
	for _, r := range builtinRules {
		s = applyRule(s, r)
	}
	for _, r := range extra {
		s = applyRule(s, r)
	}
	return s
}

// NewRedactor 返回一个可复用的脱敏函数（内置规则 + 扩展规则）。
//
// 并集顺序与 RedactWith 同一契约（guardx#75）：先内置、后扩展，快照里的顺序
// 就是应用顺序；扩展规则见已掩文本、依赖内置保留的结构锚点，详见 RedactWith。
//
// 规则表在构造时**快照**一次：调用方之后改自己的切片，不影响已构造的脱敏器。
// 返回的函数是并发安全的（只读规则表，不改共享状态）。
//
// 高频路径（日志热路径、每条 tool_call 都过一遍）用这个，别每次重建规则表。
func NewRedactor(extra []Rule) func(string) string {
	snapshot := make([]Rule, 0, len(builtinRules)+len(extra))
	snapshot = append(snapshot, builtinRules...)
	snapshot = append(snapshot, extra...)
	return func(s string) string {
		for _, r := range snapshot {
			s = applyRule(s, r)
		}
		return s
	}
}

// applyRule 按单条规则替换。
func applyRule(s string, r Rule) string {
	if r.Re == nil {
		return s
	}
	if r.Style == MaskStyleHint {
		return r.Re.ReplaceAllStringFunc(s, func(m string) string {
			if r.Guard != nil && !r.Guard(m) {
				return m // 命中守卫豁免：原样保留（guardx#187）
			}
			return hintMatch(r, m)
		})
	}
	if r.Guard != nil {
		return r.Re.ReplaceAllStringFunc(s, func(m string) string {
			if !r.Guard(m) {
				return m // 命中守卫豁免：原样保留（guardx#187）
			}
			// 命中串 m 恰是 r.Re 的一次完整匹配——在 m 内按 Repl 展开即得
			// 该次命中的替换结果（$N 引用经子匹配求值）。
			return r.Re.ReplaceAllString(m, r.Repl)
		})
	}
	return r.Re.ReplaceAllString(s, r.Repl)
}

// hintMatch 对单次匹配做「保定位线索」掩码。
//
// Group>0 时只掩码第 Group 个捕获组，匹配其余部分原样保留——
// 这样「key=凭据」这类规则的线索留在键名上，**不会把凭据的尾巴当成线索留下**。
//
// 组捕获失败（Group 越界、可选组未参与匹配、对子串二次匹配失败）一律回退
// **全量打码**而非整段 hint（guardx#69）：调用方指定 Group 就是在声明「匹配
// 里有上下文」，整段 hint 保留的尾 4 字符正是 Rule.Group 注释自述的
// 「线索=泄露」陷阱——宁可丢线索，不留尾巴。
func hintMatch(r Rule, m string) string {
	if r.Group <= 0 {
		return MaskHintWith(m, r.Keep)
	}
	idx := r.Re.FindStringSubmatchIndex(m)
	if idx == nil || r.Group >= len(idx)/2 {
		return fullMask
	}
	lo, hi := idx[2*r.Group], idx[2*r.Group+1]
	if lo < 0 || hi < 0 {
		// 该组没参与匹配（可选组未命中）→ 全量打码兜底
		return fullMask
	}
	return m[:lo] + MaskHintWith(m[lo:hi], r.Keep) + m[hi:]
}

// longerFirst 秘密替换序：长串优先，同长度按字典序决胜（全序）。
//
// 只按长度排的话，同长度的秘密之间顺序取决于输入：RedactSecrets 取决于实参序，
// Masker 的 origins 来自 map（每次迭代随机）——互相重叠的同长度秘密因此会
// 产出不同掩码结果（同一份状态两次调用结果不一样）。字典序决胜把两处都钉成
// 确定性输出。
func longerFirst(a, b string) int {
	if c := cmp.Compare(len(b), len(a)); c != 0 {
		return c
	}
	return cmp.Compare(a, b)
}

// RedactSecrets 抹除调用方已知的确切秘密（clone URL 内嵌 token、动态签发的临时
// 凭据等）：与模式化 Redact 互补——Redact 靠规则打码未知形态的凭据，本函数抹除
// 已知值。与 Masker 相反，高敏感秘密不做令牌、不回填（Masker 只收低敏感拓扑标识）。
// 长秘密优先替换（防短串是长串前缀时留下尾段泄漏），同长度按字典序决胜，空串忽略。
func RedactSecrets(s string, secrets ...string) string {
	sorted := append([]string(nil), secrets...)
	slices.SortFunc(sorted, longerFirst)
	for _, sec := range sorted {
		if sec == "" {
			continue
		}
		s = strings.ReplaceAll(s, sec, "***")
	}
	return s
}

// RedactValue 递归脱敏任意 JSON 形态值：凭证词键的整值打码（键感知，
// jsonredact.go），其余 map/slice 逐字段下探，字符串过 Redact，其余原样。
// 事件载荷入库前的统一出口——tool_call 参数与 tool_result 文本常含连接串、
// webhook key、Bearer 头。
//
// ⚠️ v0.14.0 起键感知（oagentkit/guardx#44 同源缺陷）：此前只有字符串值过
// 文本规则——而文本规则靠 `password=xxx` 的**键值形态**定位，解码后的值
// "abc123" 早已失去键上下文 ⇒ `{"password": "abc123"}` 原样透传（泄漏）。
// 键感知打码补上这层：键名命中凭证词表（jsonCredentialKeyRe）即整值打码。
//
// ⚠️ guardx#63/#76 起类型化容器同一下探：map[string]string、[]string、
// []map[string]any、struct 导出字段经反射递归——此前类型开关只认 any 解码
// 形态，类型化容器静默漏脱（脱敏器最危险的失效形态）。struct 路径的键名
// 取 json tag 首段（无 tag/`-` 回落字段名，guardx#130）——与 map 形态的键
// 同一判定口径。边界：未导出字段反射不可读（原样，请传导出形态）；
// json.Number 特赦（数字字面量保形）；[]byte 是二进制不是文本（原样）。
// 输出为副本，入参不动。
func RedactValue(v any) any {
	return redactWalk(v, nil, ValueOptions{})
}

// RedactValueOpts 同 RedactValue，接受 ValueOptions（自定义键名判定等）。
func RedactValueOpts(v any, opts ValueOptions) any {
	return redactWalk(v, nil, opts)
}
