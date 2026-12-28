// Package egress 出口围栏：LLM 可控 URL 的字面量层 SSRF 防护——阻断指向
// 本机/私网/保留段的 IP 字面量与 localhost 域，放行普通域名。
//
// 生命周期: Experimental——未过一个 minor 无 breaking 窗口（api-compat.md 晋级条件一），初值如实记为不承诺兼容。
//
// ⚠️ **域名 = 零 DNS 防护**：Check / CheckHost 系列对域名不做解析，私网/
// 云元数据/CGNAT 等 IP 策略可被「解析到内网的域名」全量绕过，也没有任何
// DNS-rebinding 防护。**LLM 可控 URL 的场景请用 CheckResolving /
// CheckHostResolving**（域名解析后逐 IP 过同一套策略，解析失败与命中
// 禁止段都 fail-closed，并返回已检地址供调用方钉住拨号），或叠加
// Policy.NewClient 的拨号层守卫。放行域名是 preflight 快筛的取舍，不是
// 安全结论——把 Check 当「URL 安全检查」用等于零防护。
//
// 对标 ZCode webfetch-egress-guard.ts：
//   - 只做字面量判定，不对域名做 DNS preflight——部分网络 1s 内解析不完会
//     误杀公网目标（解析层防护由消费方按需叠加，如自定义 DialContext 的
//     Control 钩子二次校验解析结果；需要本包出解析判定时用
//     CheckResolving）；
//   - IPv4-mapped IPv6（::ffff:0:0/96）、NAT64 well-known prefix
//     （64:ff9b::/96）与 IPv4-translated（::ffff:0:0:0/96，RFC 2765）先
//     还原内嵌 IPv4 再套同一套 IPv4 策略——这是绕过 IP 围栏的经典逃逸路径；
//   - 显式排除 special-use IPv6 段（ORCHID/discard/benchmark/文档段）——
//     标准库 IsPrivate 等判定不覆盖这些段。
//
// # 放行面与拨号层
//
// 放行面用 Policy（**具名值**）表达：写面校验（Check / CheckHost）与拨号层守卫
// （Policy.NewClient / Policy.MustClient）从**同一个值**派生——两层口径不可能
// 不一致（Options 的双 bool 做不到：语义只能靠调用点口头约定区分，值一传岔
// 就出「校验层放行、拨号层拒」的假红或反过来的安全问题）。
//
// 拨号层判的是**拨号地址的字面量**，用的是与写面同一个判定函数，不做 DNS
// 解析层判定（与本包「只做字面量判定」的既有口径一致）。
//
// # 与 oekit/pkg/urlguard 的分工（选型定位，guardx#118）
//
// 生态里有**两套**出站 SSRF 判定：本包与 oekit/pkg/urlguard。分工：
//
//   - **LLM 可控 URL**（模型决定目标——提示词注入的直接落点）→ 本包：
//     Policy 具名放行面 + CheckResolving（解析后判定 + 已检地址钉住）+
//     Policy.NewClient（拨号层 + 重定向双重守卫）是 urlguard 没有的组合；
//   - **自配 webhook 出站**（管理员配置的固定 URL）→ urlguard：
//     WithExactHosts（精确 authority 钉版）、WithAllowDomains、
//     WithCheckIPFunc/WithCheckHostFunc 自定义策略钩子是本包没有的入口；
//   - 两边共享同一份**禁止段口径**（私网/回环/链路本地/CGNAT/special-use
//     IPv6/exotic IPv4 字面量），等价性由本包的 urlguard_equiv_test.go
//     语料测试钉住——任一侧段表漂移，CI 即红（判定表不双维护的守门）。
//
// 能力对照矩阵见本仓 README「出站防护选型」。子进程/原生工具的流量不在
// 两者射程内——那是 egressproxy（本地代理）的职责。
//
// 用法：
//
//	if err := egress.Check(u); err != nil { …拒绝抓取… }
//
//	// 同一份放行面同时管住写面与拨号层：
//	p := egress.PrivateNoLoopback
//	if err := p.Check(u); err != nil { …拒绝抓取… }
//	c := p.MustClient(base)
package egress

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// BlockedError 围栏命中（结构化：调用方按需呈现原因与目标）。
type BlockedError struct {
	Host   string // 原始 host（URL Hostname 形态）
	Addr   string // 命中判定的地址（载体还原后的字面量；域名为空）
	Reason string // 命中原因（人可读）
}

func (e *BlockedError) Error() string {
	if e.Addr == "" {
		return fmt.Sprintf("egress: %s: %s", e.Reason, e.Host)
	}
	return fmt.Sprintf("egress: %s: %s（host=%s）", e.Reason, e.Addr, e.Host)
}

// Check 校验完整 URL 的 host（解析失败 fail-closed）。
//
// ⚠️ 只校验 http(s)（scheme 白名单见 checkScheme）且**不解析域名**——
// 域名可被解析到内网，LLM 可控 URL 场景请用 CheckResolving。
func Check(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress: URL 解析失败: %w", err)
	}
	return checkURL(u)
}

// CheckWith 校验完整 URL 的 host（放行面语义见 Policy；解析失败 fail-closed）。
//
// ⚠️ 只校验 http(s)（scheme 白名单见 checkScheme）且**不解析域名**——
// 域名可被解析到内网，LLM 可控 URL 场景请用 CheckResolving。
func CheckWith(rawURL string, p Policy) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("egress: URL 解析失败: %w", err)
	}
	return checkURLWith(u, p)
}

// checkURL 已解析 URL 的字面量判定（scheme 白名单 + host 策略）。
//
// 与 CheckRedirect 共用**同一份**判定：写面与重定向面判的是同一件事，各写一遍就会
// 出「首跳拒、重定向放」或反过来的不对称。
func checkURL(u *url.URL) error {
	if err := checkScheme(u); err != nil {
		return err
	}
	return CheckHost(u.Hostname())
}

// checkURLWith 同 checkURL，放行面取 p。
func checkURLWith(u *url.URL, p Policy) error {
	if err := checkScheme(u); err != nil {
		return err
	}
	return CheckHostWith(u.Hostname(), p)
}

// checkScheme scheme 白名单（fail-closed）：egress 的判定面是「LLM 可控的
// fetch 类 URL」，只认 http/https——其余 scheme（file/gopher/ftp/ws…）与
// 空 scheme（相对 URL）一律拒绝。校验面收窄成白名单而不是黑名单，是因为
// 出一个新 scheme 就得重新评估一遍「它的 host 语义是否被 Hostname() 覆盖」，
// 白名单让没评估过的形态默认过不去。
func checkScheme(u *url.URL) error {
	if u.Scheme == "http" || u.Scheme == "https" {
		return nil
	}
	return &BlockedError{
		Host:   u.Host,
		Reason: fmt.Sprintf("scheme %q 不在白名单（仅 http/https）", u.Scheme),
	}
}

// CheckHostWith 校验 host（放行面语义见 Policy；放行位仅作用于私网与
// 回环/未指定两族；链路本地（含云元数据）、组播、CGNAT 与保留段一律拒绝——
// 放行面只该覆盖「目标在内网是合法场景」的那部分）。
func CheckHostWith(host string, p Policy) error {
	return checkHost(host, p)
}

// CheckHost 校验 host（URL hostname 或去端口/括号后的 host 字面量）。
// 空值 fail-closed；非 IP 字面量（域名）放行——见包注释的 preflight 取舍。
//
// ⚠️ 域名不解析＝对「解析到内网的域名」零防护，LLM 可控 URL 场景请用
// CheckHostResolving。
func CheckHost(host string) error {
	return checkHost(host, Policy{})
}

func checkHost(host string, p Policy) error {
	h, ok := normalizeHostForGuard(host)
	if !ok {
		// 非 ASCII host 折叠不掉（guardx#346，对齐 urlguard fail-closed）：
		// 看不懂的名字不猜它会被宽松解析器归一成什么，直接拒。
		return &BlockedError{Host: host, Reason: "非 ASCII host 无法确定性折叠（fail-closed）"}
	}
	if h == "" {
		return fmt.Errorf("egress: 空 host")
	}
	if isLocalhostDomain(h) {
		if p.AllowLoopback {
			return nil // localhost 域即回环的域形态——探测本机自建服务是
			// AllowLoopback 的文档场景（第八轮审计：开关拒掉最典型的
			// http://localhost:port/health 形态自相矛盾）
		}
		return &BlockedError{Host: h, Reason: "localhost 域"}
	}
	addr, err := netip.ParseAddr(stripHostZone(h))
	if err != nil {
		// exotic IPv4 词法守卫（第九轮审计）：0x7f000001 / 127.1 / 0177.0.0.1
		// 不被 netip 解析，但 cgo resolver（inet_aton 语义更宽）会解析为回环
		// ——字面量层防护必须 fail-closed（注意 net.ParseIP 对这些形态同样
		// 返回 nil，兜底方案无效；按段词法判定）
		if looksLikeExoticIPv4(h) {
			return &BlockedError{Host: h, Reason: "exotic IPv4 字面量形态"}
		}
		return nil // 域名：不解析（解析变体见 CheckHostResolving）
	}
	effective, reason := addrPolicy(addr, p)
	if reason != "" {
		return &BlockedError{Host: h, Addr: effective.String(), Reason: reason}
	}
	return nil
}

// addrPolicy 单个地址过 IP 策略，返回载体归一后的地址与命中原因（空即放行）。
// 字面量判定与解析判定共用这一份——两处各排一遍只会漂移出
// 「字面量拒、解析结果放行」的缝。
func addrPolicy(addr netip.Addr, p Policy) (netip.Addr, string) {
	effective := addr
	if addr.Is6() && !addr.Is4In6() {
		if v4, ok := unwrapNAT64(addr); ok {
			effective = v4
		} else if v4, ok := unwrapTranslated(addr); ok {
			// IPv4-translated（::ffff:0:0:0/96，guardx#308）：与 NAT64 对称
			// 还原内嵌 IPv4 走同一套 IPv4 策略——回环/私网/云元数据换这种
			// IPv6 写法不得穿透字面量围栏。
			effective = v4
		}
	}
	if effective.Is4() || effective.Is4In6() {
		effective = effective.Unmap()
		return effective, ipv4Policy(effective, p)
	}
	return effective, ipv6Policy(effective, p)
}

// normalizeHost 小写/去空白/去 IPv6 括号/去**全部**尾点（DNS 大小写不敏感 +
// FQDN 尾点归一）。
//
// 剥全部尾点而不是只剥一个（guardx#346，对齐 oekit/pkg/urlguard pkg#413）：
// `localhost..` / `127.0.0.1..` 这类多尾点名字不是合法域名（DNS 必失败），
// 只剥一个会留下 `localhost.` / `127.0.0.1.` 再判——localhost 域判定与
// netip.ParseAddr 双双落空 ⇒ 同一回环目标加一个尾点即从「拒」翻成「放」。
func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return strings.TrimRight(h, ".")
}

// foldHostForGuard 对 host 做**确定性**折叠（与 oekit/pkg/urlguard 的
// foldHostForGuard 同形，pkg#266/#413；guardx#346 同步）：
//
//   - 域分隔符 U+3002（。）、U+FF0E（．）、U+FF61（｡）→ "."
//   - 全角数字 U+FF10–U+FF19 → 0-9
//   - 全角拉丁字母 U+FF21–U+FF3A / U+FF41–U+FF5A → 小写 ASCII
//   - 全角连字符 U+FF0D → "-"
//
// 其余非 ASCII 码点一律 ok=false——看不懂的名字不允许指向内网判定放行
// （fail-closed），而不是猜它会被宽松解析器归一成什么。纯 ASCII 零开销直返。
func foldHostForGuard(host string) (string, bool) {
	ascii := true
	for i := range len(host) {
		if host[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return host, true
	}
	var b strings.Builder
	b.Grow(len(host))
	for _, r := range host {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		case r == 0x3002 || r == 0xFF0E || r == 0xFF61:
			b.WriteByte('.')
		case r >= 0xFF10 && r <= 0xFF19:
			b.WriteByte(byte('0' + r - 0xFF10))
		case r >= 0xFF21 && r <= 0xFF3A:
			b.WriteByte(byte('a' + r - 0xFF21))
		case r >= 0xFF41 && r <= 0xFF5A:
			b.WriteByte(byte('a' + r - 0xFF41))
		case r == 0xFF0D:
			b.WriteByte('-')
		default:
			return "", false
		}
	}
	return b.String(), true
}

// normalizeHostForGuard 判定口径的完整 host 归一：normalizeHost（小写/去空白/
// 去括号/剥全部尾点）→ 确定性折叠 → 再剥一次尾点；折叠不掉（含无法确定性
// 映射的非 ASCII 码点）返回 ok=false，调用方 fail-closed。
//
// 二次剥尾点是必须的（urlguard checkHostLiteral 同形，pkg#413）：
// `127.0.0.1。` 归一后是 `127.0.0.1.`——全角分隔符折叠成 "." 发生在剥点
// 之后，产物不再剥点就留在 host 里，netip.ParseAddr 落空后只能靠 exotic
// fail-closed 兜住，正确落点是「折叠后判回环」。
func normalizeHostForGuard(host string) (string, bool) {
	folded, ok := foldHostForGuard(normalizeHost(host))
	if !ok {
		return "", false
	}
	return strings.TrimRight(folded, "."), true
}

// stripHostZone 剥掉 host 的 zone 残段（`%eth0` / `%lo`，取 `%` 前地址部分）。
//
// netip.ParseAddr 只对 IPv6 接受 zone（`[::1%25lo]` 的 hostname 是 `::1%lo`），
// 对带 zone 的 IPv4（`127.0.0.1%eth0`，URL 形态 `127.0.0.1%25eth0`）直接
// 报错 ⇒ 落进 looksLikeExoticIPv4 的「含非数字段」分支判成域名放行
// （guardx#346，对齐 pkg/urlguard stripIPv6Zone）。zone 只决定走哪块网卡，
// 不改变「连的是哪个地址」——按 `%` 截断后取地址部分交给 IP 判定。
func stripHostZone(host string) string {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		return host[:i]
	}
	return host
}

// isLocalhostDomain localhost 域判定（本体与任意子域）——字面量判定与
// 解析判定共用同一份口径。
func isLocalhostDomain(h string) bool {
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// unwrapNAT64 还原 NAT64/DNS64 well-known prefix（64:ff9b::/96）内嵌的 IPv4；
// 非 NAT64 形态返回 false（64:ff9b:1::/48 等 special-use 段走 IPv6 策略）。
func unwrapNAT64(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	if b[0] != 0x00 || b[1] != 0x64 || b[2] != 0xff || b[3] != 0x9b {
		return netip.Addr{}, false
	}
	for _, x := range b[4:12] {
		if x != 0 {
			return netip.Addr{}, false
		}
	}
	var v4 [4]byte
	copy(v4[:], b[12:16])
	return netip.AddrFrom4(v4), true
}

// unwrapTranslated 还原 IPv4-translated 形态（::ffff:0:0:0/96，RFC 2765 SIIT）
// 内嵌的 IPv4（guardx#308）：字节 0-7 全零、字节 8-9 为 ff ff、字节 10-11 全零
// 时取字节 12-15 还原。netip.Addr.Is4In6 只认 mapped 块（::ffff:0:0/96，字节
// 10-11 为 ff ff），本段既不满足 Is4In6 也不满足 NAT64 前缀，此前落入
// ipv6Policy 被整族放行。非 translated 形态返回 false。
func unwrapTranslated(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	for _, x := range b[:8] {
		if x != 0 {
			return netip.Addr{}, false
		}
	}
	if b[8] != 0xff || b[9] != 0xff || b[10] != 0 || b[11] != 0 {
		return netip.Addr{}, false
	}
	var v4 [4]byte
	copy(v4[:], b[12:16])
	return netip.AddrFrom4(v4), true
}

// ipv4ExplicitBlocks 标准库判定之外显式列出的非公网 IPv4 段
// （对标 ipaddr.js range()!=="unicast" 的补集 + benchmark 段）。
//
// 前提：netip 谓词里没有任何一个等价于某整段。前缀判定只覆盖 IsLoopback
// （127/8）、IsPrivate（RFC1918）、IsLinkLocalUnicast（169.254/16）、
// IsMulticast（224/4）四个「恰好等于整段」的情形；IsUnspecified 只匹配全零
// 这一个地址，**不是 0.0.0.0/8 的判定**——整段必须在此表显式列出，否则
// 0.1.2.3 一类目标会静默放行。改这张表时按整段逐条对，不要只依赖谓词。
var ipv4ExplicitBlocks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"（RFC 1122；含 0.0.0.0）
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT 共享地址空间
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF 协议赋值
	netip.MustParsePrefix("192.0.2.0/24"),    // 文档段 TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmark（对标 ZCode 显式排除）
	netip.MustParsePrefix("198.51.100.0/24"), // 文档段 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // 文档段 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // 保留（含 255.255.255.255 受限广播）
}

func ipv4Policy(a netip.Addr, p Policy) string {
	switch {
	case a.IsLoopback():
		if p.AllowLoopback {
			return ""
		}
		return "回环地址"
	case a.IsPrivate():
		if p.AllowPrivate {
			return ""
		}
		return "私网地址"
	case a.IsLinkLocalUnicast():
		return "链路本地地址"
	case a.IsMulticast():
		return "组播地址"
	case a.IsUnspecified():
		// 仅 0.0.0.0/:: 这两个字面量（"未指定"）；0.0.0.0/8 余下整段走
		// ipv4ExplicitBlocks，不受 AllowLoopback 影响。
		if p.AllowLoopback {
			return ""
		}
		return "未指定地址"
	}
	for _, p := range ipv4ExplicitBlocks {
		if p.Contains(a) {
			return "保留段 " + p.String()
		}
	}
	return ""
}

// ipv6SpecialUse 标准库判定之外的 special-use IPv6 段（对标 ZCode
// SPECIAL_USE_IPV6_NETWORKS + ipaddr.js 文档/6to4/Teredo 段）。
//
// 与 oekit/pkg/urlguard 的缺省阻断表保持同一口径（guardx#118，等价性由
// urlguard_equiv_test.go 的语料测试钉住）：::/96（IPv4-compatible，RFC 4291
// 已废弃——::127.0.0.1 即回环的 IPv6 写法，属 4in6 同族的经典逃逸路径）与
// fec0::/10（site-local，RFC 3879 已废弃但企业网历史在用）由 urlguard 语料
// 比对发现本表缺段后补齐。
//
// 3fff::/20（RFC 9637 文档段）、5f00::/16（RFC 9602 SRv6 SID）、
// 100:0:0:1::/64（RFC 9780 dummy prefix）是 oekit/pkg#297 给 urlguard 新增的
// 三段（guardx#331）：本表此前缺项，静态语料也看不到「一侧加段」。现由
// urlguard_equiv_test.go 的 TestURLGuardBlockedCIDRSpecsDerivedEquivalence
// 从 urlguard.BlockedCIDRSpecs() 逐段取样校验——urlguard 再增段时 CI 即红。
var ipv6SpecialUse = []netip.Prefix{
	netip.MustParsePrefix("::/96"),           // IPv4-compatible（::127.0.0.1 即回环的 IPv6 写法；RFC 4291 已废弃）
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated（RFC 2765；guardx#308，正常路径已在 unwrapTranslated 还原）
	netip.MustParsePrefix("fec0::/10"),       // site-local（RFC 3879 已废弃，企业网历史在用）
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 本地 use（不还原）
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001:2::/48"),     // benchmark
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID（废弃）
	netip.MustParsePrefix("2001:20::/28"),    // ORCHID2
	netip.MustParsePrefix("2001:db8::/32"),   // 文档段
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("2001:0::/32"),     // Teredo
	netip.MustParsePrefix("3fff::/20"),       // 文档段（RFC 9637；pkg#297，guardx#331）
	netip.MustParsePrefix("5f00::/16"),       // SRv6 SID（RFC 9602；pkg#297，guardx#331）
	netip.MustParsePrefix("100:0:0:1::/64"),  // dummy prefix（RFC 9780；pkg#297，guardx#331）
}

func ipv6Policy(a netip.Addr, p Policy) string {
	switch {
	case a.IsLoopback():
		if p.AllowLoopback {
			return ""
		}
		return "回环地址"
	case a.IsPrivate():
		if p.AllowPrivate {
			return ""
		}
		return "唯一本地地址"
	case a.IsLinkLocalUnicast():
		return "链路本地地址"
	case a.IsMulticast():
		return "组播地址"
	case a.IsUnspecified():
		if p.AllowLoopback {
			return ""
		}
		return "未指定地址"
	}
	for _, p := range ipv6SpecialUse {
		if p.Contains(a) {
			return "special-use 段 " + p.String()
		}
	}
	return ""
}

// looksLikeExoticIPv4 host 按点分段后，任一段为纯数字（含八进制形态 0177、
// 短形态 127.1）或 0x 前缀 hex，且整体未被 netip 解析为合法 IPv4——判定为
// exotic IPv4 字面量（拒绝）。存在任何非数字非 hex 段（beef.ca、123.com 的
// 字母段）则为域名形态，放行。
func looksLikeExoticIPv4(h string) bool {
	segs := strings.Split(h, ".")
	// 空段先于段数上限判定（guardx#346，对齐 pkg/urlguard pkg#413）：
	// `127..0.0.1`、`.8.8.8.8`、`127.0.0.1.` 这类含空段的名字既不是合法域名
	// （DNS 必失败）也不是合法 IP——按词法候选 fail-closed 拒绝，不因段数
	// 超限/早退漏进「普通域名」放行分支。
	for _, seg := range segs {
		if seg == "" {
			return true
		}
	}
	if len(segs) > 4 {
		return false
	}
	for _, seg := range segs {
		allDigits := true
		for i := range len(seg) {
			if seg[i] < '0' || seg[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			continue
		}
		if len(seg) > 2 && (seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X')) {
			continue // 0x hex 段
		}
		return false // 含字母段：域名形态
	}
	return true
}
