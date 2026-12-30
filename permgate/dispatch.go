// 派发器解包：shell 复合命令拆段 + 派发器（eval / shell -c / 前缀派发链）解包。
//
// # 为什么单源落在这里（guardx#241）
//
// 这段词法语义此前有两份实现：guardx/permgate 自持一套正则实现，
// tools/bashguard 自持一套词素实现——两份漂成了两个覆盖面：
// permgate 侧不认前缀派发链（env / sudo / nohup / setsid）与「选项间夹裸
// operand」（bash --rcfile x -c 'cmd'），bashguard 侧都认。
//
// 后果是同一条 `sudo bash -c 'rm -rf /'`：内层 rm 段在 permgate 的段面
// 不可见 ⇒ deny 规则 `rm -rf:*` 落空，而 allow 规则 `sudo:*` 按整段前缀
// 命中放行——**漂的那份决定了门禁拦什么**。
//
// 「单源在 tools/bashguard」不可能成立：tools 反向依赖 guardx（tier 2 →
// tier 0），guardx 不得 import tools ⇒ 单源必须落在本仓。
// 本文件即该单源：permgate 的段面与 tools/bashguard 的段面共用它，
// 两处判定面对同一批命令给出同一批段。
//
// # 词法边界
//
// 本文件是**词法面**单源，不做完整 shell 解析——命令替换 $(…)、未引号
// heredoc 体、$'…' 等 AST 形态归 tools/bashguard 的 Analyze 判定面（其
// 只读/不可逆两档对派发器载荷另有内核兜底）。引号成组的 token 不会被误认
// 派发器头；解不开的形态一律原样保留（保守侧：宁可少解，不得错解——
// 错解会把无关命令并进段面）。

package permgate

import (
	"strconv"
	"strings"
)

// MaxDispatchDepth 派发器递归解包深度上限：防 `eval eval eval …`
// 病态嵌套的递归失控。**3 层**沿用既有上限（远超真实命令形态）。
// 到限后剩余段保持原样返回、不再下钻：deny/ask 侧整段命中语义不依赖解包，
// allow 侧恒失配兜底——两个方向都停在保守侧。
const MaxDispatchDepth = 3

// UnwrapDispatch 统一派发器解包：把命令按 shell 复合操作符拆段，
// 并对每段递归解包派发器，返回**全部段**——原段原样保留，派发器脚本体剥对称
// 引号后作为独立段并入。
//
// # 覆盖形态
//
//   - eval 派发器：`eval 'cmd …'`——eval 的操作数整体是运行期真实执行的命令
//     行（POSIX 把全部参数空格拼接后求值）；
//   - shell 派发器：`[path/]sh|bash|zsh|dash|ksh` + 选项簇 + 含 c 的选项
//     （`-c`/`-lc`/`-ec` 等）——**选项间夹裸 operand 不卡壳**
//     （`bash --rcfile x -c 'cmd'` 的 rcfile 路径是 bash 的 operand，
//     选项簇照常扫到含 c 的旗标、其后 token 即脚本体）；
//   - 前缀派发器链：`env` / `sudo` / `nohup` / `setsid`
//     （env FOO=1 bash -c …、sudo -u nobody bash -c …）——前缀自身不执行内核、
//     只修饰执行环境，剥到内核派发器再解；
//   - 前导环境赋值：`FOO=1 bash -c 'cmd'`；
//   - 延迟派发器：`eval` / `trap '<body>' SIGNAL` / `alias NAME='<body>'` 的
//     命令体按脚本体并入段面（guardx#344）。
//
// # 返回形态与消费纪律
//
// 复合操作符（`;` `&`（含 && 的两个 & 各自触发）`|` `||` 换行）拆段：引号内
// （'…' / "…"，反斜杠转义）不拆、引号外未转义 \x 按字面保留。段集消费的两个
// 方向都取保守侧：deny/ask「任一段命中即拦/即问」（多段只多拦）；allow「每段
// 命中才放行」（多段只更严）。解包只可能**多并段**（原段恒保留），两个方向
// 都不会因解包放松。
//
// # 深度上限
//
// 递归解包上限 MaxDispatchDepth=3：`eval eval eval eval 'x'` 在第 3 层解包后
// 剩余段保持原样（返回值含各层原段与解包层，最内层不再下钻）。
//
// # 词法边界
//
// 本函数是**词法面**单源，不做完整 shell 解析——命令替换 $(…)、未引号 heredoc
// 体、$'…' 等 AST 形态归 tools/bashguard 的 Analyze 判定面。引号成组的 token
// 不会被误认派发器头；解不开的形态一律原样保留（与既有「拆不动保持原样」
// 同款边界）。
//
// here-string（`bash <<< 'cmd'`）的脚本体与管道前段整体引号包裹的文本
// （`echo 'cmd' | sh`）按 `-c` 同类解包为独立段（guardx#341）；脚本体来自
// stdin 重定向、管道或脚本文件（`bash < f`、`sh f`、`. f`、`source f`、
// `curl … | bash`）的裸 shell 段在词法层不可判定——deny/ask 侧按不可核对面
// 处理（见 faceMatch 的 unverifiable 标记），真 AST 形态归 tools/bashguard 的
// Analyze。
func UnwrapDispatch(cmd string) []string {
	return unwrapDispatchDepth(cmd, 0)
}

// unwrapDispatchDepth 拆段 + 逐段解包（depth 计解包层数：0=顶层，达到
// MaxDispatchDepth 后不再下钻）。
func unwrapDispatchDepth(cmd string, depth int) []string {
	parts := splitDispatchParts(cmd)
	out := make([]string, 0, len(parts)+2)
	prevSeg := ""
	for _, p := range parts {
		out = append(out, p.seg)
		if depth < MaxDispatchDepth {
			// 管道喂入（guardx#341）：echo '<脚本>' | sh —— 前一段里整体被引号
			// 包裹的文本按脚本体解包（递归拆段/解包，与 bash -c 同口径）；裸
			// shell 段本身由 deny/ask 侧的不可核对守门兜住（isUnverifiableBareShell）。
			if p.pipeIn && isBareShellCall(p.seg) {
				if script, ok := pipelineQuotedScript(prevSeg); ok {
					out = append(out, unwrapDispatchDepth(script, depth+1)...)
				}
			}
			// 管道右段的解释器族裸调用（guardx#390）：cat x | python3——脚本体
			// 来自管道 stdin，在段面不可见；追加等价的「python3 -」段（多并段
			// 只收紧不放松），由 deny/ask 侧的 isInterpreterStdinScript 兜住。
			if p.pipeIn && isInterpreterPipeStdin(p.seg) {
				out = append(out, p.seg+" -")
			}
			if inner, ok := unwrapDispatchOne(p.seg, depth); ok {
				out = append(out, unwrapDispatchDepth(inner, depth+1)...)
			}
		}
		prevSeg = p.seg
	}
	return out
}

// dispatchPart 拆段产物：段文本 + 该段是否由单管道 `|`（含 `|&`）喂入 stdin。
type dispatchPart struct {
	seg    string
	pipeIn bool
}

// splitDispatchParts 复合操作符拆段（词法）+ 管道上下文：`;` `&` `&&` `||`
// 与换行分隔命令；单 `|` / `|&` 是管道（下一段的 pipeIn=true）。单/双引号内
// 不拆（双引号内反斜杠转义下一字符）；引号外 \x 转义不拆段。段首尾空白剥除、
// 空段丢弃；无操作符时返回单段。
func splitDispatchParts(cmd string) []dispatchPart {
	var (
		parts       []dispatchPart
		cur         strings.Builder
		inSingle    bool
		inDouble    bool
		pendingPipe bool
	)
	flush := func() {
		if t := strings.TrimSpace(cur.String()); t != "" {
			parts = append(parts, dispatchPart{seg: t, pipeIn: pendingPipe})
		}
		cur.Reset()
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
		case inDouble:
			if c == '\\' && i+1 < len(cmd) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(cmd[i])
			} else {
				if c == '"' {
					inDouble = false
				}
				cur.WriteByte(c)
			}
		default:
			switch c {
			case '\\':
				cur.WriteByte(c)
				if i+1 < len(cmd) {
					i++
					cur.WriteByte(cmd[i])
				}
			case '\'':
				inSingle = true
				cur.WriteByte(c)
			case '"':
				inDouble = true
				cur.WriteByte(c)
			case ';', '\n':
				flush()
				pendingPipe = false
			case '|', '&':
				flush()
				switch {
				case c == '|' && i+1 < len(cmd) && cmd[i+1] == '|': // ||
					pendingPipe = false
					i++
				case c == '|' && i+1 < len(cmd) && cmd[i+1] == '&': // |&
					pendingPipe = true
					i++
				case c == '&' && i+1 < len(cmd) && cmd[i+1] == '&': // &&
					pendingPipe = false
					i++
				case c == '|':
					pendingPipe = true
				default: // 单 &
					pendingPipe = false
				}
			default:
				cur.WriteByte(c)
			}
		}
	}
	flush()
	return parts
}

// segTok 段内词元的原文区间：含引号定界符——脚本体提取需要原文保真（剥的
// 只是对称引号，段内引号结构不得被词法化抹掉）。
type segTok struct{ start, end int }

// lexSegTokens 按空白切词元：引号成组（含定界符）、反斜杠转义不破词。
func lexSegTokens(s string) []segTok {
	var toks []segTok
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			switch s[i] {
			case '\\':
				i++ // 转义下一字符（词尾悬挂 \ 留给解析失败路径）
				if i < len(s) {
					i++
				}
			case '\'':
				i++
				for i < len(s) && s[i] != '\'' {
					i++
				}
				if i < len(s) {
					i++ // 收引号
				}
			case '"':
				i = scanDoubleQuoted(s, i+1)
			case '$':
				// ANSI-C 引号 $'…'（内部 \' 不结束引号）与翻译引号 $"…"（同双引号）：
				// 引号成组，词法层不得把引号内的空白/操作符当界外（guardx#371）。
				if i+1 < len(s) && s[i+1] == '\'' {
					i += 2
					for i < len(s) && s[i] != '\'' {
						if s[i] == '\\' && i+1 < len(s) {
							i += 2
							continue
						}
						i++
					}
					if i < len(s) {
						i++
					}
				} else if i+1 < len(s) && s[i+1] == '"' {
					i = scanDoubleQuoted(s, i+2)
				} else {
					i++
				}
			default:
				i++
			}
		}
		toks = append(toks, segTok{start, i})
	}
	return toks
}

// dispatchPrefixes 前缀派发器档案：自身不执行内核、只修饰/转发执行环境，
// 剥壳只为**定位内核位置**——与只读表的 Wrapper 剥壳（stripWrapper，判定
// 语义）无关。values 是吃一个独立参数的旗（内联 `--flag=v` 形态天然自包含）；
// 未登记旗的值归属不猜：略过旗 token 继续扫。
//
// 内核不是派发器（普通命令）时，只要前缀链/前导赋值确实被剥过，就把
// 「内核 token 起到段尾」追加为内层段（#318）——此前只在「内核又是派发器」
// 时产出内层段，`sudo rm -rf /`、`env rm -rf /`、`FOO=1 rm -rf /` 对 deny 前缀
// 规则整体失配（漏放方向；deny 规则 `rm -rf:*` 看不到 rm 段）。
//
// 清单天然收不齐（#320）：透传前缀（timeout/nice/…）与多调用二进制
// （busybox/docker exec/kubectl exec）按各自参数档案登记；未登记的形态仍走
// 「解不开原样保留」，缺失方向由审计 issue 持续补齐。
var dispatchPrefixes = map[string]prefixProfile{
	// env [-i] [-0] [-u NAME] [-S CMD] [-C DIR] [KEY=VAL…] CMD
	// 长形态值旗同样必须登记（guardx#286）：未登记旗的值会被误当内核候选，
	// 派发器解包失败 ⇒ 内层脚本对 deny 规则不可见。
	"env": {bools: setOf("-i", "-0"),
		values: setOf("-u", "-S", "--split-string", "--unset", "-C", "--chdir"),
		splits: setOf("-S", "--split-string")},
	// sudo [-n -E -b -H -K -k -l -v -P -S -A -i -s] [-u USER] [-g GROUP]
	// [-p PROMPT] [-C fd] … CMD —— 短旗与长形态值旗成对登记（#286）。
	"sudo": {bools: setOf("-n", "-E", "-b", "-H", "-K", "-k", "-l", "-v", "-P", "-S", "-A", "-i", "-s"),
		values: setOf("-C", "-D", "-g", "-p", "-r", "-R", "-t", "-T", "-U", "-u", "-h",
			"--close-from", "--chdir", "--group", "--prompt", "--role", "--chroot", "--type",
			"--command-timeout", "--other-user", "--user", "--host", "--target", "--timeout")},
	// nohup [--append] CMD
	"nohup": {bools: setOf("--append")},
	// setsid [-c -e -f -s -w] CMD
	"setsid": {bools: setOf("-c", "-e", "-f", "-s", "-w", "--ctty", "--exec", "--fork", "--session", "--wait")},
	// busybox APPLET …（多调用二进制，guardx#320）：applet 即内核候选；
	// busybox sh -c … 走 shell 派发，busybox rm … 走普通内核段（#318）。
	"busybox": {},
	// timeout [OPTION] DURATION COMMAND …：DURATION 是位置操作数。
	"timeout": {bools: setOf("--preserve-status", "--foreground", "-v", "--verbose"),
		values: setOf("-k", "--kill-after", "-s", "--signal"), operands: 1},
	// nice [OPTION] [COMMAND …]：无位置操作数。
	"nice": {values: setOf("-n", "--adjustment")},
	// stdbuf OPTION… COMMAND（-oL 这类内联簇按未登记旗略过，其后即内核）。
	"stdbuf": {values: setOf("-i", "-o", "-e", "--input", "--output", "--error")},
	// flock [OPTION] FILE COMMAND …：FILE 是位置操作数；-c/--command 的值即命令串。
	"flock": {bools: setOf("-s", "--shared", "-x", "--exclusive", "-n", "--nb", "-u", "--unlock", "-o", "--close", "--verbose"),
		values: setOf("-w", "--wait", "-E", "--conflict-exit-code"), cmds: setOf("-c", "--command"), operands: 1},
	// taskset [OPTION] MASK COMMAND：-c CPU_LIST 列出 CPU（此时无 MASK 操作数）；
	// -p 只改既有进程亲和性、不执行内核（lookup）。
	"taskset": {bools: setOf("-a", "--all-tasks"), values: setOf("-c", "--cpu-list"),
		lookup: setOf("-p", "--pid")},
	// ionice [OPTION] COMMAND …
	"ionice": {bools: setOf("-t", "--ignore"), values: setOf("-c", "--class", "-n", "--classdata")},
	// time [-p] [-o FILE] COMMAND …（含 /usr/bin/time：dispatchName 取 basename）。
	"time": {bools: setOf("-p", "-v", "--verbose", "-a", "--append"), values: setOf("-o", "--output", "-f", "--format")},
	// chroot [OPTION] NEWROOT COMMAND …：NEWROOT 是位置操作数。
	"chroot": {values: setOf("--userspec", "--groups"), operands: 1},
	// unshare [OPTION] [PROGRAM …]：布尔旗覆盖常见命名空间开关（未登记旗按单 token 略过）。
	"unshare": {bools: setOf("-m", "--mount", "-u", "--uts", "-i", "--ipc", "-n", "--net", "-p", "--pid",
		"-U", "--user", "-C", "--cgroup", "-T", "--time", "-f", "--fork", "-r", "--map-root-user",
		"--mount-proc"), values: setOf("-S", "--setgroups", "--map-user", "--map-group", "--map-users", "--map-groups", "--propagation")},
	// watch [OPTION] COMMAND …
	"watch": {bools: setOf("-d", "--differences", "-t", "--no-title", "-x", "--exec", "-e", "--errexit",
		"-c", "--color", "-p", "--precise", "-g", "--chgexit"), values: setOf("-n", "--interval")},
	// script [OPTION] [FILE]：-c/--command 的值即待执行脚本（cmds）；-qec 这类
	// 选项簇按未登记旗略过，其后引号包裹的脚本 token 由「引号整 token 脱壳」接手。
	"script": {bools: setOf("-a", "--append", "-e", "--return", "-f", "--flush", "-q", "--quiet"),
		cmds: setOf("-c", "--command"), values: setOf("-o", "--output", "--logging-format", "-I", "-O", "-B", "-T", "-m")},
	// su [OPTION] [-] [USER [ARG…]]：-c 的值即待执行命令（cmds）；USER 是位置操作数。
	"su": {bools: setOf("-", "-l", "--login", "-m", "-p", "--preserve-environment", "-f", "--fast"),
		values: setOf("-s", "--shell", "-g", "--group", "-G", "--supp-group", "-w", "--whitelist-environment"),
		cmds:   setOf("-c", "--command", "--session-command"), operands: 1},
	// doas [-LnsSv] [-C config] [-u user] COMMAND …
	"doas": {bools: setOf("-L", "-n", "-s", "-S", "-v"), values: setOf("-C", "-u")},
	// ssh [OPTION] DESTINATION [COMMAND …]：destination 是位置操作数。
	"ssh": {bools: setOf("-4", "-6", "-A", "-a", "-C", "-f", "-G", "-g", "-K", "-k", "-N", "-n", "-q",
		"-s", "-T", "-t", "-V", "-v", "-x", "-X", "-Y", "-y"),
		values: setOf("-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m",
			"-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"), operands: 1},
	// parallel [OPTION] COMMAND …：-j/--jobs 等值旗常见，--bar 是布尔旗。
	"parallel": {bools: setOf("--bar"), values: setOf("-j", "--jobs", "--load", "-S", "--sshlogin", "--joblog")},
	// setarch [OPTION] [ARCH] COMMAND …（guardx#342）：ARCH 是可选的架构位置
	// 操作数（util-linux 按已知架构名判定首参数是 ARCH 还是 COMMAND；
	// `setarch linux64 rm -rf /` 与 `setarch -R rm -rf /` 都要定位到 rm）。
	// archOperands 是已知架构名白名单，命中且其后还有 token 才按操作数跳过。
	"setarch": {bools: setOf("-R", "--addr-no-randomize", "-L", "--addr-compat-layout", "-B", "--32bit", "-F", "--fq"),
		archOperands: setOf("linux32", "linux64", "i386", "i486", "i586", "i686", "x86_64", "amd64", "ia64", "alpha",
			"arm", "armv7l", "armv8l", "arm64", "aarch64", "ppc", "ppc64", "ppc64le", "powerpc", "s390", "s390x",
			"sparc", "sparc64", "mips", "mips64", "riscv32", "riscv64", "loongarch32", "loongarch64",
			"parisc", "parisc64", "sh", "sh4", "hppa", "m68k", "xtensa", "cris")},
	// exec [-cl] [-a name] COMMAND …（shell 内建前缀，guardx#321）。
	"exec": {bools: setOf("-c", "-l"), values: setOf("-a")},
	// command [-p] COMMAND …：-v/-V 只查询、不执行（lookup，不解包）。
	"command": {bools: setOf("-p"), lookup: setOf("-v", "-V")},
	// —— 第二批透传前缀（guardx#342）：跟踪/剖析、提权、沙箱/命名空间、容器/服务。
	// strace [OPTIONS] COMMAND [ARG…]：跟踪器透传执行内核。
	"strace": {bools: setOf("-f", "-ff", "-q", "--quiet", "--follow-forks", "-y", "-yy", "-v", "-c", "-C", "-i", "-k", "-t", "-tt", "-ttt", "-r", "-T", "-x", "-xx", "-z", "-Z"),
		values: setOf("-e", "--trace", "-o", "--output", "-s", "--string-limit", "-u", "--user", "-p", "--attach", "-E", "--env", "-P", "--trace-path", "--status", "--columns")},
	// ltrace [OPTIONS] COMMAND [ARG…]
	"ltrace": {bools: setOf("-f", "--follow", "-S", "-r", "-t", "-tt", "-i", "-T", "--indent"),
		values: setOf("-e", "--expr", "-o", "--output", "-s", "--max-string", "-u", "--user", "-p", "--pid", "-a", "--align", "-l", "--library", "-n", "--handlers", "-D", "--debug", "-F", "--config")},
	// valgrind [valgrind-options] PROGRAM [ARG…]：选项多为 --k=v 单 token，未登记旗按单 token 略过。
	"valgrind": {bools: setOf("-q", "--quiet", "-v", "--verbose")},
	// perf [OPTIONS] SUBCOMMAND [OPTIONS] COMMAND…：首个位置操作数是子命令（stat/record/…）。
	"perf": {operands: 1, bools: setOf("-a", "--all-cpus", "-v", "--verbose", "-i", "--no-inherit", "-q", "--quiet", "--stdio", "--no-buffering"),
		values: setOf("-e", "--event", "-C", "--cpu", "-F", "--freq", "-c", "--count", "-p", "--pid", "-t", "--tid", "-o", "--output", "--control", "--filter", "--sort")},
	// pkexec [OPTIONS] PROGRAM [ARG…]（polkit 提权执行）
	"pkexec": {bools: setOf("--disable-internal-agent", "--keep-cwd", "--version"),
		values: setOf("--user", "-u")},
	// run0 [OPTIONS] COMMAND [ARG…]（systemd 提权执行）
	"run0": {bools: setOf("-i", "--interactive", "--pty", "--background", "--no-ask-password", "--no-pager", "-q", "--quiet", "--collect", "--wait", "-t"),
		values: setOf("-u", "--user", "-M", "--machine", "-D", "--directory", "--chdir", "--nice", "-E", "--setenv", "-p", "--property", "--service-type", "--description", "--unit", "--slice", "--group", "-g", "--uid")},
	// setpriv [OPTIONS] PROGRAM [ARG…]（--reuid=0 这类内联旗按未登记旗单 token 略过）
	"setpriv": {bools: setOf("--clear-groups", "--no-new-privs", "--reset-env", "--dump", "-d", "--nnp", "--keep-groups"),
		values: setOf("--reuid", "--regid", "--ruid", "--rgid", "--euid", "--egid", "--groups", "--inh-caps", "--ambient-caps", "--bounding-set", "--securebits", "--selinux-label", "--apparmor-profile", "--landlock-access", "--ptracer-pid", "--pdeathsig")},
	// firejail [OPTIONS] PROGRAM [ARG…]：选项多为 --k=v 单 token，未登记旗按单 token 略过。
	"firejail": {},
	// bwrap [OPTIONS] COMMAND…：--bind/--ro-bind/--dev-bind 与 --symlink/--setenv 吃两个值参数（pairs）。
	"bwrap": {bools: setOf("--unshare-all", "--share-net", "--unshare-pid", "--unshare-net", "--unshare-uts", "--unshare-ipc",
		"--unshare-user", "--unshare-user-try", "--unshare-cgroup", "--unshare-cgroup-try", "--die-with-parent", "--new-session",
		"--as-pid-1", "--clearenv", "--disable-userns", "--assert-userns-disabled"),
		pairs: setOf("--bind", "--ro-bind", "--dev-bind", "--ro-bind-try", "--dev-bind-try", "--bind-try", "--symlink", "--setenv"),
		values: setOf("--tmpfs", "--proc", "--dev", "--mqueue", "--dir", "--chdir", "--uid", "--gid", "--hostname", "--seccomp",
			"--add-seccomp-fd", "--file", "--bind-data", "--ro-bind-data", "--exec-label", "--file-label", "--lock-file", "--sync-fd",
			"--userns", "--userns2", "--pidns", "--cap-add", "--cap-drop")},
	// nsenter [options] [program [arguments]]：-t/--target 吃目标 pid，其余命名空间开关是布尔旗。
	"nsenter": {bools: setOf("-m", "--mount", "-u", "--uts", "-i", "--ipc", "-n", "--net", "-p", "--pid", "-U", "--user", "-C", "--cgroup", "-T", "--time",
		"-r", "--root", "-w", "--wd", "--preserve-credentials", "-F", "--no-fork", "-f", "--fork"),
		values: setOf("-t", "--target", "-S", "--setuid", "-G", "--setgid")},
	// systemd-run [OPTIONS...] COMMAND [ARGS...]
	"systemd-run": {bools: setOf("--user", "--system", "--scope", "--service", "--wait", "--pty", "-t", "--pipe", "-P", "--same-dir", "-d", "--collect",
		"--no-block", "--no-ask-password", "--quiet", "-q", "--remain-after-exit", "--send-sighup", "--background", "--no-pager", "--expand-environment"),
		values: setOf("-u", "--unit", "-p", "--property", "--service-type", "--description", "--slice", "-E", "--setenv", "--uid", "--gid",
			"-H", "--host", "-M", "--machine", "--working-directory", "--nice", "--on-active", "--on-boot", "--on-startup",
			"--on-unit-active", "--on-unit-inactive", "--timer-property")},
	// podman 全局选项 → 子命令 exec（容器内执行）；未登记子命令不解包。
	"podman": {bools: setOf("--debug", "--syslog", "--remote", "-r"),
		values: setOf("--url", "--root", "--runroot", "--storage-driver", "--storage-opt", "--runtime", "--conmon", "--cgroup-manager",
			"--events-backend", "--tmpdir", "--log-level", "-l", "--hooks-dir", "--identity", "--module"),
		sub: map[string]prefixProfile{"exec": {operands: 1,
			bools:  setOf("-i", "--interactive", "-t", "--tty", "-d", "--detach", "--privileged", "-P", "--publish-all"),
			values: setOf("-e", "--env", "-u", "--user", "-w", "--workdir", "--name", "--env-file", "--network", "--entrypoint", "-v", "--volume", "--mount", "--platform", "--detach-keys")}}},
	// nerdctl 全局选项 → 子命令 exec
	"nerdctl": {bools: setOf("--debug"),
		values: setOf("-a", "--address", "-n", "--namespace", "--snapshotter", "--data-root", "--hosts-dir", "--cni-path", "--cni-netconfpath", "--cgroup-manager", "--log-level", "-l"),
		sub: map[string]prefixProfile{"exec": {operands: 1,
			bools:  setOf("-i", "--interactive", "-t", "--tty", "-d", "--detach", "--privileged", "-P", "--publish-all"),
			values: setOf("-e", "--env", "-u", "--user", "-w", "--workdir", "--name", "--env-file", "--network", "--entrypoint", "-v", "--volume", "--mount", "--platform", "--detach-keys")}}},
	// ctr [global options] tasks exec [flags] CONTAINER [COMMAND]：两级子命令（tasks → exec）。
	"ctr": {bools: setOf("--debug"),
		values: setOf("-a", "--address", "--connect-timeout", "-n", "--namespace", "--timeout"),
		sub: map[string]prefixProfile{"tasks": {sub: map[string]prefixProfile{"exec": {operands: 1,
			bools:  setOf("-t", "--tty"),
			values: setOf("--exec-id", "--fifo-dir", "--cgroup", "--user", "-r", "--rootfs", "--pid-file", "--env", "-e")}}}}},
	// crictl [global options] exec [options] CONTAINER COMMAND
	"crictl": {bools: setOf("-D", "--debug", "-v", "--version"),
		values: setOf("-r", "--runtime-endpoint", "-i", "--image-endpoint", "-t", "--timeout", "-c", "--config"),
		sub: map[string]prefixProfile{"exec": {operands: 1,
			bools:  setOf("-i", "--stdin", "-t", "--tty", "-s", "--sync"),
			values: setOf("--timeout")}}},
	// docker 全局选项 → 子命令：只认 exec（容器内执行）与 run（容器启动）；其他
	// 子命令不是 shell 命令（docker rm 不是 rm），不得按透传前缀解包。
	"docker": {bools: setOf("--tls", "--tlsverify"),
		values: setOf("-H", "--host", "--context", "-c", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"),
		sub: map[string]prefixProfile{
			"exec": {operands: 1,
				bools:  setOf("-i", "--interactive", "-t", "--tty", "-d", "--detach", "--privileged", "-P", "--publish-all"),
				values: setOf("-e", "--env", "-u", "--user", "-w", "--workdir", "--name", "--env-file", "--network", "--entrypoint", "-v", "--volume", "--mount", "--platform")},
			// docker run [OPTIONS] IMAGE [COMMAND] [ARG...]（guardx#342）：IMAGE 是
			// 位置操作数，其后首个非选项 token 即容器内命令（docker run --rm alpine rm …）。
			"run": {operands: 1,
				bools: setOf("-d", "--detach", "-i", "--interactive", "-t", "--tty", "--rm", "--privileged", "--init", "--read-only",
					"-P", "--publish-all", "--sig-proxy", "--no-healthcheck", "--oom-kill-disable"),
				values: setOf("-v", "--volume", "--mount", "-e", "--env", "--env-file", "-p", "--publish", "--name", "-u", "--user",
					"-w", "--workdir", "--entrypoint", "--network", "--net", "--platform", "--restart", "--label", "-l", "--log-driver",
					"--log-opt", "--add-host", "--cap-add", "--cap-drop", "--device", "--dns", "--hostname", "-h", "--memory", "-m",
					"--cpus", "--cpu-shares", "--pid", "--ipc", "--uts", "--userns", "--security-opt", "--tmpfs", "--volumes-from")}}},
	// kubectl 全局选项 → 子命令 exec：POD 是位置操作数，-- 之后是容器内命令。
	"kubectl": {values: setOf("-n", "--namespace", "--context", "--kubeconfig", "-s", "--server", "--cluster",
		"--user", "--token", "--as", "--as-group"),
		sub: map[string]prefixProfile{"exec": {operands: 1,
			bools: setOf("-i", "--stdin", "-t", "--tty", "-q", "--quiet"),
			// kubectl 允许全局旗写在子命令之后（guardx#342）：-n/--namespace 及常见
			// 全局值旗同样要登记，否则 `kubectl exec -n ns pod -- rm …` 的 POD
			// 定位错位到 ns（内层段成了 `pod -- rm …`）。
			values: setOf("-c", "--container", "-f", "--filename", "--pod-running-timeout",
				"-n", "--namespace", "--context", "--kubeconfig", "-s", "--server", "--cluster", "--user", "--token", "--as", "--as-group")}}},
}

// prefixProfile 前缀派发器的参数档案（见 dispatchPrefixes）。
type prefixProfile struct {
	bools  map[string]bool
	values map[string]bool
	// splits 是「值载荷本身即待执行命令行」的值旗（GNU env -S/--split-string）。
	// 普通值旗的值为被跳过的一个参数；这类旗的载荷是「内核 + 参数」的命令行，
	// 必须拆开继续解包——否则内层命令不进段面，deny 规则漏判（guardx#310）。
	splits map[string]bool
	// cmds 是「值本身就是一段脚本 / 命令串」的值旗（su -c、script -c）：
	// 与 splits 不同，载荷无需再是派发器形态——值整体（脱壳后）就是待执行命令。
	cmds map[string]bool
	// operands 是内核之前的**位置操作数**个数（timeout 的 DURATION、chroot 的
	// NEWROOT、flock 的锁文件、docker exec 的 CONTAINER、ssh 的 destination…）。
	// 值旗/布尔旗不计数；-- 之后仍按此数跳过（跳过的是操作数不是选项）。
	operands int
	// pairs 是「吃两个独立值参数」的旗（bwrap --bind SRC DEST、--symlink SRC DEST、
	// --setenv VAR VAL，guardx#342）：值旗只跳一个值，这类要连跳两个。
	pairs map[string]bool
	// archOperands 是「可选的已知取值位置操作数」白名单（setarch [ARCH] COMMAND，
	// guardx#342）：下一个非旗 token 命中白名单且其后还有 token 才按操作数跳过
	// ——`setarch linux64 rm …` 跳 linux64，`setarch rm …` 的 rm 不在白名单、
	// 直接当内核（util-linux 按已知架构名判定首参数是否 ARCH）。
	archOperands map[string]bool
	// lookup 是「只做查询、不执行内核」的旗（command -v/-V、taskset -p）：
	// 出现任一即整段不解包（把查询结果当执行段会误拦）。
	lookup map[string]bool
	// sub 是多调用命令的子命令档案（docker exec / kubectl exec）：顶层 profile
	// 只解析全局选项，首个非选项 token 必须是此处登记的子命令，否则不解包
	// （docker rm 不是 shell rm，不能按透传前缀处理）。
	sub map[string]prefixProfile
}

func setOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// shellDispatchNames shell 派发器族：内核是 `[path/]sh|bash|zsh|dash|ksh|fish|ash|csh|tcsh|mksh`
// 时按含 c 的选项簇定位脚本体（guardx#320：清单外的 shell 成员此前整族漏解）。
var shellDispatchNames = setOf("sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh", "mksh")

// unwrapDispatchOne 单段解包：段首保留字/结构符号剥离（#319）→ 前导赋值与前缀
// 链剥到内核 → 内核是 eval / trap / shell 派发器时返回其脚本体，否则把内核
// 起到段尾作为追加段返回（#318/#321：前缀链/命令名归一后普通内核也成段）。
// depth 是当前解包层数（与 unwrapDispatchDepth 同口径）：env -S 载荷侦察同样
// 受 MaxDispatchDepth 约束，避免嵌套载荷绕过递归上限。
func unwrapDispatchOne(seg string, depth int) (string, bool) {
	if depth >= MaxDispatchDepth {
		return "", false
	}
	// 段首 shell 保留字/结构符号（then/do/!/( /{/function …）：剥一层把剩余
	// 命令文本作为追加段返回，由下一层继续解包（guardx#319）。
	if rest, changed := stripLeadingSyntax(seg); changed {
		if rest == "" {
			return "", false
		}
		return rest, true
	}
	toks := lexSegTokens(seg)
	if len(toks) == 0 {
		return "", false
	}
	tokText := func(i int) string { return seg[toks[i].start:toks[i].end] }
	// 前导 KEY=VAL 环境赋值（FOO=1 bash -c 'cmd'）：跳过。非赋值形态的含 =
	// token 是普通命令名（不可执行形态），停在这里当内核候选。
	i := 0
	for i < len(toks) {
		t := tokText(i)
		if strings.HasPrefix(t, "-") || !strings.Contains(t, "=") || !isEnvAssign(t) {
			break
		}
		i++
	}
	if i >= len(toks) {
		return "", false
	}
	// 前缀派发器链：env/sudo/nohup/setsid/timeout/docker exec … 可叠，逐层
	// 剥到内核；链断（值旗悬空/子命令未登记）即整段不解。
	for {
		prof, start, ok := resolvePrefixProfile(seg, toks, i)
		if !ok {
			break
		}
		// 只查询不执行的旗（command -v/-V、taskset -p）：不产出执行段。
		if prefixHasLookup(seg, toks, start, prof) {
			return "", false
		}
		// 命令值旗（su -c / script -c）：值整体即待执行命令。
		if payload, ok := cmdFlagPayload(seg, toks, start, prof); ok {
			return payload, true
		}
		// env -S/--split-string：值载荷本身即待执行命令行（GNU env 语义）。
		// 取到非空载荷即把拼好的内层命令行作为解包结果返回——不再要求载荷
		// 先解得出派发器形态：载荷是普通命令（env -S 'rm -rf /'）时同样
		// 必须成为独立段（guardx#339）；载荷是派发器时由 unwrapDispatchDepth
		// 下一层继续剥（env -S "bash -c '…'" 照样解到最内层）。
		if payload, ok := splitFlagPayload(seg, toks, start, prof); ok && payload != "" {
			return payload, true
		}
		next, ok := skipPrefixArgs(seg, toks, start, prof)
		if !ok {
			return "", false
		}
		i = next
	}
	name := dispatchName(tokText(i))
	switch {
	case name == "eval":
		if i+1 >= len(toks) {
			return "", false // eval 无操作数
		}
		inner := strings.TrimSpace(seg[toks[i].end:])
		if inner == "" {
			return "", false
		}
		return trimSymmetricQuotes(inner), true
	case name == "trap":
		return unwrapTrap(seg, toks, i+1)
	case name == "alias":
		return unwrapAlias(seg, toks, i+1)
	case shellDispatchNames[name]:
		if script, ok := unwrapShellC(seg, toks, i+1); ok {
			return script, true
		}
		// here-string 脚本体（guardx#341）：bash <<< 'cmd' 的 <<< 操作数即
		// 脚本体，与 bash -c 同类解包为独立段。
		if script, ok := unwrapShellHereString(seg, toks, i+1); ok {
			return script, true
		}
		// 无含 c 选项簇的 shell 调用（且非 here-string）不是可字面解出的
		// 派发，落到普通内核面（前缀链被剥过时仍产出内核段）；脚本体来自
		// stdin / 管道 / 文件——deny/ask 侧的不可核对守门见 faceMatch。
	}
	// 内核是普通命令（或未命中 -c 的 shell）：前导赋值/前缀链剥过（i>0），
	// 或命令名经脱壳/路径/大小写归一与原 token 不同（#318/#321）⇒ 把内核起
	// 到段尾追加为内层段。原 token 已是规范命令名时返回 false（不制造重复段）。
	rawKernel := tokText(i)
	word := shellWordValue(rawKernel)
	if strings.ContainsAny(word, " \t\n") {
		// 整 token 脱壳后含空白：这是脚本/命令串而不是单个命令名
		// （watch 'rm -rf /'、ssh host 'rm'、script -qec 'rm'）。
		if script := strings.TrimSpace(word); script != "" {
			return script, true
		}
		return "", false
	}
	// URL（含 ://）不是命令路径：不得按 basename 归一（否则 https://x/y?a=1
	// 会被拆出 ?a=1 伪段，破坏既有拆段形态表）。
	if strings.Contains(word, "://") {
		return "", false
	}
	norm := normalizeCommandWord(word)
	if norm == "" {
		return "", false
	}
	// 只在前缀链被剥过（i>0）、命令名被引号/转义改写（word != rawKernel）、
	// 或命令词是路径形态（/bin/rm、./rm）时追加归一内核段；原文已是规范名
	// （rm …）不制造重复段。
	if i > 0 || word != rawKernel || strings.Contains(word, "/") {
		return strings.TrimSpace(norm + seg[toks[i].end:]), true
	}
	return "", false
}

// resolvePrefixProfile 定位 i 处的前缀派发器档案并返回其参数起点。
// 多调用命令（docker / kubectl）先按顶层档案解析全局选项，首个非选项 token
// 必须是 sub 里登记的子命令（如 exec）；未登记子命令返回 false——docker rm
// 不是 shell 的 rm，不得按透传前缀产出内核段。
func resolvePrefixProfile(seg string, toks []segTok, i int) (prefixProfile, int, bool) {
	tokText := func(k int) string { return seg[toks[k].start:toks[k].end] }
	prof, ok := dispatchPrefixes[dispatchName(tokText(i))]
	if !ok {
		return prefixProfile{}, 0, false
	}
	start := i + 1
	for len(prof.sub) > 0 {
		idx, ok := skipPrefixArgs(seg, toks, start, prof)
		if !ok {
			return prefixProfile{}, 0, false
		}
		sub, ok := prof.sub[dispatchName(tokText(idx))]
		if !ok {
			return prefixProfile{}, 0, false
		}
		prof = sub
		start = idx + 1
	}
	return prof, start, true
}

// skipPrefixArgs 从 j 起跳过前缀派发器自身的参数面（旗 / KEY=VAL 赋值 /
// 位置操作数），返回内核候选下标。值旗悬空或纯前缀无内核（env 裸跑=打印
// 环境）返回 false。
//
// -- 之后不再解析旗（noFlags），但位置操作数照样按 prof.operands 跳过：
// kubectl exec POD -- COMMAND 的 POD 在 -- 之前，而 docker exec -- POD CMD
// 的 POD 在 -- 之后，两种都要落到 COMMAND。
func skipPrefixArgs(seg string, toks []segTok, j int, prof prefixProfile) (int, bool) {
	operands := prof.operands
	noFlags := false
	for j < len(toks) {
		t := seg[toks[j].start:toks[j].end]
		if !noFlags && t == "--" {
			noFlags = true
			j++
			continue
		}
		if !noFlags && strings.HasPrefix(t, "-") && len(t) > 1 {
			if prof.bools[t] {
				j++
				continue
			}
			if prof.pairs[t] {
				if j+2 >= len(toks) {
					return 0, false // 双值旗残缺（缺 SRC/DEST 或 VAR/VAL）
				}
				j += 3
				continue
			}
			if prof.values[t] {
				if j+1 >= len(toks) {
					return 0, false // 值旗悬空：内核定位不了
				}
				j += 2
				continue
			}
			j++ // 未登记旗（含内联值簇 / --flag=v）：略过旗本身继续扫
			continue
		}
		if !noFlags && strings.Contains(t, "=") && isEnvAssign(t) {
			j++ // 前缀自带的环境赋值（env FOO=1 bash …）
			continue
		}
		if operands > 0 {
			operands--
			j++
			continue
		}
		// 可选已知取值位置操作数（setarch [ARCH] COMMAND，guardx#342）：命中白名单
		// 且其后还有 token 才按操作数跳过。
		if len(prof.archOperands) > 0 && j+1 < len(toks) && prof.archOperands[strings.ToLower(shellWordValue(t))] {
			j++
			continue
		}
		return j, true
	}
	return 0, false
}

// prefixHasLookup 扫描前缀参数面，报告是否出现「只查询不执行内核」的旗
// （command -v/-V、taskset -p）。出现即整段不解包：把查询结果当执行段会误拦。
func prefixHasLookup(seg string, toks []segTok, j int, prof prefixProfile) bool {
	if len(prof.lookup) == 0 {
		return false
	}
	operands := prof.operands
	noFlags := false
	for j < len(toks) {
		t := seg[toks[j].start:toks[j].end]
		if !noFlags && t == "--" {
			noFlags = true
			j++
			continue
		}
		if !noFlags && strings.HasPrefix(t, "-") && len(t) > 1 {
			if prof.lookup[t] {
				return true
			}
			if prof.bools[t] {
				j++
				continue
			}
			if prof.values[t] {
				j += 2
				continue
			}
			j++
			continue
		}
		if !noFlags && strings.Contains(t, "=") && isEnvAssign(t) {
			j++
			continue
		}
		if operands > 0 {
			operands--
			j++
			continue
		}
		return false // 已到内核候选：之后不再有前缀旗
	}
	return false
}

// cmdFlagPayload 扫描前缀参数面，寻找「值本身就是待执行命令串」的值旗
// （su -c / script -c，档案见 prefixProfile.cmds），返回脱壳后的命令串。
// 与 splits 不同：载荷无需再是派发器形态——值本身就是脚本/命令。
func cmdFlagPayload(seg string, toks []segTok, j int, prof prefixProfile) (string, bool) {
	if len(prof.cmds) == 0 {
		return "", false
	}
	operands := prof.operands
	noFlags := false
	for j < len(toks) {
		t := seg[toks[j].start:toks[j].end]
		if !noFlags && t == "--" {
			return "", false
		}
		if !noFlags && strings.HasPrefix(t, "-") && len(t) > 1 {
			if prof.bools[t] {
				j++
				continue
			}
			if prof.cmds[t] {
				if j+1 >= len(toks) {
					return "", false
				}
				if val := strings.TrimSpace(shellWordValue(seg[toks[j+1].start:toks[j+1].end])); val != "" {
					return val, true
				}
				return "", false
			}
			if val, ok := attachedCmdValue(t, prof); ok {
				if val = strings.TrimSpace(val); val != "" {
					return val, true
				}
				return "", false
			}
			if prof.values[t] {
				j += 2
				continue
			}
			j++
			continue
		}
		if !noFlags && strings.Contains(t, "=") && isEnvAssign(t) {
			j++
			continue
		}
		if operands > 0 {
			operands--
			j++
			continue
		}
		return "", false
	}
	return "", false
}

// attachedCmdValue 识别内联形态 `-c…`（短旗紧贴值）与 `--command=…`。
func attachedCmdValue(t string, prof prefixProfile) (string, bool) {
	for flag := range prof.cmds {
		if strings.HasPrefix(flag, "--") {
			if strings.HasPrefix(t, flag+"=") {
				return shellWordValue(t[len(flag)+1:]), true
			}
			continue
		}
		if !strings.HasPrefix(t, "--") && strings.HasPrefix(t, flag) && len(t) > len(flag) {
			return shellWordValue(t[len(flag):]), true
		}
	}
	return "", false
}

// unwrapTrap 提取 trap 的脚本体（guardx#320）：trap [-lp] [--] SCRIPT SIGNAL…
// 首个非旗操作数即运行期求值执行的命令串（与 eval 同构）。
func unwrapTrap(seg string, toks []segTok, j int) (string, bool) {
	for j < len(toks) {
		t := seg[toks[j].start:toks[j].end]
		if t == "--" {
			j++
			break
		}
		if strings.HasPrefix(t, "-") && len(t) > 1 {
			j++ // -p / -l / -lp 查询/列出模式：无脚本体
			continue
		}
		break
	}
	if j >= len(toks) {
		return "", false
	}
	script := strings.TrimSpace(shellWordValue(seg[toks[j].start:toks[j].end]))
	if script == "" || script == "-" {
		return "", false // 空串 / "-"（复位 trap）不是可执行脚本体
	}
	return script, true
}

// unwrapAlias 提取 alias 定义的命令体（guardx#344）：`alias [-p] NAME=VALUE…`
// 每个 NAME=<引号包裹的 body> 的 body 是延迟到别名使用时才求值的命令文本（与
// trap/eval 同构）——`alias x='rm -rf'; x /` 的 rm -rf 只存在于引号里。多段
// body 以分号接成一个内层命令行交给下一层递归拆段（每个 body 都是独立段）。
// 非 NAME=VALUE（`alias` 查询、`alias -p` 列表）或空 body 返回 false。
func unwrapAlias(seg string, toks []segTok, j int) (string, bool) {
	var bodies []string
	for ; j < len(toks); j++ {
		raw := seg[toks[j].start:toks[j].end]
		if raw == "--" || (strings.HasPrefix(raw, "-") && len(raw) > 1) {
			continue // -p：列出模式，无命令体
		}
		name, val, ok := strings.Cut(raw, "=")
		if !ok || !isShellName(name) {
			continue
		}
		body := strings.TrimSpace(shellWordValue(val))
		if body == "" {
			continue
		}
		bodies = append(bodies, body)
	}
	if len(bodies) == 0 {
		return "", false
	}
	return strings.Join(bodies, "; "), true
}

// isShellName 报告 s 是否为合法 shell 变量/别名名（字母或下划线开头，
// 组成 [A-Za-z0-9_]）。
func isShellName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// shellReservedPrefixes 段首一元保留字（guardx#319）：其后即真实命令。
var shellReservedPrefixes = setOf("then", "do", "else", "elif", "if", "while", "until", "!", "coproc")

// stripLeadingSyntax 剥离段首 shell 保留字与结构符号（guardx#319）：
//   - 结构开符号 `(` / `{`（可紧贴命令：(rm …)）及其尾部配对闭符号；
//   - 一元保留字 then / do / else / elif / if / while / until / ! / coproc；
//   - 函数头 function NAME [()] 与 NAME()（其后 `{` 由下一轮剥）；
//   - case … in PATTERN) 的 clause 头（取第一个非引号 `)` 之后）。
//
// 只剥**原文未加引号/转义**的保留字（"then" 是命令名不是关键字）。返回剥后
// 剩余文本与是否发生剥离；解不动时原样返回 changed=false。
func stripLeadingSyntax(seg string) (string, bool) {
	cur := strings.TrimSpace(seg)
	changed := false
	for {
		if cur == "" {
			return "", false
		}
		if cur[0] == '(' || cur[0] == '{' {
			closeCh := byte(')')
			if cur[0] == '{' {
				closeCh = '}'
			}
			cur = strings.TrimSpace(cur[1:])
			if strings.HasSuffix(cur, string(closeCh)) {
				cur = strings.TrimSpace(cur[:len(cur)-1])
			}
			changed = true
			continue
		}
		toks := lexSegTokens(cur)
		if len(toks) == 0 {
			return "", false
		}
		first := cur[toks[0].start:toks[0].end]
		if strings.ContainsAny(first, "'\"\\") {
			break
		}
		lower := strings.ToLower(first)
		if lower == "function" {
			if len(toks) < 2 {
				return "", false
			}
			// 剥掉名字 token（可能是 f 或 f()），再去掉其后空格形式 ()。
			rest := strings.TrimSpace(cur[toks[1].end:])
			rest = stripFuncParens(rest)
			if rest == "" {
				return "", false
			}
			cur = rest
			changed = true
			continue
		}
		if shellReservedPrefixes[lower] {
			cur = strings.TrimSpace(cur[toks[0].end:])
			if cur == "" {
				return "", false
			}
			changed = true
			continue
		}
		if lower == "case" {
			if rest, ok := stripCaseClause(cur, toks); ok {
				cur = rest
				changed = true
				continue
			}
			break
		}
		if rest, ok := stripFuncDef(cur, toks); ok {
			cur = rest
			changed = true
			continue
		}
		break
	}
	return cur, changed
}

// stripFuncParens 去掉函数名后紧跟的 `()`（允许中间空白，如 `function f ()`）。
func stripFuncParens(rest string) string {
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "()") {
		return strings.TrimSpace(rest[2:])
	}
	if strings.HasPrefix(rest, "(") {
		if k := strings.IndexByte(rest, ')'); k > 0 && strings.TrimSpace(rest[1:k]) == "" {
			return strings.TrimSpace(rest[k+1:])
		}
	}
	return rest
}

// stripFuncDef 识别 `NAME() …` 或 `NAME () …` 函数定义头，返回其后的文本。
func stripFuncDef(cur string, toks []segTok) (string, bool) {
	first := cur[toks[0].start:toks[0].end]
	if strings.HasSuffix(first, "()") && len(first) > 2 {
		return strings.TrimSpace(cur[toks[0].end:]), true
	}
	if len(toks) >= 2 {
		second := cur[toks[1].start:toks[1].end]
		if second == "()" {
			return strings.TrimSpace(cur[toks[1].end:]), true
		}
		if second == "(" && len(toks) >= 3 && cur[toks[2].start:toks[2].end] == ")" {
			return strings.TrimSpace(cur[toks[2].end:]), true
		}
	}
	return "", false
}

// shellFuncDefName 识别段首 shell 函数定义语法（`NAME()` / `NAME ()` /
// `function NAME [()]`，guardx#375），命中返回函数名。只认未加引号/转义的
// 定义头（`"r()"` 是命令名不是定义）。
func shellFuncDefName(seg string) (string, bool) {
	toks := lexSegTokens(seg)
	if len(toks) == 0 {
		return "", false
	}
	first := seg[toks[0].start:toks[0].end]
	if strings.ContainsAny(first, "'\"\\") {
		return "", false
	}
	if strings.ToLower(first) == "function" {
		if len(toks) < 2 {
			return "", false
		}
		second := seg[toks[1].start:toks[1].end]
		if strings.ContainsAny(second, "'\"\\") {
			return "", false
		}
		name := strings.TrimSuffix(second, "(){")
		name = strings.TrimSuffix(name, "()")
		name = strings.TrimSuffix(name, "(")
		if isShellName(name) {
			return name, true
		}
		return "", false
	}
	if k := strings.Index(first, "()"); k > 0 && isShellName(first[:k]) {
		return first[:k], true
	}
	if len(toks) >= 2 && isShellName(first) && seg[toks[1].start:toks[1].end] == "()" {
		return first, true
	}
	return "", false
}

// isShellFuncDef 报告段首是否为 shell 函数定义语法（guardx#375）：`r() { rm "$@"; }; r -rf /tmp/x`
// 的定义与调用在同一命令串内自足，调用实参对规则不可见——deny/ask 侧按不可
// 核对视同命中（与 #341 裸 shell 同向）。
func isShellFuncDef(seg string) bool {
	_, ok := shellFuncDefName(seg)
	return ok
}

// stripCaseClause 在 `case … in` 之后找第一个非引号/未转义 `)`，返回其后的
// 命令文本（guardx#319 的常见单层 clause 形态）。
func stripCaseClause(cur string, toks []segTok) (string, bool) {
	inIdx := -1
	for k := 1; k < len(toks); k++ {
		t := cur[toks[k].start:toks[k].end]
		if t == "in" {
			inIdx = k
			break
		}
	}
	if inIdx < 0 {
		return "", false
	}
	rest := cur[toks[inIdx].end:]
	inSingle, inDouble := false, false
	for i := 0; i < len(rest); i++ {
		switch {
		case inSingle:
			if rest[i] == '\'' {
				inSingle = false
			}
		case inDouble:
			if rest[i] == '\\' && i+1 < len(rest) {
				i++
			} else if rest[i] == '"' {
				inDouble = false
			}
		default:
			switch rest[i] {
			case '\\':
				i++
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case ')':
				if tail := strings.TrimSpace(rest[i+1:]); tail != "" {
					return tail, true
				}
				return "", false
			}
		}
	}
	return "", false
}

// splitFlagPayload 从 j 起扫描前缀派发器自身的参数，寻找「值载荷即待执行
// 命令行」的值旗（GNU env -S/--split-string，档案见 prefixProfile.splits）。
//
// 命中时返回拼好的内层命令行：值 token 先按外层 shell 语义还原成 env 实际收到
// 的字符串（shellWordValue），再拼上 -S 之后剩余的 argv token（GNU env 把
// -S 拆分结果与后续 argv 串接后 exec，形如 `env -S bash -c 'rm -rf /'`）。
// 未命中（没有该旗、旗悬空、或先遇到内核候选）返回 false。
func splitFlagPayload(seg string, toks []segTok, j int, prof prefixProfile) (string, bool) {
	if len(prof.splits) == 0 {
		return "", false
	}
	for j < len(toks) {
		t := seg[toks[j].start:toks[j].end]
		switch {
		case t == "--":
			return "", false
		case strings.HasPrefix(t, "-") && len(t) > 1:
			if prof.bools[t] {
				j++
				continue
			}
			if prof.splits[t] {
				if j+1 >= len(toks) {
					return "", false // 值旗悬空：内层载荷无从谈起
				}
				val := shellWordValue(seg[toks[j+1].start:toks[j+1].end])
				return joinPayload(val, seg, toks, j+2), true
			}
			if prof.values[t] {
				j += 2
				continue
			}
			if val, ok := attachedSplitValue(t, prof); ok {
				return joinPayload(val, seg, toks, j+1), true
			}
			j++
			continue
		case strings.Contains(t, "=") && isEnvAssign(t):
			j++
			continue
		default:
			return "", false // 已到内核候选：split 旗不在参数面内
		}
	}
	return "", false
}

// attachedSplitValue 识别内联形态 `-S“载荷“ / `--split-string=载荷`。
func attachedSplitValue(t string, prof prefixProfile) (string, bool) {
	for flag := range prof.splits {
		if strings.HasPrefix(flag, "--") {
			if strings.HasPrefix(t, flag+"=") {
				return shellWordValue(t[len(flag)+1:]), true
			}
			continue
		}
		if strings.HasPrefix(t, flag) && len(t) > len(flag) {
			return shellWordValue(t[len(flag):]), true
		}
	}
	return "", false
}

// joinPayload 拼出 env -S 实际执行的命令行：值按 shell 词法拆出的内容 + 其后
// 剩余 argv 原样（保留引号分组，下一层词法才能把带空格的脚本当单一 token）。
func joinPayload(value, seg string, toks []segTok, from int) string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(value))
	for k := from; k < len(toks); k++ {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(seg[toks[k].start:toks[k].end])
	}
	return strings.TrimSpace(b.String())
}

// shellWordValue 把一个词元按外层 shell 语义还原成 argv 里的实际字符串：
// 单引号内字面、双引号内反斜杠仅转义 \" \\ \$ \` 与续行、引号外反斜杠
// 转义下一字符；引号本身剥掉（内层引号作为字符保留，交给下一层词法）。
// ANSI-C 引号 $'…' 解码 \xHH/\uHHHH/\UHHHHHHHH/\NNN 等转义，翻译引号 $"…"
// 按双引号同口径脱壳（guardx#371：bash quote removal 语义，词中/词尾拼接
// 片段与相邻裸文本拼成一个 argv 词，`r$'m'` ≡ `rm`）。
func shellWordValue(tok string) string {
	var b strings.Builder
	for i := 0; i < len(tok); {
		if tok[i] == '$' && i+1 < len(tok) {
			switch tok[i+1] {
			case '\'':
				i += 2
				start := i
				for i < len(tok) && tok[i] != '\'' {
					if tok[i] == '\\' && i+1 < len(tok) {
						i += 2
						continue
					}
					i++
				}
				b.WriteString(decodeAnsiC(tok[start:i]))
				if i < len(tok) {
					i++
				}
				continue
			case '"':
				i = writeDoubleQuoted(&b, tok, i+2)
				continue
			}
		}
		switch tok[i] {
		case '\'':
			i++
			for i < len(tok) && tok[i] != '\'' {
				b.WriteByte(tok[i])
				i++
			}
			if i < len(tok) {
				i++
			}
		case '"':
			i = writeDoubleQuoted(&b, tok, i+1)
		case '\\':
			if i+1 < len(tok) {
				b.WriteByte(tok[i+1])
				i += 2
			} else {
				i++
			}
		default:
			b.WriteByte(tok[i])
			i++
		}
	}
	return b.String()
}

// scanDoubleQuoted 双引号扫描：从 i（开引号之后）扫到关引号之后；
// 反斜杠转义下一字符（\" 不提前收尾）。未闭合时返回 len(s)。
func scanDoubleQuoted(s string, i int) int {
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
		i++
	}
	return i
}

// writeDoubleQuoted 把双引号体（i 指向开引号之后）写入 b：反斜杠仅转义
// \" \\ \$ \` 与续行，其余原样；返回关引号之后的下标。
func writeDoubleQuoted(b *strings.Builder, tok string, i int) int {
	for i < len(tok) && tok[i] != '"' {
		if tok[i] == '\\' && i+1 < len(tok) {
			next := tok[i+1]
			switch next {
			case '"', '\\', '$', '`':
				b.WriteByte(next)
				i += 2
				continue
			case '\n':
				i += 2
				continue
			}
		}
		b.WriteByte(tok[i])
		i++
	}
	if i < len(tok) {
		i++
	}
	return i
}

// decodeAnsiC 解码 bash $'…' 体内的 ANSI-C 转义：\a \b \e \E \f \n \r \t \v
// \\ \' \" \?、八进制 \NNN（1–3 位）、十六进制 \xHH（1–2 位）、\uHHHH（1–4 位）、
// \UHHHHHHHH（1–8 位）、\cX 控制字符；未知转义保留反斜杠 + 原字符（bash 语义）。
func decodeAnsiC(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		c := s[i+1]
		i += 2
		switch c {
		case 'a':
			b.WriteByte(0x07)
		case 'b':
			b.WriteByte('\b')
		case 'e', 'E':
			b.WriteByte(0x1B)
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case '\\', '\'', '"', '?':
			b.WriteByte(c)
		case 'x':
			if v, n := scanDigits(s[i:], 16, 2); n > 0 {
				b.WriteByte(byte(v))
				i += n
			} else {
				b.WriteString("\\x")
			}
		case 'u':
			if v, n := scanDigits(s[i:], 16, 4); n > 0 {
				writeCodePoint(&b, v)
				i += n
			} else {
				b.WriteString("\\u")
			}
		case 'U':
			if v, n := scanDigits(s[i:], 16, 8); n > 0 {
				writeCodePoint(&b, v)
				i += n
			} else {
				b.WriteString("\\U")
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v := int(c - '0')
			n := 1
			for n < 3 && i < len(s) && s[i] >= '0' && s[i] <= '7' {
				v = v*8 + int(s[i]-'0')
				i++
				n++
			}
			b.WriteByte(byte(v))
		case 'c':
			if i < len(s) {
				ch := s[i]
				i++
				if ch >= 'a' && ch <= 'z' {
					ch -= 'a' - 'A'
				}
				b.WriteByte(ch & 0x1F)
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String()
}

// scanDigits 从 s 开头读取至多 max 位 base 进制数字，返回值与读到的位数。
func scanDigits(s string, base, max int) (int, int) {
	v, n := 0, 0
	for n < max && n < len(s) {
		var d int
		switch {
		case s[n] >= '0' && s[n] <= '9':
			d = int(s[n] - '0')
		case s[n] >= 'a' && s[n] <= 'f':
			d = int(s[n]-'a') + 10
		case s[n] >= 'A' && s[n] <= 'F':
			d = int(s[n]-'A') + 10
		default:
			return v, n
		}
		if d >= base {
			return v, n
		}
		v = v*base + d
		n++
	}
	return v, n
}

// writeCodePoint 写入 \u/\U 解码出的码点；越界码点保留原值不可表示时不写入
// （该词自然对不上规则）。
func writeCodePoint(b *strings.Builder, v int) {
	if v >= 0 && v <= 0x10FFFF {
		b.WriteRune(rune(v))
	}
}

// unwrapShellC shell 派发器的脚本体定位：from 起
// 扫描选项簇——旗 token 与**夹在中间的裸 operand**（bash --rcfile x 的 x）
// 逐个略过，命中含 c 的选项簇时其后一个 token 即脚本体；`--` 终止选项解析，
// 其后全是 operand（bash -- -c 的 -c 是脚本文件名不是派发旗）。无含 c 旗标
// （bash --rcfile x、bash script.sh）不是 -c 派发，不解包。
func unwrapShellC(seg string, toks []segTok, from int) (string, bool) {
	for i := from; i < len(toks); i++ {
		t := shellWordValue(seg[toks[i].start:toks[i].end])
		if t == "--" {
			return "", false
		}
		if !strings.HasPrefix(t, "-") || len(t) == 1 || !cFlagCluster(t) {
			continue
		}
		if i+1 >= len(toks) {
			return "", false // -c 悬空：残缺形态不解
		}
		script := strings.TrimSpace(shellWordValue(seg[toks[i+1].start:toks[i+1].end]))
		if script == "" {
			return "", false // 空脚本体：不并空段
		}
		return script, true
	}
	return "", false
}

// unwrapShellHereString 取裸 shell 的 here-string 脚本体（guardx#341）：
// `bash <<< 'cmd'` 的 `<<<` 操作数即 bash 从 stdin 读到的脚本正文，按 `bash -c`
// 同类解包。支持 `<<<` 独立 token 与紧贴 `<<<'cmd'` 两种拼写；无 here-string、
// 空脚本体返回 false。
func unwrapShellHereString(seg string, toks []segTok, from int) (string, bool) {
	for i := from; i < len(toks); i++ {
		raw := seg[toks[i].start:toks[i].end]
		if !strings.HasPrefix(raw, "<<<") {
			continue
		}
		var payload string
		if rest := raw[len("<<<"):]; rest != "" {
			payload = rest
		} else {
			if i+1 >= len(toks) {
				return "", false // <<< 悬空：无脚本体
			}
			payload = seg[toks[i+1].start:toks[i+1].end]
		}
		script := strings.TrimSpace(shellWordValue(payload))
		if script == "" {
			return "", false
		}
		return script, true
	}
	return "", false
}

// shellCoreName 定位段内核（剥前导环境赋值与前缀派发链，口径与 unwrapDispatchOne
// 同源）：返回规范化内核名、内核 token 下标与词元表。定位不到返回 ok=false。
func shellCoreName(seg string) (name string, idx int, toks []segTok, ok bool) {
	toks = lexSegTokens(seg)
	if len(toks) == 0 {
		return "", 0, nil, false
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
		return "", 0, nil, false
	}
	for {
		prof, start, ok := resolvePrefixProfile(seg, toks, i)
		if !ok {
			break
		}
		if prefixHasLookup(seg, toks, start, prof) {
			return "", 0, nil, false
		}
		next, ok := skipPrefixArgs(seg, toks, start, prof)
		if !ok {
			return "", 0, nil, false
		}
		i = next
	}
	return dispatchName(tokText(i)), i, toks, true
}

// isBareShellCall 报告段是否为「非 -c 的裸 shell 调用」（脚本体来自 stdin /
// 管道 / 脚本文件；guardx#341）。
func isBareShellCall(seg string) bool {
	name, i, toks, ok := shellCoreName(seg)
	if !ok || !shellDispatchNames[name] {
		return false
	}
	_, hasC := unwrapShellC(seg, toks, i+1)
	return !hasC
}

// isInterpreterPipeStdin 报告段是否是可从管道 stdin 读脚本的解释器族裸调用
// （guardx#390）：无脚本操作数的解释器调用（python3 / node / perl …）处在
// 管道右段（| / |& 之后）时 stdin 即脚本体，脚本内容在段面不可见——与
// python3 - 同口径按不可核对处理。awk/sed 的裸调用不在此列（awk 程序文本在参数面；
// -f/--file 指向 stdin 的形态由 isInterpreterStdinScript 兜住，guardx#396）；
// 带脚本文件/模块操作数（python3 script.py、python3 -m mod）不是 stdin 形态。
func isInterpreterPipeStdin(seg string) bool {
	name, idx, toks, ok := shellCoreName(seg)
	if !ok {
		return false
	}
	fam := interpreterFamily(name)
	if fam == "" || fam == "awk" || fam == "sed" {
		return false
	}
	for _, t := range toks[idx+1:] {
		w := shellWordValue(strings.TrimSpace(seg[t.start:t.end]))
		if w == "" || w == "--" {
			continue
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			continue // 旗标（-c/-e 内联代码另由 isInterpreterSelfDispatch 兜住）
		}
		if w == "-" {
			return false // 已带 -- 操作数，isInterpreterStdinScript 本身已命中
		}
		return false // 有脚本/模块操作数，不是 stdin 读脚本
	}
	return true
}

// isUnverifiableBareShell 报告段是否为不可核对面（guardx#341）：非 -c 的裸
// shell 调用（脚本体来自 stdin / 管道 / 脚本文件，词法层看不到）以及 . / source
// （执行文件，内容不可见证）。deny/ask 侧视同命中（与命令替换/<( 同向）。
func isUnverifiableBareShell(seg string) bool {
	name, i, toks, ok := shellCoreName(seg)
	if !ok {
		return false
	}
	if name == "." || name == "source" {
		return true
	}
	if !shellDispatchNames[name] {
		return false
	}
	_, hasC := unwrapShellC(seg, toks, i+1)
	return !hasC
}

// pipelineQuotedScript 从管道前一段提取脚本文本（guardx#341）：末 token 须整体
// 被单/双引号包裹（echo 'rm -rf /' | sh），剥引号后即脚本体。非整引号形态
// （curl … | bash、echo rm -rf / | bash）返回 false，由不可核对守门兜住。
func pipelineQuotedScript(prevSeg string) (string, bool) {
	toks := lexSegTokens(prevSeg)
	if len(toks) < 2 {
		return "", false
	}
	raw := prevSeg[toks[len(toks)-1].start:toks[len(toks)-1].end]
	script, ok := wholeQuotedWord(raw)
	if !ok {
		return "", false
	}
	script = strings.TrimSpace(script)
	if script == "" {
		return "", false
	}
	return script, true
}

// wholeQuotedWord 报告 tok 是否整体被一对单/双引号包裹，返回剥引号后的文本。
// 单引号内不得再含 '；双引号内不得含未转义的 "。
func wholeQuotedWord(tok string) (string, bool) {
	if len(tok) < 2 {
		return "", false
	}
	switch tok[0] {
	case '\'':
		if tok[len(tok)-1] != '\'' {
			return "", false
		}
		inner := tok[1 : len(tok)-1]
		if strings.ContainsRune(inner, '\'') {
			return "", false
		}
		return inner, true
	case '"':
		if tok[len(tok)-1] != '"' {
			return "", false
		}
		inner := tok[1 : len(tok)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				continue
			}
			if inner[i] == '"' {
				return "", false
			}
		}
		return shellWordValue(tok), true
	}
	return "", false
}

// shellLongCFlags 显式登记的 shell 长形态派发旗（guardx#382）：`--` 打头的
// 长选项只认登记在这里的「命令即值」旗；其余长选项（`--norc`/`--noprofile`/
// `--posix`/`--rcfile`…）一律不算派发旗——此前「c 前后 ≤3 字母」启发式把
// `--norc` 当成含 c 的派发旗，其后一个 token（真正的 `-c`）被误当脚本体，
// 载荷再也轮不到解包。
var shellLongCFlags = setOf("--command", "--cmd")

// cFlagCluster 选项簇是否为含 c 的派发旗（-c / -lc / -ec 形态）。`--` 长选项
// 只认 shellLongCFlags 显式登记项（guardx#382）；短簇沿用既有口径并放行
// 大小写：短横线打头、全字母、**c 的前后各 ≤3 个字母**——`--rcfile`/`--config`
// 这类恰含 c 的长选项不得被当成派发旗（否则 -c 的真实脚本体被错当 operand 漏解）。
func cFlagCluster(t string) bool {
	var body string
	switch {
	case strings.HasPrefix(t, "--"):
		return shellLongCFlags[strings.ToLower(t)]
	case strings.HasPrefix(t, "-"):
		body = strings.ToLower(strings.TrimPrefix(t, "-"))
	default:
		return false
	}
	if len(body) == 0 {
		return false
	}
	for i := 0; i < len(body); i++ {
		if body[i] < 'a' || body[i] > 'z' {
			return false
		}
	}
	// 任一 c 满足前 ≤3 后 ≤3 即派发旗（-c/-lc/-ec）；--rcfile 的 c 后跟 4 个
	// 字母（file），超界不命中
	for i := 0; i < len(body); i++ {
		if body[i] == 'c' && i <= 3 && len(body)-1-i <= 3 {
			return true
		}
	}
	return false
}

// dispatchName 派发器头的归一：按外层 shell 语义脱壳（'bash'、"rm"、r\m、
// \rm 还原成真实 argv 词——guardx#321）→ 小写（大小写形态多解只会多并段）
// → 取 basename（/bin/bash、./bash 归一）。
func dispatchName(tok string) string {
	return normalizeCommandWord(shellWordValue(tok))
}

// normalizeMatchSegment 段文本的「匹配用归一」（guardx#340）：产出一份与段
// 语义等价、可直接拿去做前缀/通配核对的文本。规则匹配此前只核对原文，
// bash 视为同一命令的写法因引号/续行/大小写残留而失配：
//
//  1. 去续行：引号外与双引号内的 `\<换行>` 是 shell 续行（剥除；单引号内字面保留）；
//  2. 逐 token 按外层 shell 语义脱壳（shellWordValue：`rm "-rf" /` →
//     `rm -rf /`、`rm -"r"f /` → `rm -rf /`），再以单空格重拼；
//  3. 命令词（首 token）小写（大小写不敏感文件系统上 RM 即 rm）。
//
// 本函数只服务匹配（不改段面输出）；无可归一时返回原文。
func normalizeMatchSegment(seg string) string {
	words := normalizeMatchWords(seg)
	if len(words) == 0 {
		return seg
	}
	return strings.Join(words, " ")
}

// normalizeMatchWords 是 normalizeMatchSegment 的词元形态（flag 归一需要
// 保留 token 边界，不能在拼回的字符串上再切）。
func normalizeMatchWords(seg string) []string {
	toks := lexSegTokens(seg)
	if len(toks) == 0 {
		return nil
	}
	words := make([]string, 0, len(toks))
	for _, t := range toks {
		w := shellWordValue(stripLineContinuations(seg[t.start:t.end]))
		if w == "" {
			continue
		}
		words = append(words, w)
	}
	if len(words) == 0 {
		return nil
	}
	words[0] = strings.ToLower(words[0])
	return words
}

// canonicalizeMatchSegment 段文本的旗标归一（guardx#362，仅 deny/ask 侧使用）：
// 把参数区的短旗写法折成同一形态——组合短旗逐字母小写后按字母序排序、
// 相邻的分离短旗（`-f -r`）并成同一簇，因此 `-Rf` / `-fR` / `-fr` / `-rf` /
// `-f -r` 全部折成 `-fr`。长旗（`--recursive`）与带值/带标点旗标不在此列
// （本包没有按命令词维护长旗→短旗等价表的口径，不臆造映射）。
//
// 只服务 deny/ask 匹配（多拦是安全方向）：allow 侧保持字面严格匹配，
// `ls -r`（逆序）与 `ls -R`（递归）不因本函数而等价。
func canonicalizeMatchSegment(seg string) string {
	words := normalizeMatchWords(seg)
	if len(words) == 0 {
		return seg
	}
	out := make([]string, 0, len(words))
	out = append(out, words[0])
	for i := 1; i < len(words); {
		if !isShortFlagCluster(words[i]) {
			out = append(out, words[i])
			i++
			continue
		}
		var letters []byte
		for i < len(words) && isShortFlagCluster(words[i]) {
			letters = append(letters, shortFlagLetters(words[i])...)
			i++
		}
		out = append(out, "-"+sortedFlagLetters(letters))
	}
	return strings.Join(out, " ")
}

// canonicalizeRuleContent 规则 Content 的旗标归一（guardx#362，仅 deny/ask 侧）：
// 与 canonicalizeMatchSegment 同口径处理规则侧——保留 `:*` 形态后缀与 `*`
// 通配符，只折叠短旗簇（含被 `*` 包住的旗标 token，如 `-rf*` → `-fr*`）。
func canonicalizeRuleContent(content string) string {
	suffix := ""
	body := content
	if strings.HasSuffix(body, ":*") {
		suffix = ":*"
		body = strings.TrimSuffix(body, ":*")
	}
	fields := strings.Split(body, " ")
	for i, f := range fields {
		fields[i] = canonicalizeRuleToken(f)
	}
	out := make([]string, 0, len(fields))
	for i := 0; i < len(fields); {
		if !isShortFlagCluster(fields[i]) {
			out = append(out, fields[i])
			i++
			continue
		}
		var letters []byte
		for i < len(fields) && isShortFlagCluster(fields[i]) {
			letters = append(letters, shortFlagLetters(fields[i])...)
			i++
		}
		out = append(out, "-"+sortedFlagLetters(letters))
	}
	return strings.Join(out, " ") + suffix
}

// canonicalizeRuleToken 折叠单个规则 token：纯短旗簇直接归一；含 `*` 的 token
// 按 `*` 分段后对各段分别归一（保留星号位置：`-rf*` → `-fr*`）。
func canonicalizeRuleToken(tok string) string {
	if !strings.Contains(tok, "*") {
		if isShortFlagCluster(tok) {
			return "-" + sortedFlagLetters(shortFlagLetters(tok))
		}
		return tok
	}
	parts := strings.Split(tok, "*")
	for i, p := range parts {
		if isShortFlagCluster(p) {
			parts[i] = "-" + sortedFlagLetters(shortFlagLetters(p))
		}
	}
	return strings.Join(parts, "*")
}

// isShortFlagCluster 报告 token 是否为纯短旗簇：单个 `-` 头 + 至少一个 ASCII
// 字母（`-r` `-Rf` `-fr`）；`--long`、`-`、`-9`、`-o=file` 均不算。
func isShortFlagCluster(tok string) bool {
	if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' {
		return false
	}
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		lower := c >= 'a' && c <= 'z'
		upper := c >= 'A' && c <= 'Z'
		if !lower && !upper {
			return false
		}
	}
	return true
}

// shortFlagLetters 短旗簇的小写字母序列（`-Rf` → r,f）。
func shortFlagLetters(tok string) []byte {
	out := make([]byte, 0, len(tok)-1)
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out = append(out, c)
	}
	return out
}

// sortedFlagLetters 把短旗字母按字母序排列（`-rf` 与 `-fr` 归一为 `fr`）。
func sortedFlagLetters(letters []byte) string {
	var count [26]int
	total := 0
	for _, c := range letters {
		if c >= 'a' && c <= 'z' {
			count[c-'a']++
			total++
		}
	}
	b := make([]byte, 0, total)
	for i, n := range count {
		for ; n > 0; n-- {
			b = append(b, byte('a'+i))
		}
	}
	return string(b)
}

// 花括号展开（guardx#369）：bash 在词展开阶段把 `{a,b}` / `{a,}` / `{a..b}`
// 从一个词变成多个词（`rm {-rf,/tmp/x}` 与 `{rm,} -rf /tmp/x` 展开后 argv
// 与 `rm -rf /tmp/x` 逐字相同），规则匹配只对原文与归一文核对必然失明。
// deny/ask 侧按包内既有 fail-closed 口径处理：
//   - 简单形态（引号外、有界备选/序列、嵌套递归受控）枚举展开产物，规则对
//     每个产物各核对一次，任一命中即命中；
//   - 无法安全展开（备选数/产物数超上限、嵌套过深）⇒ 视为「不可核对」⇒
//     deny/ask 视为命中（与 #309/#341 同向）；
//   - allow 侧不调用本展开（维持字面核对，`git {status,log}` 不搭 `git status:*`）。
const (
	maxBraceAlternatives = 16
	maxBraceExpansions   = 64
	maxBraceDepth        = 8
)

// braceSegmentVariants 枚举一段文本的 bash 花括号展开产物（按空白切 token，
// 逐 token 展开；空备选词按 bash 语义丢弃）。guardx#376：花括号展开是**词展开**
// ——一个 token 展开出的 N 个词是同一条命令里的 N 个相邻 argv 词
// （`rm {-rf,/tmp/x}` 的真实 argv 是一条 `rm -rf /tmp/x`，不是 `rm -rf`、
// `rm /tmp/x` 两条伪命令）。产出两类变体：
//   - 完整词展开变体：全部 token 的展开词按序拼成一条 argv（bash 真实产物，
//     使 exact 规则与跨位前缀规则能核对到逐字相同的 argv）；
//   - 逐词选择变体（#369 保守超集）：每个 token 任选一个展开词拼一条（花括号
//     未完全展开的 argv 片段，宁可误拦）。
//
// 任一变体命中即命中；ok=false 表示段内含可展开花括号但超出有界展开上限/
// 深度 ⇒ 不可核对，调用方按命中处理。
func braceSegmentVariants(seg string) (variants []string, ok bool) {
	toks := lexSegTokens(seg)
	if len(toks) == 0 {
		return []string{seg}, true
	}
	products := []string{""}
	var argvWords []string
	for _, t := range toks {
		words, wok := expandBraceWord(seg[t.start:t.end], 0)
		if !wok {
			return nil, false
		}
		usable := make([]string, 0, len(words))
		for _, w := range words {
			if w == "" {
				continue // 空备选展开为空词，bash 丢弃
			}
			usable = append(usable, w)
		}
		argvWords = append(argvWords, usable...)
		if len(usable) == 0 {
			continue
		}
		next := make([]string, 0, len(products)*len(usable))
		for _, p := range products {
			for _, w := range usable {
				var v string
				if p == "" {
					v = w
				} else {
					v = p + " " + w
				}
				next = append(next, v)
				if len(next) > maxBraceExpansions {
					return nil, false
				}
			}
		}
		products = next
	}
	if len(argvWords) > maxBraceExpansions {
		return nil, false
	}
	seen := make(map[string]bool, len(products)+1)
	out := make([]string, 0, len(products)+1)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	add(strings.Join(argvWords, " "))
	for _, p := range products {
		add(p)
	}
	if len(out) == 0 {
		return []string{seg}, true
	}
	return out, true
}

// expandBraceWord 对单个词做花括号展开（递归处理前缀/后缀与嵌套花括号）。
// 无花括号表达式返回原词；ok=false 表示展开规模/深度超上限。
func expandBraceWord(tok string, depth int) ([]string, bool) {
	if depth > maxBraceDepth {
		return nil, false
	}
	open, closeIdx, found := findBraceExpr(tok)
	if !found {
		return []string{tok}, true
	}
	alts, expandable, aok := braceAlternatives(tok[open+1 : closeIdx])
	if !expandable {
		return []string{tok}, true
	}
	if !aok {
		return nil, false
	}
	prefix, suffix := tok[:open], tok[closeIdx+1:]
	var out []string
	for _, alt := range alts {
		sub, sok := expandBraceWord(prefix+alt+suffix, depth+1)
		if !sok {
			return nil, false
		}
		out = append(out, sub...)
		if len(out) > maxBraceExpansions {
			return nil, false
		}
	}
	return out, true
}

// findBraceExpr 在词元内定位首个引号外、可展开的花括号表达式 [open, close]。
// 引号（'…' / "…" / $'…' / $"…"）与转义内不展开；`${…}` 参数展开跳过；
// 不合法的 `{foo}`（无顶层逗号/序列）不算表达式，继续往后扫（允许嵌套内层）。
func findBraceExpr(tok string) (int, int, bool) {
	for i := 0; i < len(tok); {
		switch tok[i] {
		case '\\':
			i += 2
		case '\'':
			i++
			for i < len(tok) && tok[i] != '\'' {
				i++
			}
			if i < len(tok) {
				i++
			}
		case '"':
			i = scanDoubleQuoted(tok, i+1)
		case '$':
			switch {
			case i+1 < len(tok) && tok[i+1] == '\'':
				i += 2
				for i < len(tok) && tok[i] != '\'' {
					if tok[i] == '\\' && i+1 < len(tok) {
						i += 2
						continue
					}
					i++
				}
				if i < len(tok) {
					i++
				}
			case i+1 < len(tok) && tok[i+1] == '"':
				i = scanDoubleQuoted(tok, i+2)
			case i+1 < len(tok) && tok[i+1] == '{':
				i = skipParameterExpansion(tok, i+2)
			default:
				i++
			}
		case '{':
			closeIdx, ok := matchBraceClose(tok, i)
			if ok && braceContentExpandable(tok[i+1:closeIdx]) {
				return i, closeIdx, true
			}
			i++
		default:
			i++
		}
	}
	return 0, 0, false
}

// skipParameterExpansion 跳过 `${…}` 参数展开体（i 指向 `{` 之后），返回配对
// `}` 之后的下标（未闭合返回 len）。
func skipParameterExpansion(tok string, i int) int {
	depth := 1
	for i < len(tok) && depth > 0 {
		switch tok[i] {
		case '\\':
			i += 2
		case '{':
			depth++
			i++
		case '}':
			depth--
			i++
		default:
			i++
		}
	}
	return i
}

// matchBraceClose 从 open（指向 `{`）找配对的引号外 `}`，返回其下标。
func matchBraceClose(tok string, open int) (int, bool) {
	depth := 0
	for i := open; i < len(tok); i++ {
		switch tok[i] {
		case '\\':
			i++
		case '\'':
			i++
			for i < len(tok) && tok[i] != '\'' {
				i++
			}
		case '"':
			i = scanDoubleQuoted(tok, i+1) - 1
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

// braceContentExpandable 报告花括号体是否为可展开形态：顶层逗号列表或 `..`
// 序列（`{foo}` / `{}` 等字面形态不算）。
func braceContentExpandable(content string) bool {
	if len(splitBraceTopLevel(content, ',')) > 1 {
		return true
	}
	_, isSeq := parseBraceSeq(content)
	return isSeq
}

// braceAlternatives 计算花括号体的备选词列表。expandable=false 表示非展开
// 形态；ok=false 表示备选数超上限（不可核对）。
func braceAlternatives(content string) (alts []string, expandable, ok bool) {
	parts := splitBraceTopLevel(content, ',')
	if len(parts) > 1 {
		if len(parts) > maxBraceAlternatives {
			return nil, true, false
		}
		return parts, true, true
	}
	seq, isSeq := parseBraceSeq(content)
	if !isSeq {
		return nil, false, true
	}
	vals, sok := braceSeqValues(seq)
	if !sok {
		return nil, true, false
	}
	return vals, true, true
}

// braceSeq 序列端点与步长（见 parseBraceSeq）。
type braceSeq struct {
	a, b, step int
	isChar     bool
}

// braceSeq 序列形态 `{x..y}` / `{x..y..step}`：isChar 时 a/b 为 ASCII 字母码点，
// 否则为整数端点。
func parseBraceSeq(content string) (braceSeq, bool) {
	segs := strings.Split(content, "..")
	if len(segs) != 2 && len(segs) != 3 {
		return braceSeq{}, false
	}
	step := 1
	if len(segs) == 3 {
		v, err := strconv.Atoi(segs[2])
		if err != nil || v == 0 {
			return braceSeq{}, false
		}
		step = v
	}
	a, aErr := strconv.Atoi(segs[0])
	b, bErr := strconv.Atoi(segs[1])
	if aErr == nil && bErr == nil {
		return braceSeq{a: a, b: b, step: step}, true
	}
	if isSeqLetter(segs[0]) && isSeqLetter(segs[1]) {
		return braceSeq{a: int(segs[0][0]), b: int(segs[1][0]), step: step, isChar: true}, true
	}
	return braceSeq{}, false
}

// isSeqLetter 报告 s 是否为单个 ASCII 字母（`{a..z}` 序列端点）。
func isSeqLetter(s string) bool {
	if len(s) != 1 {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// braceSeqValues 生成序列值（含端点，按 step 方向）；规模超上限返回 false。
func braceSeqValues(seq braceSeq) ([]string, bool) {
	delta := seq.b - seq.a
	step := absInt(seq.step)
	if delta < 0 {
		step = -step
	}
	count := 1
	if delta != 0 {
		count = absInt(delta)/absInt(step) + 1
	}
	if count > maxBraceAlternatives {
		return nil, false
	}
	out := make([]string, 0, count)
	for v, n := seq.a, 0; n < count; n, v = n+1, v+step {
		if seq.isChar {
			out = append(out, string(rune(v)))
		} else {
			out = append(out, strconv.Itoa(v))
		}
	}
	return out, true
}

// absInt 整数绝对值（braceSeqValues 规模计算用）。
func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// splitBraceTopLevel 按顶层分隔符切分花括号体：嵌套 `{…}` 与引号（'…' / "…" /
// $'…' / $"…"）内的分隔符不切。
func splitBraceTopLevel(s string, sep byte) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); {
		switch s[i] {
		case '\\':
			i += 2
		case '\'':
			i++
			for i < len(s) && s[i] != '\'' {
				i++
			}
			if i < len(s) {
				i++
			}
		case '"':
			i = scanDoubleQuoted(s, i+1)
		case '$':
			if i+1 < len(s) && s[i+1] == '\'' {
				i += 2
				for i < len(s) && s[i] != '\'' {
					if s[i] == '\\' && i+1 < len(s) {
						i += 2
						continue
					}
					i++
				}
				if i < len(s) {
					i++
				}
			} else if i+1 < len(s) && s[i+1] == '"' {
				i = scanDoubleQuoted(s, i+2)
			} else {
				i++
			}
		case '{':
			depth++
			i++
		case '}':
			if depth > 0 {
				depth--
			}
			i++
		case sep:
			if sep != 0 && depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
			i++
		default:
			i++
		}
	}
	if sep == 0 {
		return nil
	}
	parts = append(parts, s[start:])
	return parts
}

// stripLineContinuations 剥掉词元里的 `\<换行>` 续行（guardx#340）：单引号内
// 是字面（保留）；双引号内与引号外的反斜杠续行删去；其余反斜杠转义原样保留
// （交给 shellWordValue 按外层 shell 语义脱壳）。
func stripLineContinuations(tok string) string {
	var b strings.Builder
	b.Grow(len(tok))
	inSingle, inDouble := false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
			b.WriteByte(c)
		case inDouble:
			if c == '\\' && i+1 < len(tok) {
				if tok[i+1] == '\n' {
					i++ // 双引号内续行：删
					continue
				}
				b.WriteByte(c)
				b.WriteByte(tok[i+1])
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			b.WriteByte(c)
		case c == '\\' && i+1 < len(tok) && tok[i+1] == '\n':
			i++ // 引号外续行：删
		case c == '\'':
			inSingle = true
			b.WriteByte(c)
		case c == '"':
			inDouble = true
			b.WriteByte(c)
		case c == '\\' && i+1 < len(tok):
			b.WriteByte(c)
			b.WriteByte(tok[i+1])
			i++
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// commandWordUnbracedExpansion 报告段**命令词位置**（剥前导 KEY=VAL 赋值后的
// 首 token）是否是不带花括号的参数展开（`$X`、`$1`、`$@` 或 `"$X"` 形态，
// guardx#343）。参数位置的展开（`echo $HOME`、`ls $DIR`）不在此列；
// `$'...` / `$"...` 是 ANSI-C / 翻译引号不是参数展开，排除。
func commandWordUnbracedExpansion(seg string) bool {
	toks := lexSegTokens(seg)
	if len(toks) == 0 {
		return false
	}
	i := 0
	for i < len(toks) {
		t := seg[toks[i].start:toks[i].end]
		if strings.HasPrefix(t, "-") || !strings.Contains(t, "=") || !isEnvAssign(t) {
			break
		}
		i++
	}
	if i >= len(toks) {
		return false
	}
	return unbracedVarWord(seg[toks[i].start:toks[i].end])
}

// unbracedVarWord 报告单个命令词 token 是否为不带花括号的参数展开形态。
func unbracedVarWord(tok string) bool {
	tok = strings.TrimPrefix(strings.TrimSpace(tok), "\"")
	if len(tok) < 2 || tok[0] != '$' {
		return false
	}
	c := tok[1]
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_', c >= '0' && c <= '9':
		return true
	case c == '@' || c == '*' || c == '?' || c == '#' || c == '!' || c == '-':
		return true
	}
	return false
}

// normalizeCommandWord 已脱壳命令词的归一：小写 + 取 basename。
func normalizeCommandWord(word string) string {
	if k := strings.LastIndexByte(word, '/'); k >= 0 {
		word = word[k+1:]
	}
	return strings.ToLower(word)
}

// trimSymmetricQuotes 剥掉首尾成对的引号（派发器脚本体的 '…' / "…"）。
func trimSymmetricQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		return s[1 : len(s)-1]
	}
	return s
}

// isEnvAssign KEY=VAL 环境赋值形态判定：KEY 须是合法环境名（字母/下划线
// 开头，组成 [A-Za-z0-9_]）。
func isEnvAssign(t string) bool {
	k, _, ok := strings.Cut(t, "=")
	if !ok || k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}
