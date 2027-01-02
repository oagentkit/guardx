package fence

import "strings"

// EscapeUntrusted 中和不可信文本（LLM 产出、用户输入）中的 markdown 结构与
// HTML 注释边界，防止攻击者借 diff/PR 描述注入伪造报告标题、列表条目等。
// 与 Data（数据区围栏）同属本包的注入卫生面：Data 圈住不可信内容的边界、
// EscapeUntrusted 中和不可信内容自身的 markdown 语义。
// 策略：HTML 注释开/闭序列实体化；行首标题/引用/代码围栏/列表标记/水平线/
// 表格行/引用定义前插零宽空格；反引号替换为同类引号防打断代码段。
// 前提：下游渲染器仍需自行 sanitize 裸 HTML（本包不处理 <img>/<script> 等标签）。
func EscapeUntrusted(s string) string {
	// 行终止符归一（第九轮审计：CommonMark 把 \r 视为行终止符——`好评\r# 标题`
	// 在渲染器侧是两行，按 \n 切分则是一行，行首判定被绕过即注入面；
	// guardx#184：U+2028/U+2029（行/段分隔符）在部分渲染器同样断行——同仓
	// websearch.sanitizeURL 的控制字符口径已收编这两个字符，行首中和的绕过
	// 形态与其同级，一并归一成 \n）
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	// guardx#409：U+0085(NEL) 与同矩阵行边界口径（textx#75/#187、promptx#196）同源——
	// 模型侧把 NEL 当行界，漏归一则行首结构标记中和被绕过。
	s = strings.ReplaceAll(s, "\u0085", "\n")
	s = strings.ReplaceAll(s, "\u2028", "\n")
	s = strings.ReplaceAll(s, "\u2029", "\n")

	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "<!--", "&lt;!--")
	s = strings.ReplaceAll(s, "-->", "--&gt;")
	s = strings.ReplaceAll(s, "`", "′")
	var b strings.Builder
	b.Grow(len(s))
	for i, line := range strings.Split(s, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		trimmed := strings.TrimLeft(line, " \t")
		inject := false
		switch {
		case strings.HasPrefix(trimmed, "#"), strings.HasPrefix(trimmed, ">"), strings.HasPrefix(trimmed, "~~~"):
			inject = true
		case len(trimmed) >= 2 && strings.Trim(trimmed, "=-") == "":
			inject = true
		case len(trimmed) >= 3 && strings.Trim(trimmed, "*_- ") == "":
			// 水平线 *** / ___ / * * *（--- 已由上一条覆盖）
			inject = true
		case strings.HasPrefix(trimmed, "|"):
			// 表格行（| --- | 伪造"汇总表"是常见注入形态）
			inject = true
		case isPipeTableLine(trimmed):
			// GFM 表格行前导 | 可选（#67）：`name | score` 与分隔行
			// `--- | ---` 同样能立表格——尤其分隔行，没有它整张伪造表
			// 都不成立，必须中和。含 " | " 的普通行误伤代价只是行首一个
			// 零宽空格（渲染不变样），与放过伪造表格的代价不可比。
			inject = true
		case strings.HasPrefix(trimmed, "[") && strings.Contains(trimmed, "]:"):
			// 引用定义 [ref]: url，可劫持后文 [text][ref] 的渲染
			inject = true
		case strings.HasPrefix(trimmed, "- "), strings.HasPrefix(trimmed, "+ "), strings.HasPrefix(trimmed, "* "),
			// tab 紧随 bullet 符号（CommonMark 合法列表项——第九轮审计：有序
			// 分支已认 tab，bullet 三分支漏了同一语义）
			(len(trimmed) > 1 && (trimmed[0] == '-' || trimmed[0] == '+' || trimmed[0] == '*') && trimmed[1] == '\t'):
			inject = true
		case isOrderedMarker(trimmed):
			inject = true
		}
		if inject {
			b.WriteString("&#8203;")
		}
		b.WriteString(line)
	}
	return b.String()
}

// EscapeUntrustedSingleLine 折叠单行 + 中和（提示词消毒习语单源，guardx#242）。
//
// # 为什么要有这个原语
//
// 「先折叠单行、再中和结构标记」是提示词消毒的固定习语，两步各治一种注入面：
//
//   - **折叠**消灭「顶格伪指令行」：不可信文本内嵌一个换行，渲染器侧就是另起
//     一行、顶格、冒充一条指令。EscapeUntrusted 只中和**行首结构标记**
//     （标题/引用/代码围栏/列表/水平线/表格行），纯文本的顶格行原样通过——
//     「顶格伪指令行」不在它的覆盖面内（websearch 的 Snippet、skillkit 的
//     Description 就是这么漏出去的）。
//   - **中和**（EscapeUntrusted）消灭 markdown/HTML 结构标记：伪造标题、
//     伪造表格、伪造代码段、伪造 HTML 注释边界。
//
// 该习语此前在族内手抄多处（toolgate/toolprior 的 sanitizePromptFragment、
// tools/websearch 的 Title 折叠、skillkit/skill 的 Name/Title 折叠），每处
// 各写一遍「Fields+Join 再 EscapeUntrusted」——第五个接入点漏抄折叠那一步，
// 残余面就开在那儿。习语该单源。
//
// # 折叠口径
//
// 连续空白（含 \r \n \t 与 Unicode 空白）折成单个空格、首尾空白去掉
// （strings.Fields + strings.Join 的等价形态）。折叠后文本里不再有换行 ⇒
// 「顶格伪指令行」不再成立；HTML 注释与反引号仍照常中和。
//
// # 与 EscapeUntrusted 的关系
//
// 本函数 = 折叠 + EscapeUntrusted。对**已折叠**的输入两者输出逐字相同
// （折叠是幂等的空操作）——既有调用点迁移过来不改字节。
func EscapeUntrustedSingleLine(s string) string {
	if s == "" {
		return s
	}
	return EscapeUntrusted(strings.Join(strings.Fields(s), " "))
}

// isPipeTableLine 无前导 | 的 GFM 表格行判定（#67）：
//   - 分隔行形态：只剩 | : - 空格（如 "--- | ---"、"---|---"、":-:|-:"）——
//     GFM 表格必须有分隔行才成立，把它中和掉，伪造的表就立不起来；
//   - 行内含 " | "（两侧带空格的管道，如 "name | score"）：GFM 的前导 |
//     与尾 | 都是可选的，这类行可作表头/表体。
//
// 无空格的 "a|b" 形态刻意不判：分隔行已被上一条覆盖（表格没有分隔行不成表），
// 而无空格竖线在正常文本（代码说明、正则）里出现频率高，误伤面大于安全收益。
func isPipeTableLine(trimmed string) bool {
	if !strings.Contains(trimmed, "|") {
		return false
	}
	if strings.Trim(trimmed, "|:-= ") == "" {
		return true // 分隔行形态（= 一并容纳，与水平线判定字符集对齐）
	}
	return strings.Contains(trimmed, " | ")
}

// isOrderedMarker 行首是否为有序列表标记（"12. xxx"）。
func isOrderedMarker(trimmed string) bool {
	i := 0
	for i < len(trimmed) && trimmed[i] >= '0' && trimmed[i] <= '9' {
		i++
	}
	return i > 0 && i+1 < len(trimmed) && (trimmed[i] == '.' || trimmed[i] == ')') &&
		(trimmed[i+1] == ' ' || trimmed[i+1] == '\t') // CommonMark 允许 tab 与 1) 形态（第九轮审计补）
}
