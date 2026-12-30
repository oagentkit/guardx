package invoke

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"reflect"
	"time"

	"github.com/oekit/pkg/errors"
)

// Call 一次工具调用的统一契约。
//
// 刻意**不**携带任何框架类型（如 policy.Op）：本包与 policy/toolegate 无耦合，
// 审计语义由各 Stage 自己从 Name/Server/Args 读，跨包的判定口径不互相污染。
type Call struct {
	Name   string // 工具名，必填；空名按拒绝处理
	Server string // 来源标识（如 MCP server 名），单工具场景可空
	Caller string // 调用者标识（agent 名 / 环节名），供审计定位
	Args   string // 参数原文（通常是 JSON 文本），按次静态可判
}

// Result 统一出参。Text 与 Structured 至多其一有值，出参类型由 Handler 自决。
type Result struct {
	Text       string
	Structured json.RawMessage
	// Outcome 执行体自己的动作层结论（可选）：「事情做没做」。
	//
	// nil ⇒ 未声明 ⇒ 按「执行了」处理，保持既有调用方行为不变。
	// 声明了就由链原样抄进 Record（见 Record.Outcome），让留痕能回答
	// 「这次到底动了没有」——那是门禁层回答不了的问题（门禁只知道 capability
	// 与 confirm 标志，命令是什么只有工具知道）。
	Outcome *Outcome
}

// Handler 真正的执行体——链的终点，也是链唯一持有的执行入口。
//
// 契约：Handler 不得把 ctx 之外的可变状态当成请求无关的；跨调用共享状态由调用方
// 自己负责同步。本包不替 Handler 加锁（那是执行体的事，不是链的事）。
//
// 执行体若在内部拒绝了这次动作、或做了一次演练（两者都以**成功返回**结束），
// 必须由它自己在 Result.Outcome 里声明：门禁能看见的只有 capability 与 confirm
// 标志，命令是什么只有执行体知道。门禁替它猜是不行的——猜错的方向恰恰是
// 审计唯一要回答的那个问题。
type Handler func(ctx context.Context, c Call) (Result, error)

// Verdict 一环的判定结论。
type Verdict struct {
	Allow  bool   // 放行进下一环 / 拒绝收口
	Reason string // 结论依据，供审计留痕；拒绝时必填
	// Retryable 该拒绝是否值得重试。默认 false —— 认不出的否定一律不可重试：
	// 不存在的东西不会因为重试而出现，退避只会把一次策略否定变成无穷重试。
	Retryable bool
}

// Stage 链上的一环。
//
// 返回约定（两条都重要）：
//   - (Verdict, nil)：按 Verdict 判定；
//   - (Verdict, error)：**按拒绝处理**，链立刻收口。原因为空时用错误本身兜底。
//
// error 不被当作「这环管不着，跳过」——那会让一次故障的门禁静默变成不设防。
type Stage interface {
	Name() string
	Check(ctx context.Context, c Call) (Verdict, error)
}

// StageFunc 把普通函数适配成 Stage，便于宿主快速拼一条链而不必为每环声明类型。
type StageFunc struct {
	// StageName 该环的名字，进审计留痕；空串按 "unnamed" 记录（不留空是因为
	// 「哪一环拒的」正是审计要回答的问题，空名等于这个问题没有答案）。
	StageName string
	Fn        func(ctx context.Context, c Call) (Verdict, error)
}

// Name 实现 Stage。
func (s StageFunc) Name() string {
	if s.StageName == "" {
		return "unnamed"
	}
	return s.StageName
}

// Check 实现 Stage；Fn 为 nil 视为拒绝（配漏一环应当拒绝，不该放行）。
func (s StageFunc) Check(ctx context.Context, c Call) (Verdict, error) {
	if s.Fn == nil {
		return Verdict{}, errors.New("invoke: 门禁环未装配判定函数")
	}
	return s.Fn(ctx, c)
}

// 哨兵错误。用 oekit/pkg/errors（与全家族一致），调用方用 errors.Is 判定。
var (
	// ErrNoHandler 构造链时未给执行体。
	ErrNoHandler = errors.New("invoke: 链必须持有执行体")
	// ErrEmptyName 空工具名。空名无法定位、无法审计，按拒绝而非放行。
	ErrEmptyName = errors.New("invoke: 工具名为空")
	// ErrStageFailed 门禁环自身报错，按拒绝收口。
	ErrStageFailed = errors.New("invoke: 门禁环判定失败")
	// ErrPanic 门禁环或执行体 panic，已被 recover 并转成错误。
	ErrPanic = errors.New("invoke: 调用过程中 panic")
)

// DenyError 一次被门禁拒绝的调用。带是哪一环拒的、为什么、值不值得重试，
// 让调用方不必靠解析错误字符串做重试决策。
type DenyError struct {
	Stage     string // 拒绝的环节名，"precondition" 表示链前校验拒的
	Tool      string
	Reason    string
	Retryable bool
	// Cause 阶段报错/panic 的原始错误。为 nil 表示这是一次正常判定得出的拒绝，
	// 而不是「这一环自己出问题了」——两者对调用方的处置完全不同。
	Cause error
}

// Error 实现 error。
func (e *DenyError) Error() string {
	return "invoke: 拒绝调用 " + e.Tool + "（" + e.Stage + "：" + e.Reason + "）"
}

// Unwrap 让 errors.Is 同时能命中「归口错误」与「原始错误」。
//
// 归口错误（ErrStageFailed、ErrEmptyName）与原始错误都要能命中：调用方一要分清
// 「策略拒绝」与「门禁自己坏了」（处置不同），二要能顺着链路挖到根因，
// 三要能分清「压根没有可判定的对象」（空名）与「某环拒了我」。
func (e *DenyError) Unwrap() []error {
	if e.Stage == stageInternal {
		if e.Cause != nil {
			return []error{ErrStageFailed, e.Cause}
		}
		return []error{ErrStageFailed}
	}
	if e.Cause != nil {
		return []error{e.Cause}
	}
	return nil
}

const (
	// stagePrecondition 链前校验（空名）所属的虚拟环节名。
	stagePrecondition = "precondition"
	// stageInternal 阶段自身报错 / panic 的归口环节名。
	stageInternal = "internal"
	// stageNil 环节根本没装配上（nil）时在留痕里的名字。
	stageNil = "nil"
)

// Retryable 判断一个错误是否值得重试。
//
// 认不出的错误一律 false（fail-closed）：门禁两类结局的差别只在「是否可恢复」上，
// 猜错的代价不是少重试一次，而是不停重复一个永远不会成功的调用。
func Retryable(err error) bool {
	var de *DenyError
	if errors.As(err, &de) {
		return de.Retryable
	}
	return false
}

// StageResult 单环的判定留痕。
type StageResult struct {
	Stage    string
	Allow    bool
	Reason   string
	Duration time.Duration
}

// Record 一次调用的完整留痕。
//
// 不变式：**任何结局都恰好一条**——放行、拒绝、阶段报错、执行体报错、panic。
// 「有一条」和「只有一条」同样重要：多一条会让审计把同一次调用算成两次，
// 少一条则等于这次调用没发生过。
//
// 一条留痕里有**两层结论**（门禁层 / 动作层），缺一层审计就答不全问题：
// Allowed / Err 是门禁层结论（是否放行到达了执行体 / 收口原因），
// Outcome 是动作层结论（事情做没做）。见 Outcome 的说明。
//
// 动作层里另有**第三问**：命令到底发出去没有（Delivery）——「会重复执行 =
// 危险」的命令类工具靠它区分「没投递」（重试安全）与「可能已投递」（永不重放）。
// 它同样由执行体声明、链原样带进留痕，经 DeliveryOf 读；独立一列，
// 与 Allowed / Acted 互不推导。见 Delivery 的说明。
type Record struct {
	Call   Call
	Stages []StageResult
	// Allowed 是否真的到达了执行体（#73）：**到达即置位，与执行成败无关**——
	// 「已到达但出错」（副作用已施加、回包失败）是审计上最危险的结局，
	// 记成「未放行」会让读者以为门禁拦下了它。成败由 Err 表达：
	// Allowed=true 且 Err!=nil 即「执行体跑过但失败」。
	Allowed bool
	// Outcome 动作层结论：执行体自己声明的「事情做没做」，原样抄自 Result.Outcome。
	//
	// nil ⇒ 执行体未声明 ⇒ 按「执行了」处理。
	// 它与 Allowed 分属两层事实：Allowed 说的是门禁判了什么，Outcome 说的是
	// 事情做没做——执行体确实被到达了、门禁也确实放行了，但它可能自己拒了或只是演练。
	Outcome  *Outcome
	Err      error         // 收口原因，nil 即放行成功
	Duration time.Duration // 整链耗时
	OutBytes int           // 出参字节数（Text + Structured），留痕用
}

// Refused 报告执行体是否拒绝了本次动作（nil 安全）。
//
// 与 DryRun 必须分开读：把演练记成拒绝，是在审计唯一要回答的问题上造假警报。
func (r Record) Refused() bool {
	return r.Outcome != nil && r.Outcome.Refused != ""
}

// DryRun 报告本次是否为演练（nil 安全）。演练不是拒绝，是调用方要的行为。
func (r Record) DryRun() bool {
	return r.Outcome != nil && r.Outcome.DryRun
}

// Acted 报告这次调用在动作层上是否真的动了手。
//
// 判定表：
//
//   - Outcome != nil ⇒ 按执行体的声明判（声明优先）：拒绝 ⇒ false，演练 ⇒ false。
//   - Outcome == nil ⇒ 未声明：按 Allowed 兜底——门禁拦下（Allowed=false）⇒
//     没动；到达过执行体（Allowed=true）⇒ 动了（#73 保守化：哪怕收口带错，
//     执行体已经跑过，副作用可能已施加，审计面宁可记「动了」也不记「没动」）。
//
// 「声明优先」是关键：执行体说自己做了什么，就以它为准——只有它没说时，
// 才由链按收口结果兜底。否则「执行体动了手但回包失败」这类结局会被链
// 改写成「没动」，把执行体的事实覆盖成链的猜测。
func (r Record) Acted() bool {
	if r.Outcome != nil {
		return r.Outcome.Acted()
	}
	return r.Allowed
}

// ChainOption 链构造选项。
type ChainOption func(*Chain)

// WithRecorder 挂统一调用留痕。f 为 nil 时不挂（不留痕是显式选择，不是默认）。
func WithRecorder(f func(Record)) ChainOption {
	return func(c *Chain) { c.onRecord = f }
}

// Chain 不可绕过的调用链。
//
// 构造后不可变：stages 只读、handler 私有、没有取回裸 handler 的方法。
// 因此并发下多调用共享一条链是安全的，不需要额外同步。
type Chain struct {
	handler  Handler
	stages   []Stage
	onRecord func(Record)
}

// NewChain 构造调用链。handler 按值收进私有字段，此后不再对外暴露——
// 这是「不可绕过」的全部机制：绕过代码写不出来，而不是靠文档说不要这么写。
//
// handler 为 nil 直接构造失败：返回一个「空转的链」比构造失败危险得多，
// 因为它看起来能用。
func NewChain(handler Handler, stages []Stage, opts ...ChainOption) (*Chain, error) {
	if handler == nil {
		return nil, ErrNoHandler
	}
	c := &Chain{
		handler: handler,
		stages:  make([]Stage, len(stages)),
	}
	copy(c.stages, stages)
	for _, o := range opts {
		if o != nil {
			o(c)
		}
	}
	return c, nil
}

// Stages 返回已装配的环节名（只读快照，调试与自检用）。
//
// 刻意**不**返回 Stage 本身或 handler：任何能把执行体交出去的出口，
// 都是给绕过留的门。环节名经 stageName 取（nil/typed-nil 兜底）——这条
// 只读出口是调试与自检的路径，不得因一环装配漏了（guardx#163）而猝死。
func (c *Chain) Stages() []string {
	out := make([]string, len(c.stages))
	for i, s := range c.stages {
		out[i] = stageName(s)
	}
	return out
}

// EvaluateStages 按序求值判定环：全部通过返回 nil；任一环拒绝、或环自身出错
// （返回 error 或 panic），返回归口后的 *DenyError。
//
// 它存在的唯一理由是让**环语义只有一份**。Chain.Do 与任何「执行体不归自己管」的
// 调用方都调它，而不是各自再排一遍环。典型场景是程序化编排：模型写的一段代码在
// 沙箱里跑，代码里的 host.<tool>() 调宿主工具——那种执行体必须跑在沙箱绑定闭包里
// （写回预算记账、追加调用账目、打断 VM），压根没法交给 Chain.Do，于是最容易
// 长出一份「自己排的环」。
//
// 复制一份环的代价不是代码重复，是**漂移**：环 panic 与环报错的归口环节名
// （stageInternal）和 Cause 都是包内未导出常量，下游既不能引用也不能可靠复制
// （硬编码字符串等于与实现耦合），一旦漏掉，「这环自己崩了」就会被谎报成
// 「这环正常拒绝了」——调用方于是去修策略，而真正该修的是守卫代码。
//
// 不持有执行体，因此不构成绕过链的出口：绕过需要 Handler，而 Handler 只有
// NewChain 内部拿得到，Chain 也不提供取回方法。返回类型只有 error，
// 环节与执行体都出不来。
//
// 空工具名同样按拒绝处理，与 Chain.Do 一致：空名没有可判定的对象，
// 门禁不该对它乐观放行。
func EvaluateStages(ctx context.Context, stages []Stage, call Call) error {
	_, err := evaluateStages(ctx, stages, call)
	return err
}

// evaluateStages 环求值本体：同时给出分环留痕与收口错误。
//
// 留痕与结论必须同源：分环耗时与判定结果只在这一处测一次。拆成两处就得让某一处
// 重跑一遍环来补数据——对着有副作用的环（计费、配额、留痕）重跑，等于把一次
// 调用判成两次，正是 Record「任何结局都恰好一条」要防的事。
func evaluateStages(ctx context.Context, stages []Stage, call Call) ([]StageResult, error) {
	// 链前校验：空名无法定位与审计，门禁不对空名乐观放行。
	// Cause 挂上 ErrEmptyName，是为了让「压根没有可判定的对象」也能被 errors.Is 认出来，
	// 否则调用方只能靠比对 Reason 文本——那正是本包要消灭的判定方式。
	if call.Name == "" {
		reason := ErrEmptyName.Error()
		return []StageResult{{Stage: stagePrecondition, Reason: reason}},
			&DenyError{
				Stage: stagePrecondition, Tool: call.Name, Reason: reason, Cause: ErrEmptyName,
			}
	}

	var trace []StageResult
	for _, s := range stages {
		// 取名在 runStage 的 recover 面内（guardx#163）：包级承诺是
		// 「Stage 或 Handler panic 时被 recover」，取名期的 panic 不该是例外。
		// 环报错/panic 之后仍要能说出「是哪一环」——名字由 runStage 一并回传。
		st := time.Now()
		name, v, err := runStage(ctx, s, call)
		elapsed := time.Since(st)
		if err != nil {
			trace = append(trace, StageResult{Stage: name, Reason: err.Error(), Duration: elapsed})
			return trace, err
		}
		trace = append(trace, StageResult{
			Stage: name, Allow: v.Allow, Reason: v.Reason, Duration: elapsed,
		})
		if !v.Allow {
			return trace, &DenyError{
				Stage: name, Tool: call.Name, Reason: v.Reason, Retryable: v.Retryable,
			}
		}
	}
	return trace, nil
}

// stageName 取环节名，对 nil 与 typed-nil 环节兜底。
//
// nil 环节不是「没有这一环」，而是一环装配漏了：跳过它等于把一次故障静默降级成
// 不设防；而直接调 s.Name() 又会在 runStage 的 recover **之外**再 panic 一次——
// 一次接线失误升级成编排进程猝死，正是本包 doc 承诺不发生的事。
//
// typed-nil（接口里装着 nil 指针，`var p *MyStage; stages = append(stages, p)`
// 是 Go 里极常见的接线写法）是同一类装配失误的另一个形态：s == nil 为 false，
// 直接 s.Name() 在值接收者方法上要解引用 nil 指针 ⇒ panic 逃逸到编排进程
// （guardx#163）。一并兜成 stageNil——它同样是「一环装配漏了」。
func stageName(s Stage) string {
	if isNilStage(s) {
		return stageNil
	}
	return s.Name()
}

// isNilStage 报告环节是否为 nil 或 typed-nil（接口值非 nil、但装的是 nil 指针）。
// 只认指针形态：其余 nilable 形态（map/slice/func…）要实现 Stage 得挂方法，
// 其值接收者方法在 nil 上不产生调用点解引用，取名不会在调用点 panic。
func isNilStage(s Stage) bool {
	if s == nil {
		return true
	}
	rv := reflect.ValueOf(s)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

// Do 执行一次调用：逐环判定，全部通过才到达执行体。
//
// 无论结局如何都恰好产出一次留痕。返回的 error 在拒绝时是 *DenyError，
// 调用方用 Retryable(err) 决定退避与否，不必解析错误文本。
//
// 顶层还有一道 recover（guardx#163）：runStage/runHandler 兜住环与执行体，
// stageName 兜住取名，但任何**未预料**的 panic 仍可能从中间代码逃逸——
// 逃逸时留痕的 defer 照跑，rec.Err 却还是 nil，一次「崩了」会被伪造成
// 「未放行、无错误」的正常门禁拒绝，审计面完全失真。这里把最后逃出的
// panic 也归口成 *DenyError，让留痕的 Err 说真话。
func (c *Chain) Do(ctx context.Context, call Call) (res Result, err error) {
	start := time.Now()
	rec := Record{Call: call}
	// 用命名返回值捕获收口原因：留痕里少了 Err 的失败记录，读起来和成功记录没区别，
	// 而「为什么停」正是审计要回答的第一个问题。
	defer func() {
		if r := recover(); r != nil {
			res = Result{}
			err = &DenyError{
				Stage:  stageInternal,
				Tool:   call.Name,
				Reason: "编排 panic：" + panicReason(r),
				Cause:  asError(r),
			}
		}
		rec.Err = err
		rec.Duration = time.Since(start)
		if c.onRecord != nil {
			c.onRecord(rec)
		}
	}()

	// 环判定与「程序内调用」共用同一份语义（见 EvaluateStages）：
	// 链自己不再持有一份环循环，就没有两份可以漂移。
	rec.Stages, err = evaluateStages(ctx, c.stages, call)
	if err != nil {
		return Result{}, err
	}

	res, err = runHandler(ctx, c.handler, call)
	// 到达执行体是既成事实（#73）：Allowed 在 runHandler 返回后立即置位，
	// 与成败无关——「已到达但出错」（副作用已施加、回包失败）被记成
	// 「未放行」是审计面的系统性误报。成败由 Err 表达。
	rec.Allowed = true
	// 动作层结论先抄进留痕，再看错误：即使下面要丢弃 Result（错误路径返回零值），
	// 留痕里也必须留着「执行体说了什么」——否则「工具自己拒了、但它用的是 error
	// 返回」这一类结局在审计面仍退化成「执行了」。
	rec.Outcome = res.Outcome
	if err != nil {
		return Result{}, err
	}
	rec.OutBytes = len(res.Text) + len(res.Structured)
	return res, nil
}

// runStage 跑一环（先取名、再判定），把 panic 转成错误，回传环节名。
//
// 取名放在 recover 面**之内**（guardx#163）：stageName 兜住了 nil/typed-nil，
// 但 Name() 自身仍可能 panic——包级承诺是「Stage 或 Handler panic 时被
// recover」，取名期不该是例外。名字在取名前预置 stageNil：取名自己炸了，
// 留痕仍能说出「这一环根本没名字」而不是把 panic 再抛出去。
//
// recover 在这里而不是散落各处，是本包的核心价值之一：工具执行一旦被搬出主流程
// （后台服务、worker、子进程），原本包在宿主进程里的 recover 就不在了。
// 链是唯一还在的进程内边界，所以它必须兜住。
func runStage(ctx context.Context, s Stage, call Call) (name string, v Verdict, err error) {
	name = stageNil
	defer func() {
		if r := recover(); r != nil {
			v = Verdict{}
			err = &DenyError{
				Stage:  stageInternal,
				Tool:   call.Name,
				Reason: "门禁环 panic：" + panicReason(r),
				Cause:  asError(r),
			}
		}
	}()
	name = stageName(s)
	v, err = s.Check(ctx, call)
	if err != nil {
		// 阶段报错必须**归口成 DenyError** 再抛出去：裸透传会让调用方拿到一个
		// 无归属的错误，既不知道是哪一环拒的，也不知道该不该重试——两样都要靠猜。
		return name, Verdict{}, &DenyError{
			Stage:  stageInternal,
			Tool:   call.Name,
			Reason: err.Error(),
			Cause:  err,
		}
	}
	return name, v, nil
}

// runHandler 跑执行体，把 panic 转成错误（理由同 runStage）。
//
// 收编口径对齐 runStage/Do（guardx#381）：recovered 值是 error 时其身份不得被
// 文案拍平——原始哨兵与 ErrPanic 同挂一条链（errors.Join），出口 errors.Is
// 对两者都判真；非 error 值（字符串等）没有身份可保，仍只挂 ErrPanic。
func runHandler(ctx context.Context, h Handler, call Call) (res Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res = Result{}
			cause := ErrPanic
			if e, ok := r.(error); ok {
				cause = stderrors.Join(ErrPanic, e)
			}
			err = errors.Wrap(cause, "执行体 panic："+panicReason(r))
		}
	}()
	return h(ctx, call)
}

// stageDuration 占位已移除：分环耗时在 Do 的循环里按真实墙钟测量。

func panicReason(r any) string {
	switch v := r.(type) {
	case error:
		return v.Error()
	case string:
		return v
	default:
		return "未知"
	}
}

// asError 把 panic 值转成 error，供 errors.Is/As 顺着链路挖到根因。
// panic 值未必是 error（可能是裸字符串甚至任意值），不能直接塞进 Cause。
func asError(r any) error {
	if e, ok := r.(error); ok {
		return e
	}
	return errors.New(panicReason(r))
}
