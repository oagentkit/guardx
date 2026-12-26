// 策略变更订阅：把「换过没有」从**可查询**变成**可响应**。
//
// # 为什么在代次之上还要这一层
//
// policy.go 已经把策略并成单指针、每次交换递增代次，代次变化说明「换过」。但代次
// 只是**信号**：调用方得自己起一个轮询循环，前后各取一次代次比对。轮询有三件它
// 解决不了的事——
//
//   - 空转期仍在读全局状态，每个订阅者一份重复读取；
//   - 两次轮询之间若换了两次，只能看出「变了」，看不出「变成了什么」，要拿内容
//     仍得再取一次快照，而那一刻可能又变了；
//   - 代次单调只保证「不漏掉发生过变更」，不保证「每一代都被谁记下过」。
//
// 订阅把这件事一次做完：变更发生的**那一刻**由写侧直接把新快照推到订阅者手上，
// 收到即所见，不靠事后比对推断。
//
// # 订阅表的机制不在本文件
//
// 「快照式替换的订阅表 + 铸造句柄 + 锁外通知 + 回调 panic 隔离」这套机制在
// internal/subhub，与 pii、guardset 共用**同一份实现**。
//
// 它此前在 goagent-kernel 有三份近乎逐字相同的副本，每份的包头都写着「与 netguard 的
// notifyPolicy 同款」——**交叉引用本身就是重复的自白**。代价不在多写百来行，
// 而在这是一段并发正确性代码（copy-on-write 发布、句柄单调、通知在锁外、
// 回调 panic 隔离）：只要有一份先被修，另外两份不会跟着改，同一个不变量于是
// 在三个包里有三种成色，而失效形态是**偶发漏通知 / 偶发误留订阅**——不红不报，
// 只在长跑进程里慢慢显形。
//
// 本文件因此只剩两件事：**本包的语境**（下面两条纪律）与**语义判定**
// （fn 为 nil 怎么报、报什么）。
//
// # 为什么订阅者 panic 不得影响策略面
//
// 一次成功的交换**已经落地**，此时让某个订阅者抛异常就把整次变更说成「交换失败」，
// 等于把已经发生的事实改写成没发生——而这恰恰是本文件要消灭的那类失效。故逐个
// recover，让其余订阅者继续收到通知（实现见 subhub.Invoke）。
//
// 另一条同源的纪律：订阅者回调里再调 SetPolicy 是**允许**的（无锁，不会自锁），
// 但那会再触发一轮通知，递归深度由订阅者自己收敛，本包不做环检测。
//
// # 为什么句柄是本包自己的类型而不是 subhub.Handle 的别名
//
// 别名会让 netguard.Subscription 与 pii.Subscription 变成**同一个类型**：把 pii
// 的句柄传给 Unsubscribe 将编译通过，然后静默什么也不注销。句柄各自定义成独立
// 命名类型（底层仍是 uint64），跨包误用仍是编译错误——这正是句柄存在的意义
// （「这次注销是不是我登记的那一次」），别名把它抹掉了。转换只发生在调用 subhub 处。
//
// # 通知顺序：并发写侧下代次必须单调不回退（issue #276）
//
// CAS 决定了「哪一代成为当前」，但不决定**通知到达订阅者的顺序**：写侧 A 在
// CAS 成功后、notify 之前被抢占，写侧 B 完成下一代 CAS 并先通知，随后 A 才把
// 旧一代推出来——订阅者会先看到 gen N+1 再看到 gen N，「收到即所见」当场失效。
// 每个订阅者因此有一个**单调投递门**（policySubscriber.deliver，与 pii#296 同款）：
//
//   - 比已投递代次更旧的通知直接丢弃（它已经被更新的一代取代）；
//   - 投递进行中到达的通知记为 pending，只保留代次最大的那一份，由当前投递者
//     在回调返回后补投——并发变更因此可能**合并**为最新一代，但绝不会回退；
//   - 回调在锁外执行（投递门只保护自己的状态），回调里再 SetPolicy 仍安全：
//     重入的通知进 pending，不会自锁。

package netguard

import (
	"sync"

	"github.com/oekit/pkg/errors"

	"github.com/oekit/pkg/subhub"
)

// Subscription 订阅句柄，传给 Unsubscribe 注销。0 表示无效。
type Subscription uint64

// ErrNilSubscriber 订阅回调为空。
//
// 登记一个必然 panic 的订阅者毫无意义，故直接报错并返回零句柄：调用方能**凭返回值**
// 知道订阅没生效，而不是等到第一次变更时才发现「原来一直没跟上」。
//
// 判在**本包**而不是 subhub：三个使用方各有自己的哨兵与语境文案，共用一个会让
// `errors.Is(err, netguard.ErrNilSubscriber)` 这类既有调用点判定链断掉。
var ErrNilSubscriber = errors.New("扩展策略订阅回调为空")

// subs 策略变更订阅表。零值可用（subhub.Registry 的零值就是「空表 + 0 号已占用」）。
var subs subhub.Registry[*Policy]

// policySubscriber 单个订阅者的**单调投递门**（机制说明见文件头）。
//
// 零值不可用之外的部分都由 Subscribe 构造；fn 非 nil 由 ErrNilSubscriber 保证。
type policySubscriber struct {
	fn    func(*Policy)
	floor uint64 // 登记时看到的代次；更旧的通知是历史，丢弃

	mu         sync.Mutex
	busy       bool    // 本订阅者的回调正在执行
	seen       bool    // 是否已投递过至少一份
	last       uint64  // 已投递的最大代次
	pending    *Policy // 投递期间到达的最新快照
	hasPending bool
}

// deliver 单调投递一份快照：旧代丢弃，并发到达者合并为最新一份。
//
// 回调在 mu 之外执行——回调里再 SetPolicy 会重入本函数，此时 busy=true，
// 新快照进 pending 并立即返回，由外层投递循环在回调返回后补投；不会自锁。
func (s *policySubscriber) deliver(p *Policy) {
	s.mu.Lock()
	if s.busy {
		s.queueLocked(p)
		s.mu.Unlock()
		return
	}
	s.busy = true
	for {
		if !s.acceptLocked(p) {
			if !s.hasPending {
				s.busy = false
				s.mu.Unlock()
				return
			}
			p = s.pending
			s.hasPending = false
			continue
		}
		s.last, s.seen = p.Generation(), true
		s.mu.Unlock()
		subhub.Invoke(s.fn, p)
		s.mu.Lock()
		if !s.hasPending {
			s.busy = false
			s.mu.Unlock()
			return
		}
		p = s.pending
		s.hasPending = false
	}
}

// acceptLocked 判这份快照是否值得投递（调用方持 mu）。
func (s *policySubscriber) acceptLocked(p *Policy) bool {
	if p.Generation() < s.floor {
		return false
	}
	return !s.seen || p.Generation() > s.last
}

// queueLocked 记下投递期间到达的最新快照（只保留代次最大者）。
func (s *policySubscriber) queueLocked(p *Policy) {
	if s.hasPending && p.Generation() <= s.pending.Generation() {
		return
	}
	s.pending, s.hasPending = p, true
}

// Subscribe 登记一个策略变更订阅者，返回句柄与是否成功。
//
// # 为什么注册完立刻回调一次当前快照
//
// 不这么做，订阅者对「现在生效的是什么」一无所知，要等到下一次变更才知道。热重载
// 跑在长生命周期进程里的典型形态恰恰是「注册完之后很久没有下一次变更」，于是订阅者
// 带着一个从没填过的视图上线——比没有订阅更危险，因为它以为自己已经跟上了。
//
// # 立即回调与登记的次序：可合并，但绝不漏掉一代
//
// 立即回调先于登记执行（此时本订阅者还不在通知名单里，绝不会与并发通知交错），
// 登记后再读一次当前快照：若这段时间里发生过变更，再补投一次最新的那一代。
// 登记之后发生的变更由 notifyPolicy 正常送达。于是「取快照 → 登记」窗口内的
// 变更不会漏，而并发变更可能**合并**为最新一代（单调投递门的选择，见文件头）。
//
// 立即回调同样在锁外调用、panic 同样被 recover，与变更通知完全一致。
func Subscribe(fn func(*Policy)) (Subscription, error) {
	if fn == nil {
		return 0, ErrNilSubscriber
	}
	// floor 是登记时看到的代次：比它更旧的通知是登记前的历史，投递门直接丢弃。
	sub := &policySubscriber{fn: fn, floor: PolicyGeneration()}
	p := CurrentPolicy()
	sub.deliver(p) // 立即回调（尚未登记，不会与并发通知交错）
	h := Subscription(subs.Add(sub.deliver))
	if cur := CurrentPolicy(); cur.Generation() > p.Generation() {
		sub.deliver(cur) // 补上「取快照 → 登记」窗口内的变更
	}
	return h, nil
}

// Unsubscribe 注销订阅。重复注销同一句柄是安全的空操作。
//
// 有了它，订阅者才能在长生命周期场景下解绑：否则回调闭包连同它捕获的一切
// （宿主对象、配置缓存）会被订阅表永久留住，而这条泄漏不会自己显形。
func Unsubscribe(h Subscription) {
	subs.Remove(subhub.Handle(h))
}

// notifyPolicy 把新快照推给全部订阅者。**由写侧在交换落地之后、锁外调用。**
//
// 遍历的是一次快照：并发增删订阅者不会让本次通知看到半张名单，且同一次变更对每个
// 订阅者送出的都是**同一份**策略——与「不可撕裂读」同源。
func notifyPolicy(p *Policy) {
	subs.Notify(p)
}
