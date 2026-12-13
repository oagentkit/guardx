// fault_test.go —— 后端选路的故障注入。
//
// 本文件只钉一条纪律在选路里的方向：**沉默按最弱**。一个没有声明预算
// 能力的后端，不能因为「它没说不行」而拿到要求内存兜底的作业——即使它的
// 隔离档位最弱（排序上会先被选中）。
package backend

import (
	"testing"

	kerrors "github.com/oekit/pkg/errors"

	"github.com/oagentkit/guardx/sandbox"
)

// TestFaultSilentBudgetCannotWinOnWeakestIsolation 故障注入：要求内存兜底，
// 而候选里有一个只声明最弱隔离、对预算**沉默**（不实现 Capable）的后端，
// 以及一个能兜住预算但隔离档位更强的后端。
//
// 期望失败形态（坏实现必红）：
//   - 把沉默当满足 ⇒ 选中 silent（它排序最前）⇒ 作业跑在兜不住内存的后端上；
//   - 只按隔离筛、忽略预算 ⇒ 同上。
//
// 正确形态：silent 被 ErrSilent 拒，capable 是唯一满足者；降级路径不存在。
func TestFaultSilentBudgetCannotWinOnWeakestIsolation(t *testing.T) {
	// silent 最弱（none）但不声明 Capable；capable 档位更强（container）且自报兜得住内存。
	silent := &stub{id: "silent", iso: IsolationNone}
	capable := &stubCap{stub: &stub{id: "capable", iso: IsolationContainer}, capOK: true}
	spec := Spec{Budget: sandbox.Budget{MaxMemory: 1}}

	t.Run("只有沉默后端 ⇒ 拒绝，不降级", func(t *testing.T) {
		r := &Registry{}
		if err := r.Register(silent); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Resolve(spec); !kerrors.Is(err, ErrNoBackend) {
			t.Fatalf("沉默后端不得被选中：应报 ErrNoBackend，实得 %v", err)
		}
	})

	t.Run("沉默者最弱也不得压过满足者", func(t *testing.T) {
		r := &Registry{}
		for _, b := range []Backend{capable, silent} { // 登记顺序刻意把 capable 放前
			if err := r.Register(b); err != nil {
				t.Fatal(err)
			}
		}
		got, err := r.Resolve(spec)
		if err != nil {
			t.Fatalf("存在满足者时不应拒绝: %v", err)
		}
		if got.ID() != "capable" {
			t.Fatalf("沉默后端（%s）不得因最弱而被选中——它是唯一兜不住内存的候选", got.ID())
		}
	})
}
