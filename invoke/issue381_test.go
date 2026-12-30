package invoke

import (
	"context"
	"testing"

	"github.com/oekit/pkg/errors"
)

// guardx#381：runHandler 的 panic 收编此前把 recovered 值只留在文案里，error 型
// panic 哨兵在 Chain.Do 出口 errors.Is 判 false（同文件 runStage/Do 已用 Cause 保
// 身份）。回归钉子：ErrPanic 断言与原始哨兵断言必须同时成立。
func TestIssue381HandlerPanicCauseIdentity(t *testing.T) {
	sentinel := errors.New("quota: exceeded")
	c, err := NewChain(func(context.Context, Call) (Result, error) {
		panic(sentinel)
	}, []Stage{allow("g")})
	if err != nil {
		t.Fatal(err)
	}
	_, doErr := c.Do(context.Background(), Call{Name: "t"})
	if !errors.Is(doErr, ErrPanic) {
		t.Fatalf("执行体 panic 出口应仍判 ErrPanic，实得 %v", doErr)
	}
	if !errors.Is(doErr, sentinel) {
		t.Fatalf("执行体 panic(error) 的原始哨兵应可从出口 errors.Is 到，实得 %v", doErr)
	}

	// 包裹型哨兵（fmt.Errorf %w 形态）同样可达。
	wrapped := errors.Wrap(sentinel, "外层上下文")
	c2, err := NewChain(func(context.Context, Call) (Result, error) {
		panic(wrapped)
	}, []Stage{allow("g")})
	if err != nil {
		t.Fatal(err)
	}
	_, doErr2 := c2.Do(context.Background(), Call{Name: "t"})
	if !errors.Is(doErr2, sentinel) {
		t.Fatalf("panic 携带的包裹哨兵应可追溯到内层，实得 %v", doErr2)
	}
	if !errors.Is(doErr2, ErrPanic) {
		t.Fatalf("包裹哨兵 panic 出口应仍判 ErrPanic，实得 %v", doErr2)
	}
}

// 负对照/边界：非 error 型 panic 仍归口 ErrPanic；执行体正常返回同一哨兵时
// 既有错误链不受影响。
func TestIssue381HandlerPanicNonErrorAndReturnPath(t *testing.T) {
	c, err := NewChain(func(context.Context, Call) (Result, error) {
		panic("boom")
	}, []Stage{allow("g")})
	if err != nil {
		t.Fatal(err)
	}
	_, doErr := c.Do(context.Background(), Call{Name: "t"})
	if !errors.Is(doErr, ErrPanic) {
		t.Fatalf("字符串 panic 应归口成 ErrPanic，实得 %v", doErr)
	}

	sentinel := errors.New("quota: exceeded")
	c2, err := NewChain(func(context.Context, Call) (Result, error) {
		return Result{}, sentinel
	}, []Stage{allow("g")})
	if err != nil {
		t.Fatal(err)
	}
	_, doErr2 := c2.Do(context.Background(), Call{Name: "t"})
	if !errors.Is(doErr2, sentinel) {
		t.Fatalf("执行体正常返回哨兵应原样透传，实得 %v", doErr2)
	}
}
