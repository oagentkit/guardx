package backend

import (
	"testing"

	kerrors "github.com/oekit/pkg/errors"
)

// Register 对 typed-nil Backend 必须返回 ErrBadBackend，不得在 b.ID() 上
// panic（与 sandbox.isNilProvider / invoke.isNilStage 同判据）。
func TestRegistryRegisterRejectsTypedNilBackend(t *testing.T) {
	var b *stub
	err := (&Registry{}).Register(b)
	if !kerrors.Is(err, ErrBadBackend) {
		t.Fatalf("typed-nil Backend 应报 ErrBadBackend，实得 %v", err)
	}
}

// Spec.SatisfiedBy 对 typed-nil Backend 必须返回 ErrSilent，不得在
// b.Isolation() 上 panic——「没有可判定的后端」与 nil 同一条路径。
func TestSpecSatisfiedByRejectsTypedNilBackend(t *testing.T) {
	var b *stub
	err := (Spec{}).SatisfiedBy(b)
	if !kerrors.Is(err, ErrSilent) {
		t.Fatalf("typed-nil Backend 应报 ErrSilent，实得 %v", err)
	}
}
