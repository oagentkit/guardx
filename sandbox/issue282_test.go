package sandbox_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/oagentkit/guardx/sandbox"
)

// TestFSFenceRejectsUnresolvableTailComponent 尾段组件「存在但 Lstat 不可解析」
// （权限 0000 / ENOTDIR）必须 fail-closed 为 ErrFenceInvalid（guardx#282）。
func TestFSFenceRejectsUnresolvableTailComponent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root 下 chmod 0000 不拦 Lstat")
	}
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sub, "link")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sub, 0o755) })

	f, err := sandbox.NewFSFence(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.Resolve(link)
	if err == nil {
		t.Fatalf("Lstat 权限拒绝的尾段组件应按契约拒判，实得放行 %q", got)
	}
	if !errors.Is(err, sandbox.ErrFenceInvalid) {
		t.Fatalf("期望 ErrFenceInvalid，实得 %v", err)
	}
}

// TestFSFenceRejectsENOTDIRTailComponent 中段是普通文件（ENOTDIR）同样拒判。
func TestFSFenceRejectsENOTDIRTailComponent(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := sandbox.NewFSFence(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.Resolve(filepath.Join(file, "child"))
	if err == nil {
		t.Fatalf("ENOTDIR 尾段组件应拒判，实得放行 %q", got)
	}
	if !errors.Is(err, sandbox.ErrFenceInvalid) {
		t.Fatalf("期望 ErrFenceInvalid，实得 %v", err)
	}
}

// TestFSFenceAllowsNonexistentTail 尚不存在的尾段（写新文件）不受影响。
func TestFSFenceAllowsNonexistentTail(t *testing.T) {
	root := t.TempDir()
	f, err := sandbox.NewFSFence(root)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.Resolve(filepath.Join(root, "a", "b", "new.txt"))
	if err != nil {
		t.Fatalf("不存在的尾段应允许文本拼回: %v", err)
	}
	if want := filepath.Join(f.Root(), "a", "b", "new.txt"); got != want {
		t.Fatalf("落地路径=%q，want %q", got, want)
	}
}
