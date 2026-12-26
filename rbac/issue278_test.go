package rbac_test

import (
	"testing"

	"github.com/oagentkit/guardx/rbac"
)

// TestSnapshotSeparatorEscaping 含逗号/等号/换行的 role/perm 不得与其它矩阵
// 撞出同一指纹，且任何增删改都改变指纹（guardx#278）。
func TestSnapshotSeparatorEscaping(t *testing.T) {
	a := rbac.Matrix{"a": {"b,c"}}
	b := rbac.Matrix{"a": {"b", "c"}}
	if a.Snapshot() == b.Snapshot() {
		t.Fatalf("不同矩阵撞出同一指纹: %q", a.Snapshot())
	}

	// 角色名含等号 / 换行，能力词含换行 / 反斜杠 / 等号：两两不得碰撞。
	matrices := []rbac.Matrix{
		{"a=b": {"c"}},
		{"a": {"b=c"}},
		{"a\nb": {"c"}},
		{"a": {"b\nc"}},
		{"a": {"b,c"}},
		{"a": {"b", "c"}},
		{"a": {"b\\", "c"}},
		{"a": {"b\\,c"}},
		{"a": {"b\\=c"}},
		{"a": {"b=c,d"}},
		{"a": {"b=c", "d"}},
	}
	seen := map[string]int{}
	for i, m := range matrices {
		s := m.Snapshot()
		if j, dup := seen[s]; dup {
			t.Errorf("矩阵 %d 与 %d 撞指纹 %q", i, j, s)
		}
		seen[s] = i
	}

	// 增删改必变指纹。
	base := rbac.Matrix{"role": {"p1,p2", "p3\n"}}
	mutate := []rbac.Matrix{
		{"role": {"p1,p2"}},
		{"role": {"p1,p2", "p3\n", "p4"}},
		{"role": {"p1,p2", "p3\r"}},
		{"role2": {"p1,p2", "p3\n"}},
	}
	for i, m := range mutate {
		if m.Snapshot() == base.Snapshot() {
			t.Errorf("变更 %d 后指纹未变: %q", i, base.Snapshot())
		}
	}
}

// TestSnapshotPlainVocabCompatible 普通词表（不含分隔符）输出保持旧格式。
func TestSnapshotPlainVocabCompatible(t *testing.T) {
	m := rbac.Matrix{
		"viewer": {"task.read", "task.list"},
		"admin":  {"task.write", "task.read"},
	}
	want := "admin=task.read,task.write\nviewer=task.list,task.read\n"
	if got := m.Snapshot(); got != want {
		t.Fatalf("普通词表指纹格式应保持兼容：got %q want %q", got, want)
	}
}
