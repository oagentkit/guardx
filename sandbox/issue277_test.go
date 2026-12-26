package sandbox_test

import (
	"testing"
	"time"

	"github.com/oagentkit/guardx/sandbox"
	"github.com/oekit/pkg/errors"
)

const issue277Digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// TestExecPolicyRejectsNegativeDeclaredLimits 负值声明上限必须被策略判定拒绝
// （guardx#277）：此前 got<0 既不命中 ==0 也不命中 >want，直接放行。
func TestExecPolicyRejectsNegativeDeclaredLimits(t *testing.T) {
	policy := sandbox.ExecPolicy{Limits: sandbox.Budget{
		WallClock: time.Minute,
		MaxCalls:  10,
		MaxBytes:  1024,
		MaxMemory: 1 << 30,
	}}
	cases := []struct {
		name   string
		limits sandbox.Budget
	}{
		{"MaxMemory=-1", sandbox.Budget{MaxMemory: -1, WallClock: time.Second, MaxCalls: 1, MaxBytes: 1}},
		{"WallClock<0", sandbox.Budget{WallClock: -time.Second, MaxCalls: 1, MaxBytes: 1, MaxMemory: 1}},
		{"MaxCalls<0", sandbox.Budget{WallClock: time.Second, MaxCalls: -1, MaxBytes: 1, MaxMemory: 1}},
		{"MaxBytes<0", sandbox.Budget{WallClock: time.Second, MaxCalls: 1, MaxBytes: -1, MaxMemory: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := sandbox.Spec{Image: "app@" + issue277Digest, Limits: tc.limits}
			err := policy.Judge(spec)
			if err == nil {
				t.Fatal("负值声明上限不得通过策略判定（fail-open）")
			}
			if !errors.Is(err, sandbox.ErrLimitsExceeded) {
				t.Errorf("应判 ErrLimitsExceeded，实得 %v", err)
			}
		})
	}
}

// TestExecPolicyRejectsNegativePolicyLimits 策略本身声明负值时 fail-closed
// （guardx#277）：负值不满足 require（>0），此前被跳过而放行。
func TestExecPolicyRejectsNegativePolicyLimits(t *testing.T) {
	cases := []struct {
		name   string
		limits sandbox.Budget
	}{
		{"policy.WallClock<0", sandbox.Budget{WallClock: -time.Second}},
		{"policy.MaxCalls<0", sandbox.Budget{MaxCalls: -1}},
		{"policy.MaxBytes<0", sandbox.Budget{MaxBytes: -1}},
		{"policy.MaxMemory<0", sandbox.Budget{MaxMemory: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := sandbox.ExecPolicy{Limits: tc.limits}
			err := policy.Judge(sandbox.Spec{Image: "app@" + issue277Digest})
			if err == nil {
				t.Fatal("策略负值上限应判配置错误并拒绝")
			}
			if !errors.Is(err, sandbox.ErrLimitsExceeded) {
				t.Errorf("应判 ErrLimitsExceeded，实得 %v", err)
			}
		})
	}
}

// TestExecPolicyNegativeLimitsStillPassValid 合法正预算不受负例修复影响。
func TestExecPolicyNegativeLimitsStillPassValid(t *testing.T) {
	policy := sandbox.ExecPolicy{Limits: sandbox.Budget{MaxMemory: 1 << 30}}
	spec := sandbox.Spec{Image: "app@" + issue277Digest, Limits: sandbox.Budget{MaxMemory: 1 << 20}}
	if err := policy.Judge(spec); err != nil {
		t.Fatalf("合法正预算应通过: %v", err)
	}
}
