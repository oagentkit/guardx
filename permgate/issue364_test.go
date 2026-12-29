package permgate

import (
	"context"
	"testing"
)

// guardx#364：deny/ask 规则 Content 携带不可见/兼容字符时不得静默死字——
// 配置装配期经 OnConfigWarn 告警，且规则按字符折叠后仍能拦下明文 rm -rf /。
func TestIssue364InvisibleRuleCharsFailLoud(t *testing.T) {
	rules := []struct {
		name string
		rule string
	}{
		{"NBSP", "rm\u00a0-rf:*"},
		{"ideographic-space", "rm\u3000-rf:*"},
		{"ZWSP", "rm\u200b -rf:*"},
		{"soft-hyphen", "r\u00adm -rf:*"},
		{"BOM", "\ufeffrm:*"},
		{"RLO", "r\u202em:*"},
		{"zero-width-joiner", "rm\u200d -rf:*"},
	}
	for _, c := range rules {
		warns := 0
		svc := &Service{
			ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: c.rule}}},
			OnConfigWarn: func(string) { warns++ },
		}
		d := svc.Check(context.Background(), "bash", "rm -rf /", ModeYolo, Capability{})
		if warns == 0 {
			t.Errorf("%s：规则 Content 含不可见字符但 OnConfigWarn 零告警（静默死字）", c.name)
		}
		if d.Behavior != Deny {
			t.Errorf("%s：规则折叠后应拦下明文 rm -rf /，实得 %+v", c.name, d)
		}
	}
}

// 负对照：干净规则不触发告警；含不可见字符的规则告警在 Update 热更新装配点也生效。
func TestIssue364CleanRuleNoWarnAndUpdateWarns(t *testing.T) {
	warns := 0
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
		OnConfigWarn: func(string) { warns++ },
	}
	svc.Check(context.Background(), "bash", "rm -rf /", ModeYolo, Capability{})
	if warns != 0 {
		t.Errorf("干净规则不应触发告警，实得 %d 条", warns)
	}
	svc.Update(func(s *Service) {
		s.ProjectRules = Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm\u00a0-rf:*"}}}
	})
	if warns == 0 {
		t.Error("Update 装配含不可见字符的规则应触发 OnConfigWarn")
	}
}
