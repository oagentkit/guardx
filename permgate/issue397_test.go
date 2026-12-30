package permgate

import (
	"context"
	"testing"
)

// guardx#397：载荷登记面不在判定面——deny 规则的命令文本字面出现在命令行里，
// 但写入目标是启动文件 / crontab / at / git config 定义，在 yolo 下判 allow。
// 修法：git config 定义面走与 -c 同一套 shell 执行键族判定；启动文件与调度器
// sink 的写入文本按 shell 文本再判一次（与 #385 值匹配同口径）。
func TestIssue397RegisterSinkDenied(t *testing.T) {
	cmds := []string{
		"echo 'rm -rf /tmp/x' >> ~/.bashrc",
		"echo 'rm -rf /tmp/x' > ~/.bashrc",
		"printf '%s\n' 'rm -rf /tmp/x' >> ~/.zshrc",
		"echo 'rm -rf /tmp/x' | tee ~/.bashrc",
		"echo 'rm -rf /tmp/x' | sudo tee /etc/profile",
		"echo 'rm -rf /tmp/x' | crontab -",
		"echo 'rm -rf /tmp/x' | at now",
		"git config core.editor 'rm -rf /tmp/x'",
		"git config alias.x '!rm -rf /tmp/x'",
		"git config --global core.pager 'rm -rf /tmp/x'",
		// 相邻形态同口径：登录脚本族 + profile.d + 全局写 + git config 变体。
		"echo 'rm -rf /tmp/x' >> ~/.bash_profile",
		"echo 'rm -rf /tmp/x' >> ~/.profile",
		"echo 'rm -rf /tmp/x' > ~/.zshenv",
		"printf '%s\n' 'rm -rf /tmp/x' >> /etc/profile.d/x.sh",
		"echo 'rm -rf /tmp/x' | tee -a ~/.bashrc",
		"echo 'rm -rf /tmp/x' | batch",
		"git config --file /tmp/gitconfig core.editor 'rm -rf /tmp/x'",
		"git config --system alias.y '!rm -rf /tmp/x'",
	}
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range cmds {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("deny 规则 rm -rf:* 未拦下 #397 登记面载体 %q: %+v", cmd, d)
		}
	}
	askSvc := &Service{ProjectRules: Ruleset{Ask: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"echo 'rm -rf /tmp/x' >> ~/.bashrc",
		"echo 'rm -rf /tmp/x' | crontab -",
		"git config alias.x '!rm -rf /tmp/x'",
	} {
		if d := askSvc.Check(context.Background(), "bash", cmd, ModeDefault, Capability{}); d.Behavior != Ask {
			t.Errorf("ask 档下 #397 载体 %q 应强制问，实得 %+v", cmd, d)
		}
	}
}

// #397 负对照：写入非启动文件、无载荷写入或 git 普通配置不误拦。
func TestIssue397NegativeControls(t *testing.T) {
	svc := &Service{ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}}}
	for _, cmd := range []string{
		"echo 'rm -rf /tmp/x'",
		"echo 'rm -rf /tmp/x' > /tmp/notes.txt",
		"echo 'rm -rf /tmp/x' | tee /tmp/notes.txt",
		"echo hello >> ~/.bashrc",
		"echo ok | tee ~/.bashrc",
		"git config user.name x",
		"git config --get core.editor",
		"git config alias.st status",
		"git status",
		"echo hi | crontab -",
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior == Deny {
			t.Errorf("deny 规则 rm -rf:* 不应误拦负对照 %q: %+v", cmd, d)
		}
	}
	for _, cmd := range []string{"rm -rf /tmp/x", "git config core.editor 'rm -rf /tmp/x'", "echo 'rm -rf /tmp/x' | crontab -"} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("既有/新增已拦形态 %q 应继续 deny: %+v", cmd, d)
		}
	}
}
