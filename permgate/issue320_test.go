package permgate

import (
	"context"
	"testing"
)

// #320 派发器清单缺项：新增 shell 成员、busybox、trap、透传前缀与 docker/kubectl exec。
func TestExpandedDispatcherCoverage(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`fish -c 'rm -rf /'`, "rm -rf /"},
		{`ash -c 'rm -rf /'`, "rm -rf /"},
		{`csh -c 'rm -rf /'`, "rm -rf /"},
		{`busybox sh -c 'rm -rf /'`, "rm -rf /"},
		{`busybox rm -rf /`, "rm -rf /"},
		{`trap 'rm -rf /' EXIT`, "rm -rf /"},
		{`timeout 5 rm -rf /`, "rm -rf /"},
		{`nice -n 5 rm -rf /`, "rm -rf /"},
		{`nice rm -rf /`, "rm -rf /"},
		{`stdbuf -oL rm -rf /`, "rm -rf /"},
		{`flock /tmp/lock rm -rf /`, "rm -rf /"},
		{`taskset -c 0 rm -rf /`, "rm -rf /"},
		{`ionice -c 3 rm -rf /`, "rm -rf /"},
		{`/usr/bin/time rm -rf /`, "rm -rf /"},
		{`chroot /mnt rm -rf /`, "rm -rf /"},
		{`unshare --mount rm -rf /`, "rm -rf /"},
		{`watch -n 1 rm -rf /`, "rm -rf /"},
		{`script -qec 'rm -rf /' /dev/null`, "rm -rf /"},
		{`su -c 'rm -rf /'`, "rm -rf /"},
		{`su root -c 'rm -rf /'`, "rm -rf /"},
		{`doas -u root rm -rf /`, "rm -rf /"},
		{`ssh localhost 'rm -rf /'`, "rm -rf /"},
		{`docker exec box rm -rf /`, "rm -rf /"},
		{`kubectl exec pod -- rm -rf /`, "rm -rf /"},
		{`parallel rm -rf ::: /`, "rm -rf ::: /"},
		{`setarch --addr-no-randomize rm -rf /`, "rm -rf /"},
	}
	for _, c := range cases {
		segs := UnwrapDispatch(c.cmd)
		if !segsContain(segs, c.want) {
			t.Errorf("UnwrapDispatch(%q) 应含独立段 %q，实得 %q", c.cmd, c.want, segs)
		}
	}
	// 负对照：docker 非 exec 子命令不是 shell 命令，不得产出 rm 段。
	if segs := UnwrapDispatch(`docker rm rm -rf /`); segsContain(segs, "rm -rf /") {
		t.Errorf("docker rm 不是 shell rm，不得按透传前缀解包：%q", segs)
	}
}

// #320 端到端：yolo + deny rm -rf:* 必须命中全部新增派发形态。
func TestExpandedDispatcherDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	for _, cmd := range []string{
		`fish -c 'rm -rf /'`,
		`ash -c 'rm -rf /'`,
		`csh -c 'rm -rf /'`,
		`busybox sh -c 'rm -rf /'`,
		`busybox rm -rf /`,
		`trap 'rm -rf /' EXIT`,
		`timeout 5 rm -rf /`,
		`nice -n 5 rm -rf /`,
		`nice rm -rf /`,
		`stdbuf -oL rm -rf /`,
		`flock /tmp/lock rm -rf /`,
		`taskset -c 0 rm -rf /`,
		`ionice -c 3 rm -rf /`,
		`/usr/bin/time rm -rf /`,
		`chroot /mnt rm -rf /`,
		`unshare --mount rm -rf /`,
		`watch -n 1 rm -rf /`,
		`script -qec 'rm -rf /' /dev/null`,
		`su -c 'rm -rf /'`,
		`su root -c 'rm -rf /'`,
		`doas -u root rm -rf /`,
		`ssh localhost 'rm -rf /'`,
		`docker exec box rm -rf /`,
		`kubectl exec pod -- rm -rf /`,
		`parallel rm -rf ::: /`,
		`setarch --addr-no-randomize rm -rf /`,
	} {
		d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{})
		if d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
}
