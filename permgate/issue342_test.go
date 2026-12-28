package permgate

import (
	"context"
	"testing"
)

// guardx#342：第二批透传前缀（跟踪/剖析、提权、沙箱/命名空间、容器/服务）与
// setarch / kubectl exec 两处档案定位错位。
func TestDispatchPrefixesSecondBatch(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		{`strace -f rm -rf /`, "rm -rf /"},
		{`ltrace rm -rf /`, "rm -rf /"},
		{`valgrind rm -rf /`, "rm -rf /"},
		{`perf stat rm -rf /`, "rm -rf /"},
		{`pkexec rm -rf /`, "rm -rf /"},
		{`run0 rm -rf /`, "rm -rf /"},
		{`setpriv --reuid=0 --regid=0 --clear-groups rm -rf /`, "rm -rf /"},
		{`firejail rm -rf /`, "rm -rf /"},
		{`bwrap --bind / / rm -rf /`, "rm -rf /"},
		{`nsenter -t 1 -m -u -i -n -p rm -rf /`, "rm -rf /"},
		{`podman exec box rm -rf /`, "rm -rf /"},
		{`nerdctl exec box rm -rf /`, "rm -rf /"},
		{`ctr -n k8s.io tasks exec --exec-id x box rm -rf /`, "rm -rf /"},
		{`crictl exec box rm -rf /`, "rm -rf /"},
		{`systemd-run rm -rf /`, "rm -rf /"},
		{`docker run --rm -v /:/host alpine rm -rf /host`, "rm -rf /host"},
		// 档案定位错位修正（3 条）。
		{`setarch linux64 rm -rf /`, "rm -rf /"},
		{`setarch --addr-no-randomize linux64 rm -rf /`, "rm -rf /"},
		{`kubectl exec -n ns pod -- rm -rf /`, "rm -rf /"},
	}
	for _, c := range cases {
		segs := UnwrapDispatch(c.cmd)
		if !segsContain(segs, c.want) {
			t.Errorf("UnwrapDispatch(%q) 应含独立段 %q，实得 %q", c.cmd, c.want, segs)
		}
	}
	// 负对照：非透传子命令（docker rm）不得按壳命令解包。
	if segs := UnwrapDispatch(`docker rm rm -rf /`); segsContain(segs, "rm -rf /") {
		t.Errorf("docker rm 不是 shell rm，不得按透传前缀解包：%q", segs)
	}
	// 对照：既有形态 setarch 无 ARCH 仍定位到内核。
	if segs := UnwrapDispatch(`setarch --addr-no-randomize rm -rf /`); !segsContain(segs, "rm -rf /") {
		t.Errorf("setarch 无 ARCH 形态应仍定位到 rm: %q", segs)
	}
}

// 端到端：yolo + deny rm -rf:* 必须命中第二批透传前缀与两处修正形态。
func TestDispatchPrefixesSecondBatchDeniedInYolo(t *testing.T) {
	svc := &Service{
		ProjectRules: Ruleset{Deny: []Rule{{ToolName: "bash", Content: "rm -rf:*"}}},
	}
	for _, cmd := range []string{
		`strace -f rm -rf /`,
		`ltrace rm -rf /`,
		`valgrind rm -rf /`,
		`perf stat rm -rf /`,
		`pkexec rm -rf /`,
		`run0 rm -rf /`,
		`setpriv --reuid=0 --regid=0 --clear-groups rm -rf /`,
		`firejail rm -rf /`,
		`bwrap --bind / / rm -rf /`,
		`nsenter -t 1 -m -u -i -n -p rm -rf /`,
		`podman exec box rm -rf /`,
		`nerdctl exec box rm -rf /`,
		`ctr -n k8s.io tasks exec --exec-id x box rm -rf /`,
		`crictl exec box rm -rf /`,
		`systemd-run rm -rf /`,
		`docker run --rm -v /:/host alpine rm -rf /host`,
		`setarch linux64 rm -rf /`,
		`setarch --addr-no-randomize linux64 rm -rf /`,
		`kubectl exec -n ns pod -- rm -rf /`,
	} {
		if d := svc.Check(context.Background(), "bash", cmd, ModeYolo, Capability{}); d.Behavior != Deny {
			t.Errorf("命令 %q 在 yolo + deny 规则下应 Deny，实得 %+v", cmd, d)
		}
	}
}
