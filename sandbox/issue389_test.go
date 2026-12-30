package sandbox

import (
	"errors"
	"testing"
)

// #389：控制面 socket 硬拒绝的两处漏网回归钉。
// (a) Windows 命名管道名大小写不敏感（Docker Desktop 管道名实际语义）；
// (b) 控制面 socket 的祖先目录进白名单即可整目录挂上（/run、/var/run）。
// 全部纯判据、字符串字面量，unix CI 可判（沿 #198 foldSlash 口径）。

const issue389Image = "registry.example/app@sha256:0000000000000000000000000000000000000000000000000000000000000001"

func TestIssue389NamedPipeCaseInsensitive(t *testing.T) {
	cases := []string{
		`\\.\pipe\Docker_Engine`,
		`\\.\pipe\DOCKERDESKTOPLINUXENGINE`,
		`\\.\PIPE\docker_engine`,
		`\\.\pipe\dockerdesktopwindowsengine`,
	}
	for _, pipe := range cases {
		if !isControlSocket(pipe) {
			t.Errorf("命名管道大小写变体 %s 应命中控制面清单（管道名大小写不敏感）", pipe)
		}
		policy := ExecPolicy{MountSourceAllow: []string{pipe}}
		spec := Spec{
			Image:  issue389Image,
			Mounts: []Mount{{Source: pipe, Target: "/pipe", ReadOnly: true}},
		}
		if err := policy.Judge(spec); !errors.Is(err, ErrMountSourceNotAllowed) {
			t.Errorf("大小写变体命名管 %s 进白名单也应硬拒绝，got %v", pipe, err)
		}
	}
	// 负例：普通命名管大小写变体不得误伤。
	if isControlSocket(`\\.\pipe\MY_APP_RPC`) {
		t.Error("非容器控制面的命名管不应命中")
	}
}

func TestIssue389ControlSocketAncestorDir(t *testing.T) {
	// 祖先目录写法（含尾斜杠）：白名单写祖先目录不能连带放行其下的控制面 socket。
	for _, allowEntry := range []string{"/run", "/run/", "/var/run", "/var/run/", "/run/containerd"} {
		policy := ExecPolicy{MountSourceAllow: []string{allowEntry}}
		spec := Spec{
			Image:  issue389Image,
			Mounts: []Mount{{Source: allowEntry, Target: "/host", ReadOnly: true}},
		}
		if err := policy.Judge(spec); !errors.Is(err, ErrMountSourceNotAllowed) {
			t.Errorf("控制面 socket 祖先目录 %q 进白名单也应硬拒绝，got %v", allowEntry, err)
		}
	}
	// 正例：不含控制面 socket 的子目录粒度条目仍按白名单放行。
	// （#399 起 /run/user/1000 是 rootless 控制面 socket 的祖先目录，已改判硬拒；
	// 改用其下不含 socket 的 /run/user/1000/bus。）
	for _, allowEntry := range []string{"/run/user/1000/bus", "/run/myapp", "/var/run/myapp"} {
		policy := ExecPolicy{MountSourceAllow: []string{allowEntry}}
		spec := Spec{
			Image:  issue389Image,
			Mounts: []Mount{{Source: allowEntry, Target: "/host", ReadOnly: true}},
		}
		if err := policy.Judge(spec); err != nil {
			t.Errorf("不含控制面 socket 的子目录 %q 应按白名单放行，got %v", allowEntry, err)
		}
	}
	// 直接挂控制面 socket 的既有行为不回退。
	policy := ExecPolicy{MountSourceAllow: []string{"/run/docker.sock"}}
	spec := Spec{
		Image:  issue389Image,
		Mounts: []Mount{{Source: "/run/docker.sock", Target: "/sock", ReadOnly: true}},
	}
	if err := policy.Judge(spec); !errors.Is(err, ErrMountSourceNotAllowed) {
		t.Errorf("直接挂 /run/docker.sock 应硬拒绝，got %v", err)
	}
}
