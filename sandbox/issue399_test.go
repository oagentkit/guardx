package sandbox

import (
	"errors"
	"testing"
)

// guardx#399：#393 修复后控制面 socket 清单仍漏三类——
//
//	(b2) crio / podman 只登记了 /var/run 写法，/run/crio/crio.sock、/run/podman/podman.sock 放行
//	     （systemd 上 /var/run 是 /run 的符号链接，两种拼写打开同一 socket）；
//	(c)  rootless socket（/run/user/<uid>/podman/podman.sock、/run/user/<uid>/docker.sock）
//	     与 k3s / cri-dockerd 缺项；
//	(d)  祖先目录判定随清单漏 /run/podman、/run/user/<uid>、/run/k3s。
//
// 全部纯判据、字符串字面量（沿 #198 foldSlash 口径，unix CI 可判）。
func TestIssue399RunSpellingControlSockets(t *testing.T) {
	sockets := []string{
		"/run/crio/crio.sock",
		"/run/podman/podman.sock",
		"/run/user/1000/podman/podman.sock",
		"/run/user/1000/docker.sock",
		"/run/k3s/containerd/containerd.sock",
		"/run/cri-dockerd.sock",
		// /var/run 两种拼写经归一后同样命中。
		"/var/run/user/1000/docker.sock",
		"/var/run/k3s/containerd/containerd.sock",
	}
	for _, sock := range sockets {
		if !isControlSocket(sock) {
			t.Errorf("控制面 socket %q 应命中清单（#399 修复前放行）", sock)
		}
		policy := ExecPolicy{MountSourceAllow: []string{sock}}
		spec := Spec{
			Image:  issue389Image,
			Mounts: []Mount{{Source: sock, Target: "/sock", ReadOnly: true}},
		}
		if err := policy.Judge(spec); !errors.Is(err, ErrMountSourceNotAllowed) {
			t.Errorf("控制面 socket %q 进白名单也应硬拒绝，got %v", sock, err)
		}
	}
	// 负例：非控制面 basename 不误伤。
	for _, p := range []string{"/run/user/1000/bus", "/run/myapp/docker-compose.yml", "/var/run/data.sock"} {
		if isControlSocket(p) {
			t.Errorf("非控制面路径 %q 不应命中控制面清单", p)
		}
	}
}

func TestIssue399ControlSocketAncestorDirs(t *testing.T) {
	ancestors := []string{
		"/run/podman",
		"/run/user",
		"/run/user/1000",
		"/run/user/1000/podman",
		"/run/k3s",
		"/var/run/podman",
		"/var/run/user/1000",
	}
	for _, allowEntry := range ancestors {
		policy := ExecPolicy{MountSourceAllow: []string{allowEntry}}
		spec := Spec{
			Image:  issue389Image,
			Mounts: []Mount{{Source: allowEntry, Target: "/host", ReadOnly: true}},
		}
		if err := policy.Judge(spec); !errors.Is(err, ErrMountSourceNotAllowed) {
			t.Errorf("含控制面 socket 的祖先目录 %q 进白名单也应硬拒绝，got %v", allowEntry, err)
		}
	}
	// 正例：不含控制面 socket 的子目录粒度条目仍按白名单放行。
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
}
