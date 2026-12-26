package netguard

import (
	"fmt"
	"sync"
	"testing"
)

// TestSubscribeMonotonicUnderConcurrentPolicyWrites 并发写侧下订阅通知代次
// 必须单调不回退，且最终等于 PolicyGeneration（guardx#276）。
//
// 写侧 A CAS 成功后在 notify 前被抢占、写侧 B 完成下一代并先通知时，旧实现
// 的 subhub.Notify 会把旧一代推给订阅者，订阅者最终持有旧快照。
func TestSubscribeMonotonicUnderConcurrentPolicyWrites(t *testing.T) {
	resetPolicy(t)

	var mu sync.Mutex
	var gens []uint64
	h, err := Subscribe(func(p *Policy) {
		mu.Lock()
		gens = append(gens, p.Generation())
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	drain(t, h)

	const workers = 16
	const perWorker = 40
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := range perWorker {
				if err := SetExtraBlockedHostSuffixes(fmt.Sprintf(".w%d-%d.example", w, i)); err != nil {
					t.Errorf("SetExtraBlockedHostSuffixes: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(gens) == 0 {
		t.Fatal("订阅者没有收到任何通知")
	}
	for i := 1; i < len(gens); i++ {
		if gens[i] < gens[i-1] {
			t.Fatalf("订阅通知代次回退：第 %d 次 %d < 第 %d 次 %d（完整序列 %v）", i, gens[i], i-1, gens[i-1], gens)
		}
	}
	if got, want := gens[len(gens)-1], PolicyGeneration(); got != want {
		t.Fatalf("最终收到的代次 %d 应等于 PolicyGeneration %d", got, want)
	}
}

// TestSubscribeImmediateCallbackMonotonic Subscribe 的立即回调与登记后的
// 通知同样单调不回退（guardx#276）：登记前后并发写侧下，立即回调拿到旧快照
// 而变更通知随后拿到新快照，顺序必须向前。
func TestSubscribeImmediateCallbackMonotonic(t *testing.T) {
	resetPolicy(t)

	const workers = 8
	const perWorker = 30
	var wg sync.WaitGroup
	var subWG sync.WaitGroup
	stop := make(chan struct{})

	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := range perWorker {
				if err := SetExtraBlockedHostSuffixes(fmt.Sprintf(".m%d-%d.example", w, i)); err != nil {
					t.Errorf("SetExtraBlockedHostSuffixes: %v", err)
					return
				}
			}
		}(w)
	}

	type recorder struct {
		mu   sync.Mutex
		gens []uint64
	}
	var recsMu sync.Mutex
	var recs []*recorder
	for w := range 4 {
		subWG.Add(1)
		go func(w int) {
			defer subWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rec := &recorder{}
				h, err := Subscribe(func(p *Policy) {
					rec.mu.Lock()
					rec.gens = append(rec.gens, p.Generation())
					rec.mu.Unlock()
				})
				if err != nil {
					t.Errorf("Subscribe: %v", err)
					return
				}
				recsMu.Lock()
				recs = append(recs, rec)
				recsMu.Unlock()
				Unsubscribe(h)
			}
		}(w)
	}

	wg.Wait()
	close(stop)
	subWG.Wait()

	// 写侧全部返回后不会再有通知回调在途；仍持锁读取记录。
	for i, rec := range recs {
		rec.mu.Lock()
		for j := 1; j < len(rec.gens); j++ {
			if rec.gens[j] < rec.gens[j-1] {
				rec.mu.Unlock()
				t.Fatalf("第 %d 个订阅者通知代次回退：第 %d 次 %d < 第 %d 次 %d（完整序列 %v）",
					i, j, rec.gens[j], j-1, rec.gens[j-1], rec.gens)
			}
		}
		rec.mu.Unlock()
	}
}
