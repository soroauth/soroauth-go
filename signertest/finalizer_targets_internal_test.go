package signertest

import (
	"reflect"
	"testing"
)

// finalizerProbeNode is larger than the 24-byte threshold, so a pointer to it
// is a finalizer target.
type finalizerProbeNode struct {
	A, B, C, D int64
	Next       *finalizerProbeNode
}

// TestCollectFinalizerTargetsWalksEveryKind drives the walk over the value
// kinds an xdr.HashIdPreimage never produces today but a future XDR type, or a
// signer-specific CheckWithPreimage input, could: interfaces, maps, an invalid
// value and a pointer reached twice. A missed kind would leave objects without
// a finalizer, and the retention check would pass a signer that retained them.
func TestCollectFinalizerTargetsWalksEveryKind(t *testing.T) {
	shared := &finalizerProbeNode{A: 1}
	viaInterface := &finalizerProbeNode{A: 2}
	mapKey := &finalizerProbeNode{A: 3}
	mapValue := &finalizerProbeNode{A: 4}
	cycle := &finalizerProbeNode{A: 5}
	cycle.Next = cycle
	small := new(int64)

	value := struct {
		Shared   *finalizerProbeNode
		Again    *finalizerProbeNode
		Any      any
		NilAny   any
		Map      map[*finalizerProbeNode]*finalizerProbeNode
		Cycle    *finalizerProbeNode
		Small    *int64
		NilPtr   *finalizerProbeNode
		Siblings []*finalizerProbeNode
	}{
		Shared:   shared,
		Again:    shared,
		Any:      viaInterface,
		Map:      map[*finalizerProbeNode]*finalizerProbeNode{mapKey: mapValue},
		Cycle:    cycle,
		Small:    small,
		Siblings: []*finalizerProbeNode{shared},
	}

	var targets []any
	collectFinalizerTargets(reflect.ValueOf(value), make(map[uintptr]bool), &targets)

	want := []*finalizerProbeNode{shared, viaInterface, mapKey, mapValue, cycle}
	if len(targets) != len(want) {
		t.Fatalf("collected %d targets, want %d (each large pointer exactly once, the small one skipped)", len(targets), len(want))
	}
	got := make(map[*finalizerProbeNode]int)
	for _, target := range targets {
		node, ok := target.(*finalizerProbeNode)
		if !ok {
			t.Fatalf("collected %T, want only *finalizerProbeNode (a %d-byte int64 is below the threshold)", target, reflect.TypeOf(*small).Size())
		}
		got[node]++
	}
	for _, node := range want {
		if got[node] != 1 {
			t.Errorf("node A=%d collected %d times, want once", node.A, got[node])
		}
	}

	// The zero reflect.Value is what a nil interface's Elem would yield; the
	// walk must treat it as nothing to collect rather than panic.
	collectFinalizerTargets(reflect.Value{}, make(map[uintptr]bool), &targets)
	if len(targets) != len(want) {
		t.Fatalf("an invalid value added targets: now %d", len(targets))
	}
}
