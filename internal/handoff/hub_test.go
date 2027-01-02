package handoff

import "testing"

func TestFrozenChLifecycleFreezeUnfreezeIdempotent(t *testing.T) {
	Unfreeze()
	t.Cleanup(Unfreeze)

	ch1 := FrozenCh()
	select {
	case <-ch1:
		t.Fatal("FrozenCh must block before Freeze")
	default:
	}

	Freeze(nil)
	select {
	case <-ch1:
	default:
		t.Fatal("FrozenCh must be closed after Freeze")
	}

	// Second Freeze must be idempotent and not panic on double close.
	Freeze(nil)
	select {
	case <-FrozenCh():
	default:
		t.Fatal("FrozenCh must remain closed while frozen")
	}

	Unfreeze()
	ch2 := FrozenCh()
	if ch2 == ch1 {
		t.Fatal("Unfreeze must install a fresh open FrozenCh")
	}
	select {
	case <-ch2:
		t.Fatal("FrozenCh must block after Unfreeze")
	default:
	}

	Freeze(nil)
	select {
	case <-ch2:
	default:
		t.Fatal("fresh FrozenCh must close on subsequent Freeze")
	}
}
