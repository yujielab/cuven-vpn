package shaping

import (
	"reflect"
	"testing"
)

func TestUseModel(t *testing.T) {
	t.Cleanup(func() { _ = UseModel(nil) })
	builtin, err := DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	custom := testModel(t, 7, 16)
	if reflect.DeepEqual(custom.Bins, builtin.Bins) {
		t.Fatal("the test model has the default bins")
	}
	if err := UseModel(custom); err != nil {
		t.Fatal(err)
	}
	custom.Bins[0] = 1 // UseModel kept a private copy.
	n, err := NewNeural()
	if err != nil {
		t.Fatal(err)
	}
	if want := testModel(t, 7, 16).Bins; !reflect.DeepEqual(n.net.bins, want) {
		t.Fatalf("NewNeural uses bins %v, want the model in effect %v", n.net.bins, want)
	}
	if inUse, err := ModelInUse(); err != nil || !reflect.DeepEqual(inUse.Bins, testModel(t, 7, 16).Bins) {
		t.Fatalf("ModelInUse() = %v, %v", inUse, err)
	}
	// DefaultModel stays the embedded model.
	if again, _ := DefaultModel(); !reflect.DeepEqual(again.Bins, builtin.Bins) {
		t.Fatal("DefaultModel changed with UseModel")
	}

	invalid := testModel(t, 7, 16)
	invalid.Version = 2
	if err := UseModel(invalid); err == nil {
		t.Fatal("UseModel accepted an invalid model")
	}
	if n, _ := NewNeural(); !reflect.DeepEqual(n.net.bins, testModel(t, 7, 16).Bins) {
		t.Fatal("a refused model replaced the model in effect")
	}

	if err := UseModel(nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := NewNeural(); !reflect.DeepEqual(n.net.bins, builtin.Bins) {
		t.Fatal("UseModel(nil) did not restore the embedded model")
	}
	if inUse, _ := ModelInUse(); !reflect.DeepEqual(inUse, builtin) {
		t.Fatal("ModelInUse after UseModel(nil) is not the embedded model")
	}
}
