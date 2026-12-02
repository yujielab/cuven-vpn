package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// The committed candidate classifier rebuilds byte for byte from the committed training windows, and on the held-out
// windows (parameter values the training never saw) it misses far fewer policed windows than R1, with no clean
// window suspect and no more queue windows moved.
func TestClassifierReproduces(t *testing.T) {
	trainSet := readAll([]string{"../../pathclass/testdata/sim-stack-train-2026-12-02.jsonl"}, "")
	_, data, err := trainClassifier(trainSet, 0.005)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../../pathclass/testdata/u3-candidate.cvnn")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatal("the classifier does not rebuild byte for byte")
	}
	c, err := pathclass.LoadClassifier(data)
	if err != nil {
		t.Fatal(err)
	}
	held := readAll([]string{"../../pathclass/testdata/sim-stack-held-2026-12-02.jsonl"}, "")
	r1 := pathclass.Evaluate(pathclass.R1, held)
	tr1 := pathclass.Evaluate(pathclass.TR1, held)
	got := pathclass.EvaluateGuarded(pathclass.Guarded{Rule: pathclass.R1, Model: c, BandLow: 0.01}, held)
	t.Logf("held out: miss R1 %.3f, TR1 %.3f, classifier %.3f; false suspect %d %d %d; queue moved %d %d %d",
		r1.MissRate(), tr1.MissRate(), got.MissRate(), r1.FalseSuspect, tr1.FalseSuspect, got.FalseSuspect, r1.QueueLoss, tr1.QueueLoss, got.QueueLoss)
	if got.MissRate() > r1.MissRate()-0.10 || got.FalseSuspect > r1.FalseSuspect || got.QueueLoss > r1.QueueLoss {
		t.Fatalf("classifier %+v against R1 %+v", got, r1)
	}
}
