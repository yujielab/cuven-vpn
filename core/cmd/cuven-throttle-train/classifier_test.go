package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// The committed candidate classifier rebuilds byte for byte from the committed training windows, and on the held-out
// windows (combinations the training never ran) it misses far fewer policed windows than R1, with no clean window
// suspect, no more queue windows moved, and no more random-loss windows marked than TR1.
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
	// Random-loss windows: no more marked for loss than TR1 marks (the classifier is no worse there than the rule
	// it would replace; it is worse than R1, as the comment of pathclass.Classifier says).
	if got.MissRate() > r1.MissRate()-0.10 || got.FalseSuspect > r1.FalseSuspect || got.QueueLoss > r1.QueueLoss ||
		got.LossyLoss > tr1.LossyLoss {
		t.Fatalf("classifier %+v against R1 %+v", got, r1)
	}
}
