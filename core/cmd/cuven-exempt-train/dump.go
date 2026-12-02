package main

import (
	"bytes"
	"fmt"
	"path/filepath"
)

// generatorNames name the six existing generators of synthetic, in the order synthetic cycles through them.
var generatorNames = [6]string{"letters", "alnum", "hex", "syllables", "letters-digits", "base32"}

// dumpSynthetic writes the random-class labels the model trains and validates on (synthetic with the training
// seeds, no other generation logic) to dir/synthetic-train.tsv and dir/synthetic-val.tsv, one label per line with
// its generator and class 1, for DESIGN12 U2 training in another tool. It returns the counts written.
func dumpSynthetic(dir string, seed uint64) (train, val int, err error) {
	for _, set := range []struct {
		file   string
		labels []string
		n      *int
	}{
		{"synthetic-train.tsv", synthetic(seed+1, syntheticN), &train},
		{"synthetic-val.tsv", synthetic(seed+2, syntheticVal), &val},
	} {
		var b bytes.Buffer
		b.WriteString("# label\tgenerator\tclass (1 = random-looking); cmd/cuven-exempt-train -dump-synthetic, seed ")
		fmt.Fprintf(&b, "%d\n", seed)
		for i, label := range set.labels {
			fmt.Fprintf(&b, "%s\t%s\t1\n", label, generatorNames[i%len(generatorNames)])
		}
		if err := writeFile(filepath.Join(dir, set.file), b.Bytes()); err != nil {
			return 0, 0, err
		}
		*set.n = len(set.labels)
	}
	return train, val, nil
}
