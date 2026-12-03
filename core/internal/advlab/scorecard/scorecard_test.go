//go:build advlab

package scorecard

import (
	"bytes"
	"strings"
	"testing"
)

func card(rows ...Row) *Card { return &Card{Label: LabLabel, Rows: rows} }

func TestCompare(t *testing.T) {
	base := card(
		Row{ID: "a", Better: Lower, Threshold: 0.6, Margin: 0.02, Value: 0.55},
		Row{ID: "b", Better: Higher, Threshold: 0.95, Margin: 0.01, Value: 0.99},
		Row{ID: "c", Better: Lower, NoGate: true, Margin: 0, Value: 10},
	)
	if p := Compare(base, base); len(p) != 0 {
		t.Fatalf("a card against itself: %v", p)
	}
	for name, c := range map[string]struct {
		current *Card
		ids     []string
	}{
		"noise":     {card(Row{ID: "a", Better: Lower, Threshold: 0.6, Margin: 0.02, Value: 0.565}, base.Rows[1], base.Rows[2]), nil},
		"worse":     {card(Row{ID: "a", Better: Lower, Threshold: 0.6, Margin: 0.02, Value: 0.58}, base.Rows[1], base.Rows[2]), []string{"a"}},
		"threshold": {card(base.Rows[0], Row{ID: "b", Better: Higher, Threshold: 0.95, Margin: 0.1, Value: 0.9}, base.Rows[2]), []string{"b", "b"}},
		"missing":   {card(base.Rows[0], base.Rows[1]), []string{"c"}},
		"ungated":   {card(base.Rows[0], base.Rows[1], Row{ID: "c", Better: Lower, NoGate: true, Value: 11}), []string{"c"}},
		"new row":   {card(base.Rows[0], base.Rows[1], base.Rows[2], Row{ID: "d", Better: Higher, Threshold: 1, Value: 0}), []string{"d"}},
		// A gate loosened in code does not pass a run: the baseline's gate judges, and the change is reported.
		"loosened": {card(Row{ID: "a", Better: Lower, Threshold: 0.9, Margin: 0.02, Value: 0.565}, base.Rows[1], base.Rows[2]), []string{"a"}},
		"loosened and failing": {card(base.Rows[0], Row{ID: "b", Better: Higher, Threshold: 0.5, Margin: 0.5, Value: 0.94}, base.Rows[2]),
			[]string{"b", "b", "b"}},
		"ungated now": {card(Row{ID: "a", Better: Lower, NoGate: true, Margin: 0.02, Value: 0.7}, base.Rows[1], base.Rows[2]),
			[]string{"a", "a", "a"}},
	} {
		var ids []string
		for _, p := range Compare(base, c.current) {
			ids = append(ids, p.ID)
		}
		if strings.Join(ids, ",") != strings.Join(c.ids, ",") {
			t.Fatalf("%s: problems %v, want %v", name, ids, c.ids)
		}
	}
}

func TestReadWrite(t *testing.T) {
	var buf bytes.Buffer
	c := card(Row{ID: "z", Better: Lower, Threshold: 1, Value: 0.5}, Row{ID: "a", Better: Higher, NoGate: true, Value: 2})
	if err := Write(&buf, c); err != nil {
		t.Fatal(err)
	}
	if strings.Index(buf.String(), `"a"`) > strings.Index(buf.String(), `"z"`) {
		t.Fatal("rows are not sorted")
	}
	got, err := Read(&buf)
	if err != nil || len(got.Rows) != 2 {
		t.Fatalf("%v", err)
	}
	for _, text := range []string{
		`{"label":"x","rows":[]}`,
		`{"label":"` + LabLabel + `","rows":[{"id":"a","better":"up","value":1}]}`,
		`{"label":"` + LabLabel + `","rows":[{"id":"a","better":"lower","value":1},{"id":"a","better":"lower","value":1}]}`,
		`{"label":"` + LabLabel + `","rows":[],"extra":1}`,
	} {
		if _, err := Read(strings.NewReader(text)); err == nil {
			t.Fatalf("read %s", text)
		}
	}
}
