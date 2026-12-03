package shaping

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/internal/feature"
)

const (
	// ModelFormat identifies a shaping model file.
	ModelFormat = "cuven-shaper-mlp"
	// ModelVersion is the only model format version this package reads.
	ModelVersion = 1

	// MaxModelSize bounds the encoded model LoadModel accepts.
	MaxModelSize = 1 << 20
	// MinBins and MaxBins bound the number of size bins.
	MinBins = 2
	MaxBins = 64
	// MaxLayers bounds the number of layers, MaxLayerWidth their width.
	MaxLayers     = 4
	MaxLayerWidth = 256
	// MaxWeight bounds the magnitude of every weight and bias. With inputs in
	// [0, 1] and tanh activations it keeps every logit finite.
	MaxWeight = 1000

	// HistoryLength is the number of earlier bins per direction in the input.
	HistoryLength = feature.HistoryLength
	// InterArrivalBuckets is the number of inter-arrival classes in the input.
	InterArrivalBuckets = feature.InterArrivalBuckets

	activationTanh   = "tanh"
	activationLinear = "linear"
	maxTextField     = 4096
)

// Model is a multilayer perceptron that scores wire-size bins.
//
// Bins lists the inclusive upper bounds of the size bins in increasing order;
// bin 0 starts at 1 and the last bound is cuventransport.MaxDatagramSize.
// The input vector has InputSize(len(Bins)) entries: a one-hot bin of the
// smallest possible envelope, a one-hot direction (client to server, server to
// client), a one-hot kind (Data, Probe, ProbeAck), the bins chosen for the last
// HistoryLength envelopes of the same direction as (bin+1)/len(Bins) with 0
// for none, and a one-hot inter-arrival class (see the package
// documentation). Hidden layers use tanh; the last layer is linear and has one
// output (logit) per bin.
type Model struct {
	Format      string        `json:"format"`
	Version     int           `json:"version"`
	Description string        `json:"description,omitempty"`
	Bins        []int         `json:"bins"`
	Layers      []Layer       `json:"layers"`
	Training    *TrainingInfo `json:"training,omitempty"`
}

// Layer is one fully connected layer. Weights is row-major: the weights of
// output j are Weights[j*Inputs : (j+1)*Inputs].
type Layer struct {
	Inputs     int       `json:"inputs"`
	Outputs    int       `json:"outputs"`
	Activation string    `json:"activation"`
	Weights    []float64 `json:"weights"`
	Biases     []float64 `json:"biases"`
}

// TrainingInfo records how a model was produced. It is informational only;
// inference ignores it. It never contains input file paths.
type TrainingInfo struct {
	Tool       string       `json:"tool,omitempty"`
	Command    string       `json:"command,omitempty"`
	Seed       uint64       `json:"seed"`
	Target     string       `json:"target,omitempty"`
	Workload   string       `json:"workload,omitempty"`
	Evaluation []Evaluation `json:"evaluation,omitempty"`
	Note       string       `json:"note,omitempty"`
}

// Evaluation summarises one padding policy on held-out data.
// HeldOutAccuracy is the accuracy of the stronger of two discriminators
// (logistic regression and a small MLP over window features) that separate
// the target trace from the shaped workload; 0.5 is chance.
type Evaluation struct {
	Policy            string  `json:"policy"`
	HeldOutAccuracy   float64 `json:"heldOutAccuracy"`
	LinearAccuracy    float64 `json:"linearAccuracy"`
	MLPAccuracy       float64 `json:"mlpAccuracy"`
	MeanOverheadBytes float64 `json:"meanOverheadBytes"`
	RelativeOverhead  float64 `json:"relativeOverhead"`
}

// InputSize returns the number of model inputs for a model with k bins.
func InputSize(k int) int { return feature.InputSize(k) }

// LoadModel reads and validates a JSON model. Unknown fields, trailing data
// and inputs larger than MaxModelSize are rejected.
func LoadModel(r io.Reader) (*Model, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxModelSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxModelSize {
		return nil, errors.New("shaping model exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var m Model
	if err := decoder.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode shaping model: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("decode shaping model: trailing data")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate checks the model's structure, dimensions and parameter values.
func (m *Model) Validate() error {
	if m == nil {
		return errors.New("shaping model is nil")
	}
	if m.Format != ModelFormat {
		return fmt.Errorf("shaping model format %q, want %q", m.Format, ModelFormat)
	}
	if m.Version != ModelVersion {
		return fmt.Errorf("unsupported shaping model version %d", m.Version)
	}
	if len(m.Description) > maxTextField {
		return errors.New("shaping model description too long")
	}
	k := len(m.Bins)
	if k < MinBins || k > MaxBins {
		return fmt.Errorf("shaping model has %d bins, want %d to %d", k, MinBins, MaxBins)
	}
	previous := 0
	for i, bound := range m.Bins {
		if bound <= previous {
			return fmt.Errorf("shaping model bin %d bound %d is not increasing", i, bound)
		}
		previous = bound
	}
	if m.Bins[k-1] != cuventransport.MaxDatagramSize {
		return fmt.Errorf("shaping model last bin bound %d, want %d", m.Bins[k-1], cuventransport.MaxDatagramSize)
	}
	if len(m.Layers) < 1 || len(m.Layers) > MaxLayers {
		return fmt.Errorf("shaping model has %d layers, want 1 to %d", len(m.Layers), MaxLayers)
	}
	inputs := InputSize(k)
	for i, layer := range m.Layers {
		last := i == len(m.Layers)-1
		if layer.Inputs != inputs {
			return fmt.Errorf("shaping model layer %d has %d inputs, want %d", i, layer.Inputs, inputs)
		}
		if layer.Outputs < 1 || layer.Outputs > MaxLayerWidth {
			return fmt.Errorf("shaping model layer %d has %d outputs", i, layer.Outputs)
		}
		if last && layer.Outputs != k {
			return fmt.Errorf("shaping model output layer has %d outputs, want %d", layer.Outputs, k)
		}
		want := activationTanh
		if last {
			want = activationLinear
		}
		if layer.Activation != want {
			return fmt.Errorf("shaping model layer %d activation %q, want %q", i, layer.Activation, want)
		}
		if len(layer.Weights) != layer.Inputs*layer.Outputs || len(layer.Biases) != layer.Outputs {
			return fmt.Errorf("shaping model layer %d has wrong parameter count", i)
		}
		if !boundedFinite(layer.Weights) || !boundedFinite(layer.Biases) {
			return fmt.Errorf("shaping model layer %d has a non-finite or out-of-range parameter", i)
		}
		inputs = layer.Outputs
	}
	if t := m.Training; t != nil {
		if len(t.Tool) > maxTextField || len(t.Command) > maxTextField || len(t.Target) > maxTextField ||
			len(t.Workload) > maxTextField || len(t.Note) > maxTextField || len(t.Evaluation) > 16 {
			return errors.New("shaping model training information too long")
		}
	}
	return nil
}

func boundedFinite(values []float64) bool {
	for _, v := range values {
		// The comparison is false for NaN.
		if !(math.Abs(v) <= MaxWeight) {
			return false
		}
	}
	return true
}

// Clone returns a deep copy of m.
func (m *Model) Clone() *Model {
	copied := *m
	copied.Bins = append([]int(nil), m.Bins...)
	copied.Layers = make([]Layer, len(m.Layers))
	for i, layer := range m.Layers {
		layer.Weights = append([]float64(nil), layer.Weights...)
		layer.Biases = append([]float64(nil), layer.Biases...)
		copied.Layers[i] = layer
	}
	if m.Training != nil {
		training := *m.Training
		training.Evaluation = append([]Evaluation(nil), m.Training.Evaluation...)
		copied.Training = &training
	}
	return &copied
}

// WriteJSON writes the model as indented JSON with one line per weight row,
// a stable layout that LoadModel reads back exactly. Every number uses the
// shortest representation that round-trips.
func (m *Model) WriteJSON(w io.Writer) error {
	if err := m.Validate(); err != nil {
		return err
	}
	out := bufio.NewWriter(w)
	field := func(indent, name string, value any, comma bool) {
		encoded, _ := marshal(value, "") // Strings and ints cannot fail.
		out.WriteString(indent + strconv.Quote(name) + ": ")
		out.Write(encoded)
		if comma {
			out.WriteByte(',')
		}
		out.WriteByte('\n')
	}
	out.WriteString("{\n")
	field("  ", "format", m.Format, true)
	field("  ", "version", m.Version, true)
	if m.Description != "" {
		field("  ", "description", m.Description, true)
	}
	field("  ", "bins", m.Bins, true)
	out.WriteString("  \"layers\": [\n")
	for i, layer := range m.Layers {
		out.WriteString("    {\n")
		field("      ", "inputs", layer.Inputs, true)
		field("      ", "outputs", layer.Outputs, true)
		field("      ", "activation", layer.Activation, true)
		out.WriteString("      \"weights\": [\n")
		for row := range layer.Outputs {
			out.WriteString("        ")
			writeFloats(out, layer.Weights[row*layer.Inputs:(row+1)*layer.Inputs])
			if row < layer.Outputs-1 {
				out.WriteByte(',')
			}
			out.WriteByte('\n')
		}
		out.WriteString("      ],\n")
		out.WriteString("      \"biases\": [")
		writeFloats(out, layer.Biases)
		out.WriteString("]\n    }")
		if i < len(m.Layers)-1 {
			out.WriteByte(',')
		}
		out.WriteByte('\n')
	}
	if m.Training == nil {
		out.WriteString("  ]\n}\n")
		return out.Flush()
	}
	out.WriteString("  ],\n")
	training, err := marshal(m.Training, "  ")
	if err != nil {
		return err
	}
	out.WriteString("  \"training\": ")
	out.Write(training)
	out.WriteString("\n}\n")
	return out.Flush()
}

// marshal encodes value without escaping HTML characters, indented with
// prefix when prefix is not empty.
func marshal(value any, prefix string) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if prefix != "" {
		encoder.SetIndent(prefix, "  ")
	}
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func writeFloats(out *bufio.Writer, values []float64) {
	var buf [32]byte
	for i, v := range values {
		if i > 0 {
			out.WriteString(", ")
		}
		out.Write(strconv.AppendFloat(buf[:0], v, 'g', -1, 64))
	}
}
