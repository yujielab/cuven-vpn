// Package shaping is an EXPERIMENTAL neural-network size policy for Cuven
// version 3 envelopes. It is off by default and must be selected explicitly.
//
// # What it does
//
// Neural implements cuventransport.SizePolicy: for every envelope the codec
// asks it for a total wire length between the unpadded length (minWire) and
// the largest length allowed (maxWire), and the codec fills the difference
// with random padding inside the ciphertext. Neural evaluates a tiny
// multilayer perceptron (see Model) whose inputs are the size bin of minWire,
// the direction, the envelope kind, the bins chosen for the previous four
// envelopes of the same direction and the inter-arrival time class
// (thresholds 0.1, 1, 5, 20, 100, 500 and 2000 ms; the first envelope of a
// direction uses the last class). It masks the bins outside
// [minWire, maxWire], samples a bin from the softmax of the remaining scores
// with a ChaCha8 generator seeded from crypto/rand, and returns a uniform size
// inside the feasible part of that bin.
//
// The result is always within [minWire, maxWire] and never above
// cuventransport.MaxDatagramSize. If the network produces a non-finite score
// (impossible for a validated model unless memory is corrupted) the call is
// answered by cuventransport.DefaultSizePolicy and counted by Fallbacks. A
// Neural is safe for concurrent use; TargetSize does not allocate and takes
// about 2.3 µs on a 2.1 GHz Xeon (BenchmarkNeuralTargetSize, linux/amd64),
// against 53 ns for the bucket policy.
//
// # What it does not do
//
// The policy only chooses padding lengths. Encryption, authentication,
// replay protection and the wire format never depend on it, and a faulty
// model can at worst waste bandwidth. It does not change timing, packet
// counts or volume, which remain those of the WireGuard traffic inside the
// tunnel. Padding cannot shrink a datagram, so a target with packets smaller
// than Cuven's envelopes (79 bytes for a WireGuard keepalive, 127 bytes for an
// IPv4 TCP acknowledgement inside the tunnel) cannot be matched there.
//
// Its effectiveness against real censors is unverified. The trainer measures
// only how well two simple size-only discriminators separate a target trace
// from shaped traffic; a lower accuracy against them is no evidence that a
// real classifier, which may use timing, flow statistics or active probing,
// is fooled.
//
// # The shipped model is a synthetic demonstration
//
// model/default.json, loaded by NewNeural, was trained by
// cmd/cuven-shaper-train on its built-in SYNTHETIC QUIC-like target (a
// generative model written for the tool, not a recording of any application)
// and its built-in synthetic WireGuard workload. It imitates no real
// application; real mimicry requires training on your own captures of the
// traffic you want to resemble. It is reproduced byte for byte, from the core
// directory, by
//
//	go run ./cmd/cuven-shaper-train -synthetic-target -seed 1 -out shaping/model/default.json
//
// and checked by
//
//	CUVEN_SHAPER_REPRODUCE=1 go test -run TestShippedModelIsReproducible ./cmd/cuven-shaper-train
//
// The command reported, on 36,202 held-out target packets and 36,286
// held-out workload packets, with 750 held-out 32-packet windows per class:
//
//	policy   held-out  linear  MLP     overhead  relative
//	neural   0.6847    0.6847  0.6653  74.76 B   7.97%
//	bucket   0.9993    0.9993  0.9987  37.13 B   3.96%
//	none     1.0000    1.0000  1.0000   0.00 B   0.00%
//
// "held-out" is the accuracy of the stronger discriminator (0.5 is chance),
// "overhead" the mean padding per envelope and "relative" the padding as a
// fraction of the unpadded bytes. On this synthetic target the neural policy
// is harder to separate than bucket padding at about twice its overhead. The
// synthetic target's acknowledgements were deliberately kept at sizes a
// padded WireGuard acknowledgement can reach; with real QUIC captures, whose
// acknowledgements are often 40 to 60 bytes, the gap would be smaller.
//
// # Model format
//
// A model is JSON (see Model, LoadModel and Model.WriteJSON): format
// "cuven-shaper-mlp", version 1, Bins as inclusive upper bounds of 2 to 64
// size bins ending at cuventransport.MaxDatagramSize, and 1 to 4 fully
// connected layers (tanh hidden layers, linear output, at most 256 units,
// parameters bounded by MaxWeight). LoadModel rejects unknown fields,
// trailing data and files over MaxModelSize. A training record without file
// paths or addresses is kept for information.
//
// Inference and training share the input encoding and the sampler
// (internal/feature) and use portable implementations of exp, log and tanh
// with no fused multiply-add (internal/detmath), so a model and seed give the
// same sizes in the trainer's evaluation and in Simulator. Training output is
// designed to be identical on every architecture; that has been verified on
// linux/amd64 only.
package shaping
