// Package shaping holds Cuven's EXPERIMENTAL size policies for version 3
// envelopes. Both are off by default and must be selected explicitly.
//
// # Provable (「报文大小整形」 mode 1, DESIGN12 U1)
//
// Provable is mode 1's policy: core/mobile's selectSizePolicy maps mode 1 to
// NewProvable, and a failure to load it fails the connection. For every
// envelope Provable:
//
//  1. draws the size the default bucket policy would choose
//     (cuventransport.BucketSize);
//  2. applies the W1 floor map: a draw that is not a bucket value (the
//     default's 0 to 32 random bytes where no bucket fits under the limit)
//     becomes maxWire, so no envelope with room is ever below BucketFloor or
//     unpadded;
//  3. post-processes that draw with a precomputed random table
//     (core/shaping/channel; tables solved offline by cuven-shaper-train
//     -solve), lengthening some envelopes, never shortening any, within a
//     padding budget earned on the draws.
//
// Steps 2 and 3 read only the draw, the public datagram limit, earlier draws
// and outputs (the budget) and the Low Data Mode and expensive-path switches;
// never the true length, the kind or the time. So, by the data-processing
// inequality, the sizes reveal about true lengths no more than default
// padding does, for any traffic. Measured on the synthetic lab prior
// (cuven-shaper-train -solve, limit 1452, +5 points): remaining length
// uncertainty 1.40 -> 1.78 bits; the oracle's best-guess target (<= 0.43) is
// NOT met (0.463), so it stays experimental. Low Data Mode sends the plain
// default draw. The U10 meter (core/shaping/meter) counts this tunnel's own
// envelopes for 诊断. The floor map costs padding only while a limit falls
// between buckets: computed exactly on the lab prior at every limit from 1200
// to 1452 it adds at most 0.153 point with the budget set aside (about 0.16
// with it), worst at 1231, just below the 1232 bucket; over uniform lengths at those limits total padding is 19.5 % with
// the floor against 19.2 % without (TestFloorCost, TestFloorCostUniform).
//
// # Neural (the W1 interim floor; no longer selected by mode 1)
//
// Neural implements cuventransport.SizePolicy: for every envelope the codec
// asks it for a total wire length between the unpadded length (minWire) and
// the largest length allowed (maxWire), and the codec fills the difference
// with random padding inside the ciphertext. Since ROADMAP16 W1 the network
// runs behind an interim floor, until DESIGN12 U1 replaces it:
//
//  1. Neural draws the size the default bucket policy would choose: the
//     smallest bucket that holds the envelope or, with probability 1/4, the
//     next one that fits. Where no bucket fits it takes maxWire instead of the
//     default's 0 to 32 random bytes, which depend on the true length.
//  2. It evaluates a tiny multilayer perceptron (see Model) as for a Data
//     envelope of exactly that size sent after a long pause: the inputs are
//     the size bin of the draw, the direction, kind Data, the bins chosen for
//     the previous four envelopes of the same direction and the last
//     inter-arrival class (the class of a direction's first envelope). It
//     masks the bins outside [draw, maxWire], samples a bin from the softmax
//     of the remaining scores with a ChaCha8 generator seeded from
//     crypto/rand, and returns a uniform size inside the feasible part of
//     that bin, clamped to [draw, maxWire].
//
// The true length enters only step 1, and neither the envelope's kind nor the
// clock enters at all, so the sizes are a randomised function of the default
// policy's draws and of the direction and the datagram limit, which an
// observer sees anyway. They therefore reveal about the true lengths no more
// than default bucket padding does, and at most the deterministic bucket
// (BucketFloor); no envelope is ever smaller than its draw. TestFloorExactLeak
// checks the bound from exact distributions, TestFloorIsolation exhaustively
// over lengths and TestFloorProperty over 10^7 draws. Simulator.FlooredSize
// replays the policy; Simulator.TargetSize runs the bare network, as the
// trainer and the module cases evaluate a model.
//
// The floor costs padding. On the trainer's synthetic WireGuard workload (6
// million packets, seeds 1 and 5) upstream envelopes carry 57 to 59 % of the
// unpadded bytes as padding, against 27 to 28 % with bucket padding and 18.5 %
// with the bare network, and the conditional entropy of the true length given
// the wire size rises from 1.21-1.22 bits (bucket) to 1.35-1.36 bits.
//
// The result is always within [minWire, maxWire] and never above
// cuventransport.MaxDatagramSize. If the network produces a non-finite score
// (impossible for a validated model unless memory is corrupted) the call is
// answered by the draw itself and counted by Fallbacks. A Neural is safe for
// concurrent use; TargetSize does not allocate and takes about 2.3 µs on a
// 2.1 GHz Xeon (BenchmarkNeuralTargetSize, linux/amd64), against 53 ns for the
// bucket policy.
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
// fraction of the unpadded bytes. These rows are the bare network shaping
// both directions: on this synthetic target it is harder to separate than
// bucket padding at about twice its overhead. The synthetic target's
// acknowledgements were deliberately kept at sizes a padded WireGuard
// acknowledgement can reach; with real QUIC captures, whose acknowledgements
// are often 40 to 60 bytes, the gap would be smaller.
//
// The tunnel runs the floor, and only upstream: the relay pads downstream
// envelopes with buckets. As deployed, the same two discriminators separate
// the synthetic target from shaped traffic with accuracy 0.987 (0.929 with
// the floor in both directions; seed 1, same windows), so the floor buys its
// length bound with the mimicry the bare network showed on this synthetic
// target. Over seeds 1 to 6 the stronger of the two reaches 0.987 to 1.000
// as deployed, against 0.978 to 0.995 for the bare network upstream and
// 0.989 to 1.000 for bucket padding (train.TestFloorDeployedAccuracy): all
// three are about equally easy to tell from the target.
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
