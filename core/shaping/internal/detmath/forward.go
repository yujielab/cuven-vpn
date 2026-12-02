// Package detmath forwards to core/internal/detmath, where the portable
// elementary functions moved (ROADMAP16 W2, N1) so that core/tinynn/train and
// other trainers outside core/shaping can use them. It remains only for
// shaping/neural.go, whose W1 FLOOR lane is in flight in the lead session;
// delete it once that file imports core/internal/detmath.
package detmath

import "github.com/yujielab/cuven-vpn/core/internal/detmath"

// Exp forwards to detmath.Exp.
func Exp(x float64) float64 { return detmath.Exp(x) }

// Tanh forwards to detmath.Tanh.
func Tanh(x float64) float64 { return detmath.Tanh(x) }

// Log forwards to detmath.Log.
func Log(x float64) float64 { return detmath.Log(x) }

// Dot forwards to detmath.Dot.
func Dot(a, b []float64) float64 { return detmath.Dot(a, b) }
