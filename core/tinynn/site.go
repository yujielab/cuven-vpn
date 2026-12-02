package tinynn

import "fmt"

// Site is where a model runs; each site has its own caps (DESIGN12 §3.3,
// ROADMAP16 decision 23). Site ids are append-only.
type Site uint8

const (
	SiteTest         Site = 0 // tests and tooling only; never accepted by a product loader
	SiteShaperSelect Site = 1 // U1 selector (extension)
	SiteThrottle     Site = 2 // U3 classifier (extension)
	SiteRelease      Site = 3 // U7 release policy (extension, relay)
	SiteTrackerFlow  Site = 4 // U9b flow recogniser (extension)
	SiteNames        Site = 5 // U2 domain-risk names (app)
	SiteTrackerNames Site = 6 // tracker.cvnn (app and extension; DESIGN13 C7(a))
	SiteSelfcheck    Site = 7 // D15-I7 integer sketch (extension)
	siteCount             = 8
)

// Caps are a site's structural limits.
type Caps struct {
	Inputs, Layers, Width, Outputs int
	// MACs bounds multiply-adds per inference (a sparse first layer counts
	// MaxActive rows).
	MACs int
	// FileSize bounds the encoded file.
	FileSize int
	// Sparse allows a sparse first layer; Extension marks sites that run in
	// the Network Extension.
	Sparse, Extension bool
	// Monotone requires a sign mask with at least one masked input and at
	// least one output proven monotone (U3: more evidence of throttling can
	// never lower the suspect score).
	Monotone bool
}

var caps = [siteCount]Caps{
	SiteTest:         {Inputs: MaxFanIn, Layers: MaxLayers, Width: MaxWidth, Outputs: MaxWidth, MACs: 1 << 20, FileSize: MaxFileSize, Sparse: true},
	SiteShaperSelect: {Inputs: 32, Layers: 2, Width: 32, Outputs: 8, MACs: 2048, FileSize: 16 << 10, Extension: true},
	SiteThrottle:     {Inputs: 32, Layers: 2, Width: 32, Outputs: 8, MACs: 2048, FileSize: 16 << 10, Extension: true, Monotone: true},
	SiteRelease:      {Inputs: 16, Layers: 3, Width: 32, Outputs: 17, MACs: 1024, FileSize: 8 << 10, Extension: true},
	SiteTrackerFlow:  {Inputs: 4096, Layers: 3, Width: 32, Outputs: 8, MACs: 8192, FileSize: 128 << 10, Sparse: true, Extension: true},
	SiteNames:        {Inputs: 4096, Layers: 3, Width: 64, Outputs: 8, MACs: 16384, FileSize: 512 << 10, Sparse: true},
	SiteTrackerNames: {Inputs: 4096, Layers: 1, Width: 4, Outputs: 4, MACs: 4096 * 4, FileSize: 64 << 10, Sparse: true, Extension: true},
	SiteSelfcheck:    {Inputs: 32, Layers: 2, Width: 64, Outputs: 8, MACs: 4096, FileSize: 64 << 10, Extension: true},
}

// Caps returns the site's caps; an unknown site has none (every check fails).
func (s Site) Caps() Caps {
	if int(s) >= siteCount {
		return Caps{}
	}
	return caps[s]
}

func (s Site) String() string {
	names := [...]string{"test", "shaper-select", "throttle", "release", "trackerflow", "names", "tracker-names", "selfcheck"}
	if int(s) < len(names) {
		return names[s]
	}
	return fmt.Sprintf("site(%d)", uint8(s))
}
