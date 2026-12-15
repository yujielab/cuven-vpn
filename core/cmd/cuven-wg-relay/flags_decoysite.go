package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// loadDecoySite reads (or, when missing, creates) the per-install seed of the generated default site (DESIGN19
// PROBE-2, -decoy-site-seed) and builds the site. The seed file holds 32 random bytes in hex; its modification time
// is the site's build time, so the pages' dates stay put across restarts. Without -decoy-site-seed, or with
// -decoy-url or -decoy-dir, there is no generated site.
func loadDecoySite(opts relayOptions) (*cuventransport.GeneratedSite, error) {
	path := opts.persona.siteSeed
	if path == "" || opts.decoyURL != "" || opts.decoyDir != "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		// New installs seed generator v2: a leading version byte then 32 entropy bytes (cuventransport.decoySiteV2).
		seed := make([]byte, 33)
		seed[0] = 2
		rand.Read(seed[1:])
		if err := os.WriteFile(path, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("-decoy-site-seed: %w", err)
		}
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("-decoy-site-seed: %w", err)
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, errors.New("-decoy-site-seed: the file must hold the seed in hex")
	}
	// A new seed (above) is the 33-byte v2 form; a legacy file holds 32 bytes with no version byte. Either is passed
	// to GenerateDecoySite as-is: it reads the exact v2 form as v2 and every other seed (the legacy 32 bytes) as v1,
	// keyed on the whole seed, so a deployed site and its page dates stay put without rewriting the file.
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("-decoy-site-seed: %w", err)
	}
	site, err := cuventransport.GenerateDecoySite(seed, info.ModTime())
	if err != nil {
		return nil, fmt.Errorf("-decoy-site-seed: %w", err)
	}
	return site, nil
}
