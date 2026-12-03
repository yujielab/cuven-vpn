//go:build trackerlab

package trackerlab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ctEndpoint is crt.sh's JSON search: public Certificate Transparency log data (facts, no licence restriction).
var ctEndpoint = "https://crt.sh/"

const maxCTResponse = 64 << 20

// MineCT returns the distinct host names below zone that appear in Certificate Transparency logs, as candidates
// for human review: names only, never added to the catalogue without vendor evidence. Wildcards are reduced to
// the name they cover ("*.a.zone" → "a.zone").
func MineCT(ctx context.Context, client *http.Client, zone string) ([]string, error) {
	if err := validName(zone); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	q := url.Values{"q": {"%." + zone}, "output": {"json"}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ctEndpoint+"?"+q.Encode(), nil)
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCTResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxCTResponse {
		return nil, fmt.Errorf("crt.sh: response too large")
	}
	return ParseCT(body, zone)
}

// ParseCT reads crt.sh's JSON (an array of objects whose name_value holds newline-separated names) and returns
// the sorted distinct names at or below zone.
func ParseCT(body []byte, zone string) ([]string, error) {
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("crt.sh: %w", err)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		for _, name := range strings.Split(r.NameValue, "\n") {
			name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
			name = strings.TrimPrefix(name, "*.")
			if name == "" || !covers(zone, name) || validName(name) != nil {
				continue
			}
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}
