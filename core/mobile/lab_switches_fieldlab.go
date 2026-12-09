//go:build fieldlab

package mobile

// RelayGrantedSpeculative reports SetRelayGrantedSpeculative's remembered bit, for the lab's switch dump
// (internal/fieldlab/speed). Only in a fieldlab build, so it is not an entry of the app's API (TestQuietAtEveryEntry).
func RelayGrantedSpeculative() bool { return relayGrantedSpeculative.Load() }
