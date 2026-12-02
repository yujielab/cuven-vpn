package modules

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestPinnedKeys(t *testing.T) {
	keys := PinnedKeys()
	if len(keys) == 0 {
		t.Fatal("no pinned key")
	}
	seen := map[string]bool{}
	for _, key := range keys {
		if len(key.Public) != ed25519.PublicKeySize || KeyID(key.Public) != key.ID || len(key.ID) != 16 || seen[key.ID] {
			t.Fatalf("malformed pinned key %+v", key)
		}
		seen[key.ID] = true
	}
	if !seen["6b9d4cb2d0b9e093"] {
		t.Fatal("the bootstrap key is not pinned")
	}
}

func TestSignatureAcceptAndReject(t *testing.T) {
	pub := newPublisher(t)
	pub.add(Throttle, 2, throttleFiles(t, nil), nil)
	index, sig := pub.publish()
	if err := VerifySignature(pub.keys(), index, sig); err != nil {
		t.Fatalf("a valid signature was refused: %v", err)
	}
	if _, err := VerifyIndex(pub.keys(), index, sig, testNow); err != nil {
		t.Fatalf("a valid index was refused: %v", err)
	}

	other := newPublisher(t)
	// A key the app does not trust.
	if err := VerifySignature(pub.keys(), index, Sign(other.private, index)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	// Another key claiming a trusted key's id.
	var forged Signature
	if err := json.Unmarshal(Sign(other.private, index), &forged); err != nil {
		t.Fatal(err)
	}
	forged.Key = pub.key.ID
	forgedData, _ := json.Marshal(forged)
	if err := VerifySignature(pub.keys(), index, forgedData); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key under a trusted id: %v", err)
	}
	// A tampered index.
	tampered := bytes.Replace(index, []byte(`"seq": 1`), []byte(`"seq": 9`), 1)
	if bytes.Equal(tampered, index) {
		t.Fatal("the index was not tampered")
	}
	if err := VerifySignature(pub.keys(), tampered, sig); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered index: %v", err)
	}
	if err := VerifySignature(pub.keys(), append(append([]byte(nil), index...), ' '), sig); !errors.Is(err, ErrSignature) {
		t.Fatalf("index with a trailing byte: %v", err)
	}
	// Malformed and oversized signature files.
	for name, bad := range map[string][]byte{
		"empty":       nil,
		"not JSON":    []byte("not a signature"),
		"short sig":   []byte(`{"v":1,"key":"` + pub.key.ID + `","sig":"AAAA"}`),
		"version 2":   bytes.Replace(sig, []byte(`"v":1`), []byte(`"v":2`), 1),
		"extra field": bytes.Replace(sig, []byte(`"v":1`), []byte(`"v":1,"x":0`), 1),
		"oversized":   bytes.Repeat([]byte(" "), MaxSignatureSize+1),
		"raw ed25519": ed25519.Sign(pub.private, index),
	} {
		if err := VerifySignature(pub.keys(), index, bad); err == nil {
			t.Errorf("%s signature accepted", name)
		}
	}
	// Expiry.
	if _, err := VerifyIndex(pub.keys(), index, sig, testNow.AddDate(1, 0, 1)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired index: %v", err)
	}
}

func TestParseIndexChecks(t *testing.T) {
	pub := newPublisher(t)
	pub.add(Throttle, 2, throttleFiles(t, nil), nil)
	index, _ := pub.publish()
	if _, err := ParseIndex(index); err != nil {
		t.Fatal(err)
	}
	entry := func(mutate func(map[string]any)) []byte {
		var doc map[string]any
		_ = json.Unmarshal(index, &doc)
		mutate(doc["modules"].([]any)[0].(map[string]any))
		data, _ := json.Marshal(doc)
		return data
	}
	top := func(mutate func(map[string]any)) []byte {
		var doc map[string]any
		_ = json.Unmarshal(index, &doc)
		mutate(doc)
		data, _ := json.Marshal(doc)
		return data
	}
	for name, data := range map[string][]byte{
		"version 2":         top(func(d map[string]any) { d["v"] = 2 }),
		"seq 0":             top(func(d map[string]any) { d["seq"] = 0 }),
		"expires < issued":  top(func(d map[string]any) { d["expires"] = "2020-01-01T00:00:00Z" }),
		"path traversal":    entry(func(e map[string]any) { e["file"] = "packages/../../etc" }),
		"absolute path":     entry(func(e map[string]any) { e["file"] = "/packages/x.json" }),
		"other directory":   entry(func(e map[string]any) { e["file"] = "other/x.json" }),
		"bad hash":          entry(func(e map[string]any) { e["sha256"] = "XYZ" }),
		"oversized package": entry(func(e map[string]any) { e["size"] = MaxPackageSize + 1 }),
		"version 0":         entry(func(e map[string]any) { e["version"] = 0 }),
		"bad id":            entry(func(e map[string]any) { e["id"] = "Shaper!" }),
		"minCore 0":         entry(func(e map[string]any) { e["minCore"] = 0 }),
		"required > cases":  entry(func(e map[string]any) { e["requiredCases"] = 99 }),
		"duplicate": top(func(d map[string]any) {
			list := d["modules"].([]any)
			d["modules"] = append(list, list[0])
		}),
		"trailing data": append(append([]byte(nil), index...), "{}"...),
		"oversized":     append(append([]byte(nil), index...), bytes.Repeat([]byte(" "), MaxIndexSize)...),
	} {
		if _, err := ParseIndex(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Unknown fields and unknown module ids are tolerated, for later formats.
	extended := top(func(d map[string]any) {
		d["future"] = true
		list := d["modules"].([]any)
		future := map[string]any{}
		for k, v := range list[0].(map[string]any) {
			future[k] = v
		}
		future["id"], future["extra"] = "future-module", "x"
		d["modules"] = append(list, future)
	})
	if _, err := ParseIndex(extended); err != nil {
		t.Fatalf("an index with unknown fields and modules was refused: %v", err)
	}
	if !strings.Contains(string(index), `"issued": "2026-12-02T11:00:00Z"`) {
		t.Fatalf("times are not RFC 3339 seconds: %s", index)
	}
}
