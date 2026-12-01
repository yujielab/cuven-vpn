package cuventransport

import (
	"net/http/httptest"
	"testing"
	"time"
)

// A connection the relay does not serve over QUIC is never refused a hold.
func TestHoldConnectionOutsideQUIC(t *testing.T) {
	release, ok := HoldConnection(httptest.NewRequest("POST", "/", nil), 8*time.Second)
	if !ok || release == nil {
		t.Fatal("hold refused")
	}
	release()
	release()
}
