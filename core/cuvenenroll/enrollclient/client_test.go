package enrollclient

import (
	"errors"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
)

// Every error Enroll returns is a *cuvenenroll.Error.
func TestEnrollErrorType(t *testing.T) {
	_, err := Enroll(t.Context(), Params{})
	var enrollErr *cuvenenroll.Error
	if !errors.As(err, &enrollErr) || enrollErr.Code == "" {
		t.Fatalf("error %v", err)
	}
}
