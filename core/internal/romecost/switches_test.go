package romecost

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/rometest"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/romeclient"
)

// The cost switches change how bytes are packed and acknowledged, never the bytes: with all of them on, an echoed
// flow over carrier Q comes back byte-exact both ways, and so does one without them.
func TestCostSwitchesCarry(t *testing.T) {
	for _, set := range []string{"", "coalesce,coalesce-relay,ack-every=1024,ack-every-relay=192", "readahead-relay", "readahead-relay,bulkread-relay", "keptwrite-relay"} {
		t.Run(set, func(t *testing.T) {
			exp.Set(set)
			t.Cleanup(func() { exp.Set("") })
			relay := rometest.Start(t, rometest.Options{Resume: true})
			link := relay.NewUser(t, "")
			s := romeclient.New(romeclient.Config{Link: link, Order: []romeclient.CarrierKind{romeclient.CarrierQ}})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := s.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			c, err := s.OpenTCP(ctx, rometest.EchoTCP(t))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			want := make([]byte, 2<<20)
			_, _ = rand.Read(want)
			go func() {
				for b := want; len(b) > 0; b = b[min(len(b), 16<<10):] {
					if _, err := c.Write(b[:min(len(b), 16<<10)]); err != nil {
						return
					}
				}
			}()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("the echo differs")
			}
			if st := s.Stats(); st.Carrier != romeclient.CarrierQ {
				t.Fatalf("carrier %v, want q", st.Carrier)
			}
		})
	}
}
