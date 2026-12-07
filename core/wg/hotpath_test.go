package wg

import (
	"bytes"
	"context"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// TestSealedCapsuleMatchesAppend checks H6: the capsule writeSealed queues is appendTCPCapsule's.
func TestSealedCapsuleMatchesAppend(t *testing.T) {
	codec := perfCodec(t)
	for _, size := range []int{0, 10, 60, 1280} {
		buf, err := codec.SealLimitHeadroom(tcpCapsuleHeadroom, cuventransport.ClientToServer, cuventransport.Data, perfMessage(size), cuventransport.MaxDatagramSize)
		if err != nil {
			t.Fatal(err)
		}
		envelope := bytes.Clone(buf[tcpCapsuleHeadroom:])
		ctx, cancel := context.WithCancel(context.Background())
		c := &tcpCarrier{ctx: ctx, cancel: cancel, queue: sendq.New(4, 4), sealed: true}
		if err := c.writeSealed(buf, tcpCapsuleHeadroom, false, sendq.Tag{}); err != nil {
			t.Fatal(err)
		}
		got, _, ok := c.queue.Pop(ctx.Done())
		cancel()
		if !ok || !bytes.Equal(got, appendTCPCapsule(envelope)) {
			t.Fatalf("size %d: sealed capsule differs from appendTCPCapsule", size)
		}
		kind, payload, err := codec.Open(cuventransport.ClientToServer, envelope)
		if err != nil || kind != cuventransport.Data || !bytes.Equal(payload, perfMessage(size)) {
			t.Fatalf("size %d: envelope does not open: %v", size, err)
		}
	}
}
