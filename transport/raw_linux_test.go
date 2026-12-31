package transport

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func newTestRawTCPTransport(t *testing.T) *RawTCPTransport {
	t.Helper()

	transport, err := NewRawTCPTransport(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("NewRawTCPTransport() error: %v", err)
	}
	return transport
}

func TestRawTCPTransportReceiveContextCancellation(t *testing.T) {
	transport := newTestRawTCPTransport(t)
	defer transport.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	_, err := transport.Receive(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Receive() error = %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestRawTCPTransportCloseUnblocksReceive(t *testing.T) {
	transport := newTestRawTCPTransport(t)

	result := make(chan error, 1)
	go func() {
		_, err := transport.Receive(context.Background())
		result <- err
	}()

	// Give Receive time to enter its wait loop before closing the socket.
	time.Sleep(75 * time.Millisecond)

	if err := transport.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}

	select {
	case err := <-result:
		if !errors.Is(err, ErrTransportClosed) {
			t.Fatalf("Receive() error = %v, want %v", err, ErrTransportClosed)
		}
	case <-time.After(time.Second):
		t.Fatal("Receive() did not return after Close()")
	}

	if err := transport.Close(); err != nil {
		t.Errorf("second Close() error: %v", err)
	}
}
