package tcp

import (
	"context"
	"net/netip"
	"testing"

	"tcpFromScratch/transport"
)

func TestThreeWayHandshake(t *testing.T) {
	clientAddress := netip.MustParseAddr("192.0.2.1")
	serverAddress := netip.MustParseAddr("192.0.2.2")

	clientTransport, serverTransport :=
		transport.NewMemoryLink(clientAddress, serverAddress)

	client := NewConnection(12345, 80)
	server := NewConnection(80, 12345)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serverDone := make(chan error, 1)
	go func() {
		serverDone <- server.Accept(
			ctx,
			serverTransport,
			serverAddress,
			5000,
		)
	}()

	err := client.Dial(
		ctx,
		clientTransport,
		clientAddress,
		serverAddress,
		80,
		1000,
	)
	if err != nil {
		t.Fatalf("Dial() returned error: %v", err)
	}

	if err := <-serverDone; err != nil {
		t.Fatalf("Accept() returned error: %v", err)
	}

	if client.State != StateEstablished {
		t.Fatalf("client state = %v, want ESTABLISHED", client.State)
	}
	if server.State != StateEstablished {
		t.Fatalf("server state = %v, want ESTABLISHED", server.State)
	}

	if client.SendNext != 1001 {
		t.Errorf("client SendNext = %d, want 1001", client.SendNext)
	}
	if client.ReceiveNext != 5001 {
		t.Errorf("client ReceiveNext = %d, want 5001", client.ReceiveNext)
	}
	if server.ReceiveNext != 1001 {
		t.Errorf("server ReceiveNext = %d, want 1001", server.ReceiveNext)
	}
	if server.SendNext != 5001 {
		t.Errorf("server SendNext = %d, want 5001", server.SendNext)
	}
}
