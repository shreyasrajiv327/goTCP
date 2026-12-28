package tcp

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"tcpFromScratch/transport"
)

type scriptedPacketTransport struct {
	incoming []transport.Packet
	sent     []transport.Packet
}

func (s *scriptedPacketTransport) Send(packet transport.Packet) error {
	packet.Segment = append([]byte(nil), packet.Segment...)
	s.sent = append(s.sent, packet)
	return nil
}

func (s *scriptedPacketTransport) Receive(ctx context.Context) (transport.Packet, error) {
	if len(s.incoming) == 0 {
		<-ctx.Done()
		return transport.Packet{}, ctx.Err()
	}

	packet := s.incoming[0]
	s.incoming = s.incoming[1:]
	packet.Segment = append([]byte(nil), packet.Segment...)
	return packet, nil
}

func (s *scriptedPacketTransport) Close() error {
	return nil
}

func makeHandshakePacket(
	t *testing.T,
	source, destination netip.Addr,
	header TCPHeader,
) transport.Packet {
	t.Helper()

	segment, err := marshalHandshakeSegment(source, destination, header)
	if err != nil {
		t.Fatalf("marshalHandshakeSegment() error: %v", err)
	}

	return transport.Packet{
		Source:      source,
		Destination: destination,
		Segment:     segment,
	}
}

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
	if client.SendUnacknowledged != 1001 {
		t.Errorf("client SendUnacknowledged = %d, want 1001", client.SendUnacknowledged)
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

func TestDialRejectsInvalidSYNACK(t *testing.T) {
	clientAddress := netip.MustParseAddr("192.0.2.1")
	serverAddress := netip.MustParseAddr("192.0.2.2")

	tests := []struct {
		name            string
		acknowledgment  uint32
		flags           uint8
		corruptChecksum bool
		wantErr         error
	}{
		{
			name:           "incorrect ACK",
			acknowledgment: 1002,
			flags:          FlagSYN | FlagACK,
			wantErr:        ErrInvalidHandshakeACK,
		},
		{
			name:           "unexpected flags",
			acknowledgment: 1001,
			flags:          FlagACK,
			wantErr:        ErrUnexpectedHandshakeFlags,
		},
		{
			name:            "corrupted checksum",
			acknowledgment:  1001,
			flags:           FlagSYN | FlagACK,
			corruptChecksum: true,
			wantErr:         ErrInvalidTCPChecksum,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			packet := makeHandshakePacket(t, serverAddress, clientAddress, TCPHeader{
				SourcePort:      80,
				DestinationPort: 12345,
				SequenceNumber:  5000,
				Acknowledgment:  test.acknowledgment,
				DataOffset:      5,
				Flags:           test.flags,
				WindowSize:      4096,
			})
			if test.corruptChecksum {
				packet.Segment[16] ^= 0xff
			}

			packetTransport := &scriptedPacketTransport{
				incoming: []transport.Packet{packet},
			}
			client := NewConnection(12345, 80)

			err := client.Dial(
				context.Background(),
				packetTransport,
				clientAddress,
				serverAddress,
				80,
				1000,
			)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("Dial() error = %v, want %v", err, test.wantErr)
			}
		})
	}
}

func TestAcceptRejectsIncorrectFinalACK(t *testing.T) {
	clientAddress := netip.MustParseAddr("192.0.2.1")
	serverAddress := netip.MustParseAddr("192.0.2.2")

	packetTransport := &scriptedPacketTransport{
		incoming: []transport.Packet{
			makeHandshakePacket(t, clientAddress, serverAddress, TCPHeader{
				SourcePort:      12345,
				DestinationPort: 80,
				SequenceNumber:  1000,
				DataOffset:      5,
				Flags:           FlagSYN,
				WindowSize:      4096,
			}),
			makeHandshakePacket(t, clientAddress, serverAddress, TCPHeader{
				SourcePort:      12345,
				DestinationPort: 80,
				SequenceNumber:  1001,
				Acknowledgment:  5002,
				DataOffset:      5,
				Flags:           FlagACK,
				WindowSize:      4096,
			}),
		},
	}

	server := NewConnection(80, 12345)
	err := server.Accept(context.Background(), packetTransport, serverAddress, 5000)
	if !errors.Is(err, ErrInvalidHandshakeACK) {
		t.Fatalf("Accept() error = %v, want %v", err, ErrInvalidHandshakeACK)
	}
}

func TestAcceptResendsSYNACKForDuplicateSYN(t *testing.T) {
	clientAddress := netip.MustParseAddr("192.0.2.1")
	serverAddress := netip.MustParseAddr("192.0.2.2")

	syn := makeHandshakePacket(t, clientAddress, serverAddress, TCPHeader{
		SourcePort:      12345,
		DestinationPort: 80,
		SequenceNumber:  1000,
		DataOffset:      5,
		Flags:           FlagSYN,
		WindowSize:      4096,
	})
	finalACK := makeHandshakePacket(t, clientAddress, serverAddress, TCPHeader{
		SourcePort:      12345,
		DestinationPort: 80,
		SequenceNumber:  1001,
		Acknowledgment:  5001,
		DataOffset:      5,
		Flags:           FlagACK,
		WindowSize:      4096,
	})

	packetTransport := &scriptedPacketTransport{
		incoming: []transport.Packet{syn, syn, finalACK},
	}
	server := NewConnection(80, 12345)

	if err := server.Accept(context.Background(), packetTransport, serverAddress, 5000); err != nil {
		t.Fatalf("Accept() error: %v", err)
	}
	if server.State != StateEstablished {
		t.Fatalf("server state = %v, want ESTABLISHED", server.State)
	}
	if len(packetTransport.sent) != 2 {
		t.Fatalf("server sent %d packets, want 2 SYN-ACKs", len(packetTransport.sent))
	}

	for i, packet := range packetTransport.sent {
		header, err := ParseTCPHeader(packet.Segment)
		if err != nil {
			t.Fatalf("ParseTCPHeader() for SYN-ACK %d: %v", i+1, err)
		}
		if header.Flags != FlagSYN|FlagACK {
			t.Errorf("SYN-ACK %d flags = %08b, want %08b", i+1, header.Flags, FlagSYN|FlagACK)
		}
		if err := VerifyTCPChecksum(serverAddress, clientAddress, packet.Segment); err != nil {
			t.Errorf("SYN-ACK %d checksum invalid: %v", i+1, err)
		}
	}
}

func TestDialTimesOutWaitingForSYNACK(t *testing.T) {
	clientAddress := netip.MustParseAddr("192.0.2.1")
	serverAddress := netip.MustParseAddr("192.0.2.2")

	packetTransport := &scriptedPacketTransport{}
	client := NewConnection(12345, 80)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := client.Dial(
		ctx,
		packetTransport,
		clientAddress,
		serverAddress,
		80,
		1000,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Dial() error = %v, want %v", err, context.DeadlineExceeded)
	}
}
