package tcp

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"tcpFromScratch/transport"
)

func TestSendDataBuildsChecksummedSegmentAndAdvancesSequence(t *testing.T) {
	localAddress := netip.MustParseAddr("192.0.2.1")
	remoteAddress := netip.MustParseAddr("192.0.2.2")
	payload := []byte("hello")

	packetTransport := &scriptedPacketTransport{}
	connection := newEstablishedDataConnection(
		localAddress, remoteAddress, 12345, 80, 1001, 1001, 5001,
	)

	if err := connection.SendData(packetTransport, payload); err != nil {
		t.Fatalf("SendData() error: %v", err)
	}

	if len(packetTransport.sent) != 1 {
		t.Fatalf("sent %d packets, want 1", len(packetTransport.sent))
	}

	packet := packetTransport.sent[0]
	header, gotPayload, err := ParseTCPSegment(packet.Segment)
	if err != nil {
		t.Fatalf("ParseTCPSegment() error: %v", err)
	}
	if err := VerifyTCPChecksum(localAddress, remoteAddress, packet.Segment); err != nil {
		t.Fatalf("VerifyTCPChecksum() error: %v", err)
	}

	if packet.Destination != remoteAddress {
		t.Errorf("destination = %s, want %s", packet.Destination, remoteAddress)
	}
	if header.SourcePort != connection.LocalPort ||
		header.DestinationPort != connection.RemotePort {
		t.Errorf("ports = %d -> %d, want %d -> %d",
			header.SourcePort, header.DestinationPort,
			connection.LocalPort, connection.RemotePort)
	}
	if header.SequenceNumber != 1001 || header.Acknowledgment != 5001 {
		t.Errorf("sequence/ack = %d/%d, want 1001/5001",
			header.SequenceNumber, header.Acknowledgment)
	}
	if header.Flags != FlagACK {
		t.Errorf("flags = %08b, want ACK (%08b)", header.Flags, FlagACK)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Errorf("payload = %q, want %q", gotPayload, payload)
	}
	if connection.SendNext != 1006 {
		t.Errorf("SendNext = %d, want 1006", connection.SendNext)
	}
	if connection.SendUnacknowledged != 1001 {
		t.Errorf("SendUnacknowledged = %d, want 1001", connection.SendUnacknowledged)
	}
	if !bytes.Equal(connection.sendBuffer, payload) {
		t.Errorf("sendBuffer = %q, want %q", connection.sendBuffer, payload)
	}
}

func TestSendDataRequiresEstablishedConnection(t *testing.T) {
	packetTransport := &scriptedPacketTransport{}
	connection := NewConnection(12345, 80)

	err := connection.SendData(packetTransport, []byte("hello"))
	if !errors.Is(err, ErrConnectionNotEstablished) {
		t.Fatalf("SendData() error = %v, want %v", err, ErrConnectionNotEstablished)
	}
	if len(packetTransport.sent) != 0 {
		t.Fatalf("sent %d packets on a closed connection, want 0", len(packetTransport.sent))
	}
}

func TestInMemoryDataTransferAndACK(t *testing.T) {
	clientAddress := netip.MustParseAddr("192.0.2.1")
	serverAddress := netip.MustParseAddr("192.0.2.2")
	clientTransport, serverTransport := transport.NewMemoryLink(clientAddress, serverAddress)

	client := newEstablishedDataConnection(clientAddress, serverAddress, 12345, 80, 1001, 1001, 5001)
	server := newEstablishedDataConnection(serverAddress, clientAddress, 80, 12345, 5001, 5001, 1001)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	for _, part := range []string{"first ", "second"} {
		if err := client.SendData(clientTransport, []byte(part)); err != nil {
			t.Fatalf("SendData(%q) error: %v", part, err)
		}
	}

	var received []byte
	for range 2 {
		payload, err := server.ReceiveData(ctx, serverTransport)
		if err != nil {
			t.Fatalf("server ReceiveData() error: %v", err)
		}
		received = append(received, payload...)
	}
	if string(received) != "first second" {
		t.Fatalf("received = %q, want %q", received, "first second")
	}

	for range 2 {
		payload, err := client.ReceiveData(ctx, clientTransport)
		if err != nil {
			t.Fatalf("client ReceiveData() for ACK error: %v", err)
		}
		if len(payload) != 0 {
			t.Fatalf("ACK delivered payload %q, want empty", payload)
		}
	}

	if client.SendUnacknowledged != client.SendNext {
		t.Errorf("client SND.UNA = %d, SND.NXT = %d after ACKs",
			client.SendUnacknowledged, client.SendNext)
	}
	if len(client.sendBuffer) != 0 {
		t.Errorf("client sendBuffer = %q after ACKs, want empty", client.sendBuffer)
	}
	if server.ReceiveNext != client.SendNext {
		t.Errorf("server RCV.NXT = %d, client SND.NXT = %d",
			server.ReceiveNext, client.SendNext)
	}
}

func TestReceiveDataBuffersOutOfOrderAndDiscardsDuplicates(t *testing.T) {
	localAddress := netip.MustParseAddr("192.0.2.2")
	remoteAddress := netip.MustParseAddr("192.0.2.1")
	connection := newEstablishedDataConnection(localAddress, remoteAddress, 80, 12345, 5001, 5001, 1001)

	packetTransport := &scriptedPacketTransport{
		incoming: []transport.Packet{
			makeDataPacket(t, remoteAddress, localAddress, 12345, 80, 1003, 5001, []byte("cd")),
			makeDataPacket(t, remoteAddress, localAddress, 12345, 80, 1003, 5001, []byte("cd")),
			makeDataPacket(t, remoteAddress, localAddress, 12345, 80, 1001, 5001, []byte("ab")),
			makeDataPacket(t, remoteAddress, localAddress, 12345, 80, 1001, 5001, []byte("ab")),
		},
	}

	ctx := context.Background()
	wantPayloads := []string{"", "", "abcd", ""}
	for i, want := range wantPayloads {
		payload, err := connection.ReceiveData(ctx, packetTransport)
		if err != nil {
			t.Fatalf("ReceiveData() packet %d error: %v", i+1, err)
		}
		if string(payload) != want {
			t.Errorf("packet %d delivered %q, want %q", i+1, payload, want)
		}
	}

	if connection.ReceiveNext != 1005 {
		t.Errorf("ReceiveNext = %d, want 1005", connection.ReceiveNext)
	}
	if len(packetTransport.sent) != len(wantPayloads) {
		t.Fatalf("sent %d ACKs, want %d", len(packetTransport.sent), len(wantPayloads))
	}

	wantACKs := []uint32{1001, 1001, 1005, 1005}
	for i, packet := range packetTransport.sent {
		header, payload, err := ParseTCPSegment(packet.Segment)
		if err != nil {
			t.Fatalf("ParseTCPSegment() for ACK %d: %v", i+1, err)
		}
		if err := VerifyTCPChecksum(localAddress, remoteAddress, packet.Segment); err != nil {
			t.Fatalf("ACK %d checksum invalid: %v", i+1, err)
		}
		if len(payload) != 0 {
			t.Errorf("ACK %d payload = %q, want empty", i+1, payload)
		}
		if header.Acknowledgment != wantACKs[i] {
			t.Errorf("ACK %d acknowledges %d, want %d",
				i+1, header.Acknowledgment, wantACKs[i])
		}
	}
}

func TestReceiveDataProcessesPartialAndRejectsFutureACK(t *testing.T) {
	localAddress := netip.MustParseAddr("192.0.2.1")
	remoteAddress := netip.MustParseAddr("192.0.2.2")
	connection := newEstablishedDataConnection(localAddress, remoteAddress, 12345, 80, 1001, 1001, 5001)
	packetTransport := &scriptedPacketTransport{}

	if err := connection.SendData(packetTransport, []byte("hello")); err != nil {
		t.Fatalf("SendData() error: %v", err)
	}
	packetTransport.incoming = []transport.Packet{
		makeDataPacket(t, remoteAddress, localAddress, 80, 12345, 5001, 1003, nil),
		makeDataPacket(t, remoteAddress, localAddress, 80, 12345, 5001, 1007, nil),
	}

	if _, err := connection.ReceiveData(context.Background(), packetTransport); err != nil {
		t.Fatalf("ReceiveData() for partial ACK error: %v", err)
	}
	if connection.SendUnacknowledged != 1003 {
		t.Errorf("SendUnacknowledged = %d, want 1003", connection.SendUnacknowledged)
	}
	if string(connection.sendBuffer) != "llo" {
		t.Errorf("sendBuffer = %q, want %q", connection.sendBuffer, "llo")
	}

	if _, err := connection.ReceiveData(context.Background(), packetTransport); !errors.Is(err, ErrInvalidDataACK) {
		t.Fatalf("ReceiveData() future ACK error = %v, want %v", err, ErrInvalidDataACK)
	}
	if connection.SendUnacknowledged != 1003 || string(connection.sendBuffer) != "llo" {
		t.Errorf("future ACK changed send state: SND.UNA=%d, sendBuffer=%q",
			connection.SendUnacknowledged, connection.sendBuffer)
	}
}

func TestReceiveDataRejectsACKWithUnexpectedSequenceWithoutUpdatingSendState(t *testing.T) {
	localAddress := netip.MustParseAddr("192.0.2.1")
	remoteAddress := netip.MustParseAddr("192.0.2.2")
	connection := newEstablishedDataConnection(localAddress, remoteAddress, 12345, 80, 1001, 1001, 5001)
	packetTransport := &scriptedPacketTransport{}
	if err := connection.SendData(packetTransport, []byte("hello")); err != nil {
		t.Fatalf("SendData() error: %v", err)
	}

	packetTransport.incoming = []transport.Packet{
		makeDataPacket(t, remoteAddress, localAddress, 80, 12345, 5002, 1003, nil),
	}
	if _, err := connection.ReceiveData(context.Background(), packetTransport); !errors.Is(err, ErrInvalidDataSequence) {
		t.Fatalf("ReceiveData() error = %v, want %v", err, ErrInvalidDataSequence)
	}
	if connection.SendUnacknowledged != 1001 || string(connection.sendBuffer) != "hello" {
		t.Errorf("invalid ACK changed send state: SND.UNA=%d, sendBuffer=%q",
			connection.SendUnacknowledged, connection.sendBuffer)
	}
}

func TestReceiveDataRejectsCorruptedChecksum(t *testing.T) {
	localAddress := netip.MustParseAddr("192.0.2.2")
	remoteAddress := netip.MustParseAddr("192.0.2.1")
	connection := newEstablishedDataConnection(localAddress, remoteAddress, 80, 12345, 5001, 5001, 1001)
	packet := makeDataPacket(t, remoteAddress, localAddress, 12345, 80, 1001, 5001, []byte("data"))
	packet.Segment[16] ^= 0xff
	packetTransport := &scriptedPacketTransport{
		incoming: []transport.Packet{packet},
	}

	if _, err := connection.ReceiveData(context.Background(), packetTransport); !errors.Is(err, ErrInvalidTCPChecksum) {
		t.Fatalf("ReceiveData() error = %v, want %v", err, ErrInvalidTCPChecksum)
	}
	if connection.ReceiveNext != 1001 || len(packetTransport.sent) != 0 {
		t.Errorf("corrupt segment changed receive state or sent an ACK: RCV.NXT=%d, sent=%d",
			connection.ReceiveNext, len(packetTransport.sent))
	}
}

func TestReceiveDataIgnoresPayloadOutsideReceiveWindow(t *testing.T) {
	localAddress := netip.MustParseAddr("192.0.2.2")
	remoteAddress := netip.MustParseAddr("192.0.2.1")
	connection := newEstablishedDataConnection(localAddress, remoteAddress, 80, 12345, 5001, 5001, 1001)
	packetTransport := &scriptedPacketTransport{
		incoming: []transport.Packet{
			makeDataPacket(
				t, remoteAddress, localAddress, 12345, 80,
				1001+dataTransferWindowSize, 5002, []byte("x"),
			),
		},
	}

	payload, err := connection.ReceiveData(context.Background(), packetTransport)
	if err != nil {
		t.Fatalf("ReceiveData() error: %v", err)
	}
	if len(payload) != 0 {
		t.Fatalf("delivered %q from outside the receive window, want empty", payload)
	}
	if connection.ReceiveNext != 1001 {
		t.Errorf("ReceiveNext = %d, want 1001", connection.ReceiveNext)
	}
	if len(packetTransport.sent) != 1 {
		t.Fatalf("sent %d ACKs, want 1", len(packetTransport.sent))
	}

	header, _, err := ParseTCPSegment(packetTransport.sent[0].Segment)
	if err != nil {
		t.Fatalf("ParseTCPSegment() for ACK: %v", err)
	}
	if header.Acknowledgment != 1001 {
		t.Errorf("ACK acknowledges %d, want 1001", header.Acknowledgment)
	}
}

func TestDataTransferSequenceWraparound(t *testing.T) {
	localAddress := netip.MustParseAddr("192.0.2.1")
	remoteAddress := netip.MustParseAddr("192.0.2.2")
	clientTransport, serverTransport := transport.NewMemoryLink(localAddress, remoteAddress)

	client := newEstablishedDataConnection(
		localAddress, remoteAddress, 12345, 80, 0xfffffffe, 0xfffffffe, 5001,
	)
	server := newEstablishedDataConnection(
		remoteAddress, localAddress, 80, 12345, 5001, 5001, 0xfffffffe,
	)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := client.SendData(clientTransport, []byte("wrap")); err != nil {
		t.Fatalf("SendData() error: %v", err)
	}
	payload, err := server.ReceiveData(ctx, serverTransport)
	if err != nil {
		t.Fatalf("server ReceiveData() error: %v", err)
	}
	if string(payload) != "wrap" {
		t.Fatalf("received %q, want %q", payload, "wrap")
	}
	if client.SendNext != 2 || server.ReceiveNext != 2 {
		t.Errorf("after data, client SND.NXT = %d, server RCV.NXT = %d; want 2/2",
			client.SendNext, server.ReceiveNext)
	}

	if _, err := client.ReceiveData(ctx, clientTransport); err != nil {
		t.Fatalf("client ReceiveData() for ACK error: %v", err)
	}
	if client.SendUnacknowledged != 2 || len(client.sendBuffer) != 0 {
		t.Errorf("after ACK, client SND.UNA = %d and sendBuffer = %q; want 2 and empty",
			client.SendUnacknowledged, client.sendBuffer)
	}
}

func newEstablishedDataConnection(
	localAddress, remoteAddress netip.Addr,
	localPort, remotePort uint16,
	sendNext, sendUnacknowledged, receiveNext uint32,
) *Connection {
	connection := NewConnection(localPort, remotePort)
	connection.State = StateEstablished
	connection.localAddress = localAddress
	connection.remoteAddress = remoteAddress
	connection.SendNext = sendNext
	connection.SendUnacknowledged = sendUnacknowledged
	connection.ReceiveNext = receiveNext
	return connection
}

func makeDataPacket(
	t *testing.T,
	source, destination netip.Addr,
	sourcePort, destinationPort uint16,
	sequence, acknowledgment uint32,
	payload []byte,
) transport.Packet {
	t.Helper()

	segment, err := marshalDataSegment(source, destination, TCPHeader{
		SourcePort:      sourcePort,
		DestinationPort: destinationPort,
		SequenceNumber:  sequence,
		Acknowledgment:  acknowledgment,
		DataOffset:      uint8(TCPHeaderMinSize / 4),
		Flags:           FlagACK,
		WindowSize:      dataTransferWindowSize,
	}, payload)
	if err != nil {
		t.Fatalf("marshal data packet: %v", err)
	}
	return transport.Packet{
		Source:      source,
		Destination: destination,
		Segment:     segment,
	}
}
