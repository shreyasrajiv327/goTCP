//go:build linux

package transport_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"tcpFromScratch/tcp"
	"tcpFromScratch/transport"
)

const (
	rawSmokeClientPort uint16 = 40000
	rawSmokeServerPort uint16 = 8080
	rawSmokeWindowSize uint16 = 4096

	rawSmokePing = "ping"
	rawSmokePong = "pong"
)

func TestRawTCPInterContainerSmoke(t *testing.T) {
	localAddress := findLocalIPv4(t)

	switch os.Getenv("RAW_TCP_ROLE") {
	case "server":
		runRawSmokeServer(t, localAddress)
	case "client":
		serverAddress := findRemoteIPv4(t, "raw-server")
		runRawSmokeClient(t, localAddress, serverAddress)
	default:
		t.Skip("set RAW_TCP_ROLE to server or client to run the Linux packet smoke test")
	}
}

func TestRawTCPInterContainerDataTransfer(t *testing.T) {
	localAddress := findLocalIPv4(t)

	switch os.Getenv("RAW_TCP_ROLE") {
	case "server":
		runRawDataServer(t, localAddress)
	case "client":
		serverAddress := findRemoteIPv4(t, "raw-server")
		runRawDataClient(t, localAddress, serverAddress)
	default:
		t.Skip("set RAW_TCP_ROLE to server or client to run the Linux data-transfer test")
	}
}

func findLocalIPv4(t *testing.T) netip.Addr {
	t.Helper()

	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("list local interface addresses: %v", err)
	}

	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Is4() && !prefix.Addr().IsLoopback() {
			return prefix.Addr()
		}
	}
	t.Fatal("no non-loopback IPv4 address found")
	return netip.Addr{}
}

func findRemoteIPv4(t *testing.T, hostname string) netip.Addr {
	t.Helper()

	addresses, err := net.LookupIP(hostname)
	if err != nil {
		t.Fatalf("resolve %s: %v", hostname, err)
	}

	for _, address := range addresses {
		if ipv4 := address.To4(); ipv4 != nil {
			parsed, ok := netip.AddrFromSlice(ipv4)
			if ok {
				return parsed
			}
		}
	}
	t.Fatalf("%s has no IPv4 address", hostname)
	return netip.Addr{}
}

func marshalSmokeSegment(
	t *testing.T,
	source, destination netip.Addr,
	header tcp.TCPHeader,
	payload []byte,
) []byte {
	t.Helper()

	segment, err := tcp.MarshalTCPSegment(header, payload)
	if err != nil {
		t.Fatalf("marshal TCP segment: %v", err)
	}

	checksum, err := tcp.CalculateTCPChecksum(source, destination, segment)
	if err != nil {
		t.Fatalf("calculate TCP checksum: %v", err)
	}
	binary.BigEndian.PutUint16(segment[16:18], checksum)
	return segment
}

func openSmokeTransport(t *testing.T, localAddress netip.Addr) *transport.RawTCPTransport {
	t.Helper()

	packetTransport, err := transport.NewRawTCPTransport(localAddress)
	if err != nil {
		t.Fatalf("open raw transport on %s: %v", localAddress, err)
	}
	t.Cleanup(func() {
		if err := packetTransport.Close(); err != nil {
			t.Errorf("close raw transport: %v", err)
		}
	})
	return packetTransport
}

func runRawSmokeServer(t *testing.T, localAddress netip.Addr) {
	packetTransport := openSmokeTransport(t, localAddress)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for {
		packet, err := packetTransport.Receive(ctx)
		if err != nil {
			t.Fatalf("server receive: %v", err)
		}

		header, payload, err := tcp.ParseTCPSegment(packet.Segment)
		if err != nil {
			t.Fatalf("parse received TCP segment: %v", err)
		}
		if header.SourcePort != rawSmokeClientPort ||
			header.DestinationPort != rawSmokeServerPort ||
			string(payload) != rawSmokePing {
			continue
		}

		if packet.Destination != localAddress {
			t.Fatalf("packet destination = %s, want %s", packet.Destination, localAddress)
		}
		if err := tcp.VerifyTCPChecksum(packet.Source, packet.Destination, packet.Segment); err != nil {
			t.Fatalf("verify client TCP checksum: %v", err)
		}

		reply := marshalSmokeSegment(t, localAddress, packet.Source, tcp.TCPHeader{
			SourcePort:      rawSmokeServerPort,
			DestinationPort: rawSmokeClientPort,
			SequenceNumber:  5000,
			DataOffset:      uint8(tcp.TCPHeaderMinSize / 4),
			Flags:           tcp.FlagACK,
			WindowSize:      rawSmokeWindowSize,
		}, []byte(rawSmokePong))

		if err := packetTransport.Send(transport.Packet{
			Destination: packet.Source,
			Segment:     reply,
		}); err != nil {
			t.Fatalf("server send: %v", err)
		}
		return
	}
}

func runRawSmokeClient(t *testing.T, localAddress, serverAddress netip.Addr) {
	packetTransport := openSmokeTransport(t, localAddress)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	request := marshalSmokeSegment(t, localAddress, serverAddress, tcp.TCPHeader{
		SourcePort:      rawSmokeClientPort,
		DestinationPort: rawSmokeServerPort,
		SequenceNumber:  1000,
		DataOffset:      uint8(tcp.TCPHeaderMinSize / 4),
		Flags:           tcp.FlagACK,
		WindowSize:      rawSmokeWindowSize,
	}, []byte(rawSmokePing))

	if err := packetTransport.Send(transport.Packet{
		Destination: serverAddress,
		Segment:     request,
	}); err != nil {
		t.Fatalf("client send: %v", err)
	}

	for {
		packet, err := packetTransport.Receive(ctx)
		if err != nil {
			t.Fatalf("client receive: %v", err)
		}

		header, payload, err := tcp.ParseTCPSegment(packet.Segment)
		if err != nil {
			t.Fatalf("parse received TCP segment: %v", err)
		}

		// Ignore unrelated traffic, including a possible kernel-generated RST.
		if packet.Source != serverAddress ||
			packet.Destination != localAddress ||
			header.SourcePort != rawSmokeServerPort ||
			header.DestinationPort != rawSmokeClientPort ||
			string(payload) != rawSmokePong {
			continue
		}

		if err := tcp.VerifyTCPChecksum(packet.Source, packet.Destination, packet.Segment); err != nil {
			t.Fatalf("verify server TCP checksum: %v", err)
		}
		if string(payload) != rawSmokePong {
			t.Fatalf("payload = %q, want %q", payload, rawSmokePong)
		}
		fmt.Println("received checksummed TCP payload:", string(payload))
		return
	}
}

func runRawDataServer(t *testing.T, localAddress netip.Addr) {
	packetTransport := openSmokeTransport(t, localAddress)
	fmt.Println("raw-data server ready")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	connection := tcp.NewConnection(rawSmokeServerPort, rawSmokeClientPort)
	if err := connection.Accept(ctx, packetTransport, localAddress, 5000); err != nil {
		t.Fatalf("Accept() over raw transport: %v", err)
	}

	if connection.State != tcp.StateEstablished {
		t.Fatalf("server state = %s, want ESTABLISHED", connection.State)
	}
	if connection.ReceiveNext != 1001 {
		t.Errorf("server ReceiveNext = %d, want 1001", connection.ReceiveNext)
	}
	if connection.SendNext != 5001 {
		t.Errorf("server SendNext = %d, want 5001", connection.SendNext)
	}
	if connection.SendUnacknowledged != 5001 {
		t.Errorf("server SendUnacknowledged = %d, want 5001", connection.SendUnacknowledged)
	}

	payload, err := connection.ReceiveData(ctx, packetTransport)
	if err != nil {
		t.Fatalf("ReceiveData() over raw transport: %v", err)
	}
	if string(payload) != rawSmokePing {
		t.Fatalf("received payload = %q, want %q", payload, rawSmokePing)
	}
	if connection.ReceiveNext != 1001+uint32(len(rawSmokePing)) {
		t.Errorf("server ReceiveNext after data = %d, want %d",
			connection.ReceiveNext, 1001+uint32(len(rawSmokePing)))
	}
}

func runRawDataClient(t *testing.T, localAddress, serverAddress netip.Addr) {
	packetTransport := openSmokeTransport(t, localAddress)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	connection := tcp.NewConnection(rawSmokeClientPort, rawSmokeServerPort)
	if err := connection.Dial(
		ctx,
		packetTransport,
		localAddress,
		serverAddress,
		rawSmokeServerPort,
		1000,
	); err != nil {
		t.Fatalf("Dial() over raw transport: %v", err)
	}

	if connection.State != tcp.StateEstablished {
		t.Fatalf("client state = %s, want ESTABLISHED", connection.State)
	}
	if connection.SendNext != 1001 {
		t.Errorf("client SendNext = %d, want 1001", connection.SendNext)
	}
	if connection.SendUnacknowledged != 1001 {
		t.Errorf("client SendUnacknowledged = %d, want 1001", connection.SendUnacknowledged)
	}
	if connection.ReceiveNext != 5001 {
		t.Errorf("client ReceiveNext = %d, want 5001", connection.ReceiveNext)
	}

	if err := connection.SendData(
		packetTransport,
		[]byte(rawSmokePing),
	); err != nil {
		t.Fatalf("SendData() over raw transport: %v", err)
	}
	if connection.SendNext != 1001+uint32(len(rawSmokePing)) {
		t.Errorf("client SendNext after data = %d, want %d",
			connection.SendNext, 1001+uint32(len(rawSmokePing)))
	}

	payload, err := connection.ReceiveData(ctx, packetTransport)
	if err != nil {
		t.Fatalf("ReceiveData() for server ACK over raw transport: %v", err)
	}
	if len(payload) != 0 {
		t.Fatalf("ACK returned payload %q, want empty", payload)
	}
	if connection.SendUnacknowledged != connection.SendNext {
		t.Errorf("client SendUnacknowledged = %d after ACK, want %d",
			connection.SendUnacknowledged, connection.SendNext)
	}
}
