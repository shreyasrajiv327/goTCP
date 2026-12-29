package transport

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func makeIPv4TCPPacket() []byte {
	const headerLength = 24
	const tcpSegmentLength = 20
	totalLength := headerLength + tcpSegmentLength

	packet := make([]byte, totalLength)
	packet[0] = 0x46 // IPv4, 6 words = 24-byte header.
	binary.BigEndian.PutUint16(packet[2:4], uint16(totalLength))
	packet[9] = ipv4ProtocolTCP
	copy(packet[12:16], netip.MustParseAddr("192.0.2.1").AsSlice())
	copy(packet[16:20], netip.MustParseAddr("192.0.2.2").AsSlice())

	for i := headerLength; i < totalLength; i++ {
		packet[i] = byte(i)
	}
	return packet
}

func TestParseIPv4TCPPacket(t *testing.T) {
	raw := makeIPv4TCPPacket()

	packet, err := parseIPv4TCPPacket(raw)
	if err != nil {
		t.Fatalf("parseIPv4TCPPacket() error: %v", err)
	}

	if packet.Source != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("source = %s, want 192.0.2.1", packet.Source)
	}
	if packet.Destination != netip.MustParseAddr("192.0.2.2") {
		t.Errorf("destination = %s, want 192.0.2.2", packet.Destination)
	}
	if len(packet.Segment) != 20 || packet.Segment[0] != raw[24] {
		t.Errorf("segment = %v, want the 20 bytes after the IPv4 header", packet.Segment)
	}

	// The extracted segment must not alias the caller's receive buffer.
	raw[24] = 0
	if packet.Segment[0] == 0 {
		t.Error("segment changed when the input packet was modified")
	}
}

func TestParseIPv4TCPPacketRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func([]byte) []byte
		wantErr error
	}{
		{
			name:    "truncated IPv4 header",
			mutate:  func(packet []byte) []byte { return packet[:19] },
			wantErr: ErrInvalidIPv4Packet,
		},
		{
			name: "invalid version",
			mutate: func(packet []byte) []byte {
				packet[0] = 0x65
				return packet
			},
			wantErr: ErrInvalidIPv4Packet,
		},
		{
			name: "truncated IPv4 options",
			mutate: func(packet []byte) []byte {
				return packet[:22]
			},
			wantErr: ErrInvalidIPv4Packet,
		},
		{
			name: "declared length exceeds packet",
			mutate: func(packet []byte) []byte {
				binary.BigEndian.PutUint16(packet[2:4], 100)
				return packet
			},
			wantErr: ErrInvalidIPv4Packet,
		},
		{
			name: "not TCP",
			mutate: func(packet []byte) []byte {
				packet[9] = 17
				return packet
			},
			wantErr: ErrNotTCPPacket,
		},
		{
			name: "fragmented packet",
			mutate: func(packet []byte) []byte {
				binary.BigEndian.PutUint16(packet[6:8], 0x2000)
				return packet
			},
			wantErr: ErrFragmentedIPv4Packet,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseIPv4TCPPacket(test.mutate(makeIPv4TCPPacket()))
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			}
		})
	}
}
