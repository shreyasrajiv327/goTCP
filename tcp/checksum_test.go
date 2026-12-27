package tcp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func TestTCPChecksumKnownValueAndOddPayload(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.2")

	segment, err := MarshalTCPSegment(TCPHeader{
		SourcePort:      12345,
		DestinationPort: 80,
		SequenceNumber:  1,
		DataOffset:      5,
		Flags:           FlagSYN,
		WindowSize:      4096,
	}, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}

	checksum, err := CalculateTCPChecksum(src, dst, segment)
	if err != nil {
		t.Fatal(err)
	}
	if checksum != 0xbebb {
		t.Fatalf("checksum = %#04x, want 0xbebb", checksum)
	}

	binary.BigEndian.PutUint16(segment[16:18], checksum)
	if err := VerifyTCPChecksum(src, dst, segment); err != nil {
		t.Fatalf("VerifyTCPChecksum() rejected valid segment: %v", err)
	}

	segment[len(segment)-1] ^= 0xff
	if err := VerifyTCPChecksum(src, dst, segment); !errors.Is(err, ErrInvalidTCPChecksum) {
		t.Fatalf("VerifyTCPChecksum() error = %v, want %v", err, ErrInvalidTCPChecksum)
	}
}

func TestTCPChecksumIncludesOptions(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.2")

	segment, err := MarshalTCPSegmentWithOptions(TCPHeader{
		SourcePort:      12345,
		DestinationPort: 80,
		SequenceNumber:  1,
		Flags:           FlagACK,
		WindowSize:      4096,
	}, []byte{1, 1, 1, 1}, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}

	checksum, err := CalculateTCPChecksum(src, dst, segment)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(segment[16:18], checksum)

	if err := VerifyTCPChecksum(src, dst, segment); err != nil {
		t.Fatalf("VerifyTCPChecksum() rejected valid segment with options: %v", err)
	}

	segment[20] ^= 0xff
	if err := VerifyTCPChecksum(src, dst, segment); !errors.Is(err, ErrInvalidTCPChecksum) {
		t.Fatalf("VerifyTCPChecksum() error = %v, want %v", err, ErrInvalidTCPChecksum)
	}
}

func TestCalculateTCPChecksumRejectsNonIPv4Address(t *testing.T) {
	segment, err := MarshalTCPSegment(TCPHeader{
		DataOffset: 5,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = CalculateTCPChecksum(
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("192.0.2.2"),
		segment,
	)
	if !errors.Is(err, ErrInvalidChecksumAddress) {
		t.Fatalf("CalculateTCPChecksum() error = %v, want %v", err, ErrInvalidChecksumAddress)
	}
}
