package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	ipv4Version                    = 4
	ipv4MinimumHeaderLength        = 20
	tcpMinimumHeaderLength         = 20
	ipv4ProtocolTCP                = 6
	ipv4VersionMask                = 0xf0
	ipv4HeaderLengthMask           = 0x0f
	ipv4FragmentMask        uint16 = 0x3fff
)

var (
	ErrInvalidIPv4Packet    = errors.New("invalid IPv4 packet")
	ErrNotTCPPacket         = errors.New("IPv4 packet is not TCP")
	ErrFragmentedIPv4Packet = errors.New("fragmented IPv4 packet is unsupported")
)

func parseIPv4TCPPacket(raw []byte) (Packet, error) {
	if len(raw) < ipv4MinimumHeaderLength {
		return Packet{}, fmt.Errorf(
			"%w: got %d bytes, need at least %d",
			ErrInvalidIPv4Packet,
			len(raw),
			ipv4MinimumHeaderLength,
		)
	}

	if raw[0]>>4 != ipv4Version {
		return Packet{}, fmt.Errorf("%w: version is not 4", ErrInvalidIPv4Packet)
	}

	headerLength := int(raw[0]&ipv4HeaderLengthMask) * 4
	if headerLength < ipv4MinimumHeaderLength || headerLength > len(raw) {
		return Packet{}, fmt.Errorf(
			"%w: invalid header length %d",
			ErrInvalidIPv4Packet,
			headerLength,
		)
	}

	totalLength := int(binary.BigEndian.Uint16(raw[2:4]))
	if totalLength < headerLength+tcpMinimumHeaderLength || totalLength > len(raw) {
		return Packet{}, fmt.Errorf(
			"%w: invalid total length %d",
			ErrInvalidIPv4Packet,
			totalLength,
		)
	}

	if raw[9] != ipv4ProtocolTCP {
		return Packet{}, ErrNotTCPPacket
	}

	fragmentInfo := binary.BigEndian.Uint16(raw[6:8])
	if fragmentInfo&ipv4FragmentMask != 0 {
		return Packet{}, ErrFragmentedIPv4Packet
	}

	var sourceBytes, destinationBytes [4]byte
	copy(sourceBytes[:], raw[12:16])
	copy(destinationBytes[:], raw[16:20])

	return Packet{
		Source:      netip.AddrFrom4(sourceBytes),
		Destination: netip.AddrFrom4(destinationBytes),
		// Copy beacuse the caller may reuse its receive buffer
		Segment: append([]byte(nil), raw[headerLength:totalLength]...),
	}, nil

}
