package tcp

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const tcpProtocolNumber = 6 // why a random number is required??

var (
	ErrInvalidChecksumAddress = errors.New("TCP checksum requires IPv4 addresses")
	ErrTCPSegmentTooLarge     = errors.New("TCP segment is too large for the IPv4 psuedoheader")
	ErrInvalidTCPChecksum     = errors.New("invalid TCP checksum")
)

// CalculateTCPChecksum calculates the checksum with the segement's checksum
// field treated as zero. It does not modify segment
func CalculateTCPChecksum(src, dst netip.Addr, segment []byte) (uint16, error) {
	data, err := tcpChecksumData(src, dst, segment, true)
	if err != nil {
		return 0, err
	}

	return ^foldChecksum(data), nil
}

// VerifYTCPChecksum checks a segment whose checksum field is already populated
func VerifyTCPChecksum(src, dst netip.Addr, segment []byte) error {
	data, err := tcpChecksumData(src, dst, segment, false)
	if err != nil {
		return err
	}

	if foldChecksum(data) != 0xffff {
		return ErrInvalidTCPChecksum
	}

	return nil
}

func tcpChecksumData(src, dst netip.Addr, segment []byte, zeroChecksum bool) ([]byte, error) {
	if !src.Is4() || !dst.Is4() {
		return nil, ErrInvalidChecksumAddress
	}
	if len(segment) > 0xffff {
		return nil, ErrTCPSegmentTooLarge
	}
	if _, err := ParseTCPHeader(segment); err != nil {
		return nil, err
	}

	srcBytes := src.As4()
	dstBytes := dst.As4()

	psuedoHeader := make([]byte, 12)
	copy(psuedoHeader[0:4], srcBytes[:])
	copy(psuedoHeader[4:8], dstBytes[:])
	psuedoHeader[9] = tcpProtocolNumber
	binary.BigEndian.PutUint16(psuedoHeader[10:12], uint16(len(segment)))

	data := make([]byte, 0, len(psuedoHeader)+len(segment))
	data = append(data, psuedoHeader...)
	data = append(data, segment...)

	if zeroChecksum {
		data[12+16] = 0
		data[12+17] = 0
	}

	return data, nil
}

func foldChecksum(data []byte) uint16 {

	var sum uint64

	for i := 0; i+1 < len(data); i += 2 {
		sum += uint64(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 != 0 {
		sum += uint64(data[len(data)-1]) << 8
	}

	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}

	return uint16(sum)
}
