package tcp

import (
	"encoding/binary"
	"errors"
)

const TCPHeaderMinSize = 20

var (
	ErrInvalidDataOffset    = errors.New("TCP data offset must be between 5 and 15")
	ErrTruncatedTCPHeader   = errors.New("TCP header is truncated")
	ErrInvalidOptionsLength = errors.New("TCP options length must be a multiple of 4 bytes")
	ErrOptionsRequired      = errors.New("TCP options are required when data offset is greater than 5")
)

func MarshalTCPHeader(header TCPHeader) ([]byte, error) {
	if header.DataOffset < 5 || header.DataOffset > 15 {
		return nil, ErrInvalidDataOffset
	}

	segment := make([]byte, TCPHeaderMinSize)

	binary.BigEndian.PutUint16(segment[0:2], header.SourcePort)
	binary.BigEndian.PutUint16(segment[2:4], header.DestinationPort)
	binary.BigEndian.PutUint32(segment[4:8], header.SequenceNumber)
	binary.BigEndian.PutUint32(segment[8:12], header.Acknowledgment)

	segment[12] = header.DataOffset << 4
	segment[13] = header.Flags

	binary.BigEndian.PutUint16(segment[14:16], header.WindowSize)
	binary.BigEndian.PutUint16(segment[16:18], header.Checksum)
	binary.BigEndian.PutUint16(segment[18:20], header.UrgentPointer)

	return segment, nil
}

func ParseTCPHeader(data []byte) (TCPHeader, error) {
	if len(data) < TCPHeaderMinSize {
		return TCPHeader{}, ErrTruncatedTCPHeader
	}

	dataOffset := data[12] >> 4
	if dataOffset < 5 {
		return TCPHeader{}, ErrInvalidDataOffset
	}

	headerSize := int(dataOffset) * 4
	if len(data) < headerSize {
		return TCPHeader{}, ErrTruncatedTCPHeader
	}

	return TCPHeader{
		SourcePort:      binary.BigEndian.Uint16(data[0:2]),
		DestinationPort: binary.BigEndian.Uint16(data[2:4]),
		SequenceNumber:  binary.BigEndian.Uint32(data[4:8]),
		Acknowledgment:  binary.BigEndian.Uint32(data[8:12]),
		DataOffset:      dataOffset,
		Flags:           data[13],
		WindowSize:      binary.BigEndian.Uint16(data[14:16]),
		Checksum:        binary.BigEndian.Uint16(data[16:18]),
		UrgentPointer:   binary.BigEndian.Uint16(data[18:20]),
	}, nil
}

func MarshalTCPSegment(header TCPHeader, payload []byte) ([]byte, error) {

	if header.DataOffset < 5 || header.DataOffset > 15 {
		return nil, ErrInvalidDataOffset
	}
	if header.DataOffset != 5 {
		return nil, ErrOptionsRequired
	}

	headerBytes, err := MarshalTCPHeader(header)
	if err != nil {
		return nil, err
	}

	segment := append(headerBytes, payload...)
	return segment, nil
}

func ParseTCPSegment(data []byte) (TCPHeader, []byte, error) {
	header, err := ParseTCPHeader(data)
	if err != nil {
		return TCPHeader{}, nil, err
	}

	headerSize := int(header.DataOffset) * 4
	payload := append([]byte(nil), data[headerSize:]...)

	return header, payload, nil
}

func MarshalTCPSegmentWithOptions(header TCPHeader, options []byte, payload []byte) ([]byte, error) {
	if len(options)%4 != 0 {
		return nil, ErrInvalidOptionsLength
	}

	headerLength := TCPHeaderMinSize + len(options)
	if headerLength > 60 {
		return nil, ErrInvalidDataOffset
	}

	header.DataOffset = uint8(headerLength / 4)

	headerBytes, err := MarshalTCPHeader(header)

	if err != nil {
		return nil, err
	}

	segment := make([]byte, 0, headerLength+len(payload))
	segment = append(segment, headerBytes...)
	segment = append(segment, options...)
	segment = append(segment, payload...)

	return segment, nil
}

func ParseTCPSegmentWithOptions(data []byte) (TCPHeader, []byte, []byte, error) {

	header, err := ParseTCPHeader(data)
	if err != nil {
		return TCPHeader{}, nil, nil, err
	}

	headerLength := int(header.DataOffset) * 4
	//optionLength := headerLength - TCPHeaderMinSize

	options := append([]byte(nil), data[TCPHeaderMinSize:headerLength]...)
	payload := append([]byte(nil), data[headerLength:]...)

	return header, options, payload, nil
}
