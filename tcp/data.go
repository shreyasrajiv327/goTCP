package tcp

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"

	"tcpFromScratch/transport"
)

var (
	ErrConnectionNotEstablished = errors.New("TCP connection is not established")
	ErrConnectionAddressUnset   = errors.New("TCP connection addresses are not set")
	ErrDataPayloadTooLarge      = errors.New("TCP data payload exceeds the receive window")
	ErrUnexpectedDataFlags      = errors.New("unexpected TCP data flags")
	ErrInvalidDataACK           = errors.New("invalid TCP data acknowledgement")
	ErrInvalidDataSequence      = errors.New("invalid TCP data sequence")
)

const dataTransferWindowSize = 4096

func (c *Connection) SendData(
	packetTransport transport.PacketTransport,
	payload []byte,
) error {
	if c.State != StateEstablished {
		return ErrConnectionNotEstablished
	}
	if !c.localAddress.IsValid() || !c.remoteAddress.IsValid() {
		return ErrConnectionAddressUnset
	}
	if len(payload) > dataTransferWindowSize {
		return ErrDataPayloadTooLarge
	}

	segment, err := marshalDataSegment(c.localAddress, c.remoteAddress, TCPHeader{
		SourcePort:      c.LocalPort,
		DestinationPort: c.RemotePort,
		SequenceNumber:  c.SendNext,
		Acknowledgment:  c.ReceiveNext,
		DataOffset:      uint8(TCPHeaderMinSize / 4),
		Flags:           FlagACK,
		WindowSize:      dataTransferWindowSize,
	}, payload)
	if err != nil {
		return err
	}

	if err := packetTransport.Send(transport.Packet{
		Destination: c.remoteAddress,
		Segment:     segment,
	}); err != nil {
		return err
	}

	c.sendBuffer = append(c.sendBuffer, payload...)
	c.SendNext += uint32(len(payload))
	return nil
}

func (c *Connection) ReceiveData(
	ctx context.Context,
	packetTransport transport.PacketTransport,
) ([]byte, error) {
	if c.State != StateEstablished {
		return nil, ErrConnectionNotEstablished
	}
	if !c.localAddress.IsValid() || !c.remoteAddress.IsValid() {
		return nil, ErrConnectionAddressUnset
	}

	for {
		packet, err := packetTransport.Receive(ctx)
		if err != nil {
			return nil, err
		}
		if packet.Source != c.remoteAddress || packet.Destination != c.localAddress {
			continue
		}

		header, payload, err := ParseTCPSegment(packet.Segment)
		if err != nil {
			return nil, err
		}
		if header.SourcePort != c.RemotePort || header.DestinationPort != c.LocalPort {
			continue
		}
		if err := VerifyTCPChecksum(packet.Source, packet.Destination, packet.Segment); err != nil {
			return nil, err
		}
		if header.Flags&FlagACK == 0 ||
			header.Flags & ^uint8(FlagACK|FlagPSH) != 0 {
			return nil, ErrUnexpectedDataFlags
		}
		if len(payload) == 0 && header.SequenceNumber != c.ReceiveNext {
			return nil, ErrInvalidDataSequence
		}
		if len(payload) > 0 &&
			!payloadIntersectsReceiveWindow(header.SequenceNumber, payload, c.ReceiveNext) {
			if err := c.sendDataACK(packetTransport); err != nil {
				return nil, err
			}
			return nil, nil
		}
		if err := c.processDataACK(header.Acknowledgment); err != nil {
			return nil, err
		}

		if len(payload) == 0 {
			return nil, nil
		}

		delivered := c.bufferInOrderPayload(header.SequenceNumber, payload)
		if err := c.sendDataACK(packetTransport); err != nil {
			return nil, err
		}
		return delivered, nil
	}
}

func (c *Connection) processDataACK(acknowledgment uint32) error {
	if sequenceLess(acknowledgment, c.SendUnacknowledged) {
		return nil
	}
	if sequenceLess(c.SendNext, acknowledgment) {
		return ErrInvalidDataACK
	}

	acknowledgedBytes := acknowledgment - c.SendUnacknowledged
	if uint64(acknowledgedBytes) > uint64(len(c.sendBuffer)) {
		return ErrInvalidDataACK
	}

	if acknowledgedBytes > 0 {
		c.sendBuffer = append([]byte(nil), c.sendBuffer[acknowledgedBytes:]...)
		c.SendUnacknowledged = acknowledgment
	}
	return nil
}

func sequenceLess(a, b uint32) bool {
	// TCP sequence ordering is modulo 2^32 for spans smaller than 2^31.
	return int32(a-b) < 0
}

func (c *Connection) bufferInOrderPayload(sequence uint32, payload []byte) []byte {
	if c.outOfOrder == nil {
		c.outOfOrder = make(map[uint32]byte)
	}

	for i, value := range payload {
		byteSequence := sequence + uint32(i)
		offset := byteSequence - c.ReceiveNext
		if offset >= dataTransferWindowSize {
			continue
		}
		if _, exists := c.outOfOrder[byteSequence]; !exists {
			c.outOfOrder[byteSequence] = value
		}
	}

	var delivered []byte
	for {
		value, exists := c.outOfOrder[c.ReceiveNext]
		if !exists {
			break
		}
		delete(c.outOfOrder, c.ReceiveNext)
		delivered = append(delivered, value)
		c.ReceiveNext++
	}
	return delivered
}

func payloadIntersectsReceiveWindow(sequence uint32, payload []byte, receiveNext uint32) bool {
	for i := range payload {
		offset := sequence + uint32(i) - receiveNext
		if offset < dataTransferWindowSize {
			return true
		}
	}
	return false
}

func (c *Connection) sendDataACK(packetTransport transport.PacketTransport) error {
	segment, err := marshalDataSegment(c.localAddress, c.remoteAddress, TCPHeader{
		SourcePort:      c.LocalPort,
		DestinationPort: c.RemotePort,
		SequenceNumber:  c.SendNext,
		Acknowledgment:  c.ReceiveNext,
		DataOffset:      uint8(TCPHeaderMinSize / 4),
		Flags:           FlagACK,
		WindowSize:      dataTransferWindowSize,
	}, nil)
	if err != nil {
		return err
	}
	return packetTransport.Send(transport.Packet{
		Destination: c.remoteAddress,
		Segment:     segment,
	})
}

func marshalDataSegment(src, dst netip.Addr, header TCPHeader, payload []byte) ([]byte, error) {
	segment, err := MarshalTCPSegment(header, payload)
	if err != nil {
		return nil, err
	}

	checksum, err := CalculateTCPChecksum(src, dst, segment)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(segment[16:18], checksum)
	return segment, nil
}
