package tcp

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"

	"tcpFromScratch/transport"
)

var (
	ErrUnexpectedHandshakeState = errors.New("unexpected handshake state")
	ErrUnexpectedHandshakeFlags = errors.New("unexpected handshake flags")
	ErrUnexpectedHandshakePorts = errors.New("unexpected handshake ports")
	ErrInvalidHandshakeACK      = errors.New("invalid handshake acknowledgement")
	ErrInvalidHandshakeSequence = errors.New("invalid handshake sequence")
	ErrHandshakePayload         = errors.New("handshake segment contains payload")
)

func marshalHandshakeSegment(src, dst netip.Addr, header TCPHeader) ([]byte, error) {
	segment, err := MarshalTCPSegment(header, nil)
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

func sequenceAfter(sequence uint32, count uint32) uint32 {
	return sequence + count
}

func validHandshakeSegment(header TCPHeader, payload []byte) error {
	if len(payload) != 0 {
		return ErrHandshakePayload
	}

	if header.DataOffset != TCPHeaderMinSize/4 {
		return ErrUnexpectedHandshakeFlags
	}
	return nil
}

func (c *Connection) Dial(
	ctx context.Context,
	packetTransport transport.PacketTransport,
	localAddress netip.Addr,
	remoteAddress netip.Addr,
	remotePort uint16,
	initialSequence uint32,
) error {
	if c.State != StateClosed {
		return ErrUnexpectedHandshakeState
	}

	c.localAddress = localAddress
	c.remoteAddress = remoteAddress
	c.RemotePort = remotePort
	c.SendUnacknowledged = initialSequence
	c.SendNext = sequenceAfter(initialSequence, 1)

	syn, err := marshalHandshakeSegment(localAddress, remoteAddress, TCPHeader{
		SourcePort:      c.LocalPort,
		DestinationPort: c.RemotePort,
		SequenceNumber:  initialSequence,
		DataOffset:      5,
		Flags:           FlagSYN,
		WindowSize:      4096,
	})
	if err != nil {
		return err
	}

	if err := packetTransport.Send(transport.Packet{
		Destination: remoteAddress,
		Segment:     syn,
	}); err != nil {
		c.State = StateClosed
		return err
	}

	c.State = StateSynSent

	for {
		packet, err := packetTransport.Receive(ctx)
		if err != nil {
			return err
		}

		if err := VerifyTCPChecksum(packet.Source, packet.Destination, packet.Segment); err != nil {
			return err
		}

		header, payload, err := ParseTCPSegment(packet.Segment)
		if err != nil {
			return err
		}

		if err := validHandshakeSegment(header, payload); err != nil {
			return err
		}
		if header.SourcePort != c.RemotePort || header.DestinationPort != c.LocalPort {
			return ErrUnexpectedHandshakePorts
		}

		if header.Flags != FlagSYN|FlagACK {
			return ErrUnexpectedHandshakeFlags
		}

		if header.Acknowledgment != c.SendNext {
			c.State = StateClosed
			return ErrInvalidHandshakeACK
		}

		c.SendUnacknowledged = header.Acknowledgment
		serverSequence := header.SequenceNumber
		c.ReceiveNext = sequenceAfter(serverSequence, 1)

		ack, err := marshalHandshakeSegment(localAddress, remoteAddress, TCPHeader{
			SourcePort:      c.LocalPort,
			DestinationPort: c.RemotePort,
			SequenceNumber:  c.SendNext,
			Acknowledgment:  c.ReceiveNext,
			DataOffset:      5,
			Flags:           FlagACK,
			WindowSize:      4096,
		})
		if err != nil {
			return err
		}

		if err := packetTransport.Send(transport.Packet{
			Destination: remoteAddress,
			Segment:     ack,
		}); err != nil {
			c.State = StateClosed
			return err
		}

		c.State = StateEstablished
		return nil
	}
}

// Accept performs the server side of the in-memory three-way handshake.
func (c *Connection) Accept(
	ctx context.Context,
	packetTransport transport.PacketTransport,
	localAddress netip.Addr,
	initialSequence uint32,
) error {
	c.State = StateListen
	c.SendUnacknowledged = initialSequence
	c.SendNext = sequenceAfter(initialSequence, 1)
	for {
		packet, err := packetTransport.Receive(ctx)
		if err != nil {
			return err
		}

		if err := VerifyTCPChecksum(packet.Source, packet.Destination, packet.Segment); err != nil {
			return err
		}

		header, payload, err := ParseTCPSegment(packet.Segment)
		if err != nil {
			return err
		}
		if err := validHandshakeSegment(header, payload); err != nil {
			return err
		}
		if header.DestinationPort != c.LocalPort {
			return ErrUnexpectedHandshakePorts
		}
		if header.Flags != FlagSYN {
			if c.State == StateSynReceived {
				return ErrUnexpectedHandshakeFlags
			}
			return ErrUnexpectedHandshakeFlags
		}

		clientSequence := header.SequenceNumber
		c.RemotePort = header.SourcePort
		c.localAddress = localAddress
		c.remoteAddress = packet.Source
		c.ReceiveNext = sequenceAfter(clientSequence, 1)

		synAck, err := marshalHandshakeSegment(localAddress, packet.Source, TCPHeader{
			SourcePort:      c.LocalPort,
			DestinationPort: c.RemotePort,
			SequenceNumber:  c.SendUnacknowledged,
			Acknowledgment:  c.ReceiveNext,
			DataOffset:      5,
			Flags:           FlagSYN | FlagACK,
			WindowSize:      4096,
		})
		if err != nil {
			return err
		}

		if err := packetTransport.Send(transport.Packet{
			Destination: packet.Source,
			Segment:     synAck,
		}); err != nil {
			return err
		}

		c.State = StateSynReceived
		break
	}

	for {
		packet, err := packetTransport.Receive(ctx)
		if err != nil {
			return err
		}

		if err := VerifyTCPChecksum(packet.Source, packet.Destination, packet.Segment); err != nil {
			return err
		}

		header, payload, err := ParseTCPSegment(packet.Segment)
		if err != nil {
			return err
		}

		if err := validHandshakeSegment(header, payload); err != nil {
			return err
		}
		if header.SourcePort != c.RemotePort ||
			header.DestinationPort != c.LocalPort {
			return ErrUnexpectedHandshakePorts
		}

		// Duplicate SYN: resend SYN-ACK.
		if header.Flags == FlagSYN &&
			header.SequenceNumber == sequenceBefore(c.ReceiveNext, 1) {
			synAck, err := marshalHandshakeSegment(localAddress, packet.Source, TCPHeader{
				SourcePort:      c.LocalPort,
				DestinationPort: c.RemotePort,
				SequenceNumber:  c.SendUnacknowledged,
				Acknowledgment:  c.ReceiveNext,
				DataOffset:      5,
				Flags:           FlagSYN | FlagACK,
				WindowSize:      4096,
			})
			if err != nil {
				return err
			}

			if err := packetTransport.Send(transport.Packet{
				Destination: packet.Source,
				Segment:     synAck,
			}); err != nil {
				return err
			}
			continue
		}

		if header.Flags != FlagACK {
			return ErrUnexpectedHandshakeFlags
		}
		if header.Acknowledgment != c.SendNext {
			return ErrInvalidHandshakeACK
		}
		if header.SequenceNumber != c.ReceiveNext {
			return ErrInvalidHandshakeSequence
		}

		c.SendUnacknowledged = c.SendNext
		c.State = StateEstablished
		return nil
	}
}

func sequenceBefore(sequence uint32, count uint32) uint32 {
	return sequence - count
}
