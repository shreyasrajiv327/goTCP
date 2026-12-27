package tcp

import (
	"bytes"
	"testing"
)

func TestMarshalTCPHeaderMinimumHeader(t *testing.T) {
	header := TCPHeader{
		SourcePort:      8080,
		DestinationPort: 443,
		SequenceNumber:  0x01020304,
		Acknowledgment:  0x05060708,
		DataOffset:      5,
		Flags:           FlagSYN | FlagACK,
		WindowSize:      4096,
		Checksum:        0x1234,
		UrgentPointer:   0,
	}

	got, err := MarshalTCPHeader(header)
	if err != nil {
		t.Fatalf("MarshalTCPHeader() returned error: %v", err)
	}

	want := []byte{
		0x1f, 0x90, // Source port: 8080
		0x01, 0xbb, // Destination port: 443
		0x01, 0x02, 0x03, 0x04, // Sequence number
		0x05, 0x06, 0x07, 0x08, // Acknowledgement number
		0x50,       // Data offset 5
		0x12,       // SYN + ACK flags
		0x10, 0x00, // Window size: 4096
		0x12, 0x34, // Checksum
		0x00, 0x00, // Urgent pointer
	}

	if len(got) != TCPHeaderMinSize {
		t.Fatalf("header length = %d, want %d", len(got), TCPHeaderMinSize)
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("marshaled header:\n got  %x\n want %x", got, want)
	}
}

func TestMarshalTCPHeaderRejectsInvalidDataOffset(t *testing.T) {
	header := TCPHeader{
		DataOffset: 4,
	}

	_, err := MarshalTCPHeader(header)
	if err == nil {
		t.Fatal("MarshalTCPHeader() returned nil error for invalid data offset")
	}
}

func TestParseTCPHeader(t *testing.T) {
	want := TCPHeader{
		SourcePort:      8080,
		DestinationPort: 443,
		SequenceNumber:  0x01020304,
		Acknowledgment:  0x05060708,
		DataOffset:      5,
		Flags:           FlagSYN | FlagACK,
		WindowSize:      4096,
		Checksum:        0x1234,
		UrgentPointer:   0,
	}

	data, err := MarshalTCPHeader(want)
	if err != nil {
		t.Fatalf("MarshalTCPHeader() returned error: %v", err)
	}

	got, err := ParseTCPHeader(data)
	if err != nil {
		t.Fatalf("ParseTCPHeader() returned error: %v", err)
	}

	if got != want {
		t.Fatalf("ParseTCPHeader() = %+v, want %+v", got, want)
	}
}

func TestParseTCPHeaderRejectsTruncatedHeader(t *testing.T) {
	_, err := ParseTCPHeader(make([]byte, TCPHeaderMinSize-1))
	if err != ErrTruncatedTCPHeader {
		t.Fatalf("ParseTCPHeader() error = %v, want %v", err, ErrTruncatedTCPHeader)
	}
}

func TestParseTCPHeaderRejectsInvalidDataOffset(t *testing.T) {
	data := make([]byte, TCPHeaderMinSize)
	data[12] = 4 << 4

	_, err := ParseTCPHeader(data)
	if err != ErrInvalidDataOffset {
		t.Fatalf("ParseTCPHeader() error = %v, want %v", err, ErrInvalidDataOffset)
	}
}

func TestParseTCPHeaderRejectsMissingOptions(t *testing.T) {
	data := make([]byte, TCPHeaderMinSize)
	data[12] = 6 << 4 // Declares a 24-byte header, but only 20 bytes are present.

	_, err := ParseTCPHeader(data)
	if err != ErrTruncatedTCPHeader {
		t.Fatalf("ParseTCPHeader() error = %v, want %v", err, ErrTruncatedTCPHeader)
	}
}

func TestTCPSegmentPreservesPayload(t *testing.T) {
	header := TCPHeader{
		SourcePort:      8080,
		DestinationPort: 443,
		SequenceNumber:  100,
		DataOffset:      5,
		Flags:           FlagACK,
		WindowSize:      4096,
	}
	payload := []byte("hello")

	data, err := MarshalTCPSegment(header, payload)
	if err != nil {
		t.Fatalf("MarshalTCPSegment() returned error: %v", err)
	}

	if len(data) != TCPHeaderMinSize+len(payload) {
		t.Fatalf("segment length = %d, want %d", len(data), TCPHeaderMinSize+len(payload))
	}

	gotHeader, gotPayload, err := ParseTCPSegment(data)
	if err != nil {
		t.Fatalf("ParseTCPSegment() returned error: %v", err)
	}

	if gotHeader != header {
		t.Errorf("parsed header = %+v, want %+v", gotHeader, header)
	}

	if !bytes.Equal(gotPayload, payload) {
		t.Errorf("parsed payload = %q, want %q", gotPayload, payload)
	}
}

func TestTCPSegmentWithOptionsPreservesOptionsAndPayload(t *testing.T) {
	header := TCPHeader{
		SourcePort:      8080,
		DestinationPort: 443,
		SequenceNumber:  100,
		Flags:           FlagACK,
		WindowSize:      4096,
	}
	options := []byte{1, 1, 1, 1}
	payload := []byte("hello")

	data, err := MarshalTCPSegmentWithOptions(header, options, payload)
	if err != nil {
		t.Fatalf("MarshalTCPSegmentWithOptions() returned error: %v", err)
	}

	gotHeader, gotOptions, gotPayload, err :=
		ParseTCPSegmentWithOptions(data)
	if err != nil {
		t.Fatalf("ParseTCPSegmentWithOptions() returned error: %v", err)
	}

	if gotHeader.DataOffset != 6 {
		t.Errorf("DataOffset = %d, want 6", gotHeader.DataOffset)
	}

	if !bytes.Equal(gotOptions, options) {
		t.Errorf("parsed options = %x, want %x", gotOptions, options)
	}

	if !bytes.Equal(gotPayload, payload) {
		t.Errorf("parsed payload = %q, want %q", gotPayload, payload)
	}
}

func TestMarshalTCPSegmentRejectsUnalignedOptions(t *testing.T) {
	header := TCPHeader{DataOffset: 5}
	options := []byte{1, 2, 3}

	_, err := MarshalTCPSegmentWithOptions(header, options, nil)
	if err != ErrInvalidOptionsLength {
		t.Fatalf("error = %v, want %v", err, ErrInvalidOptionsLength)
	}
}

func TestParseTCPSegmentRejectsMissingOptions(t *testing.T) {
	data := make([]byte, TCPHeaderMinSize)
	data[12] = 6 << 4

	_, _, _, err := ParseTCPSegmentWithOptions(data)
	if err != ErrTruncatedTCPHeader {
		t.Fatalf("error = %v, want %v", err, ErrTruncatedTCPHeader)
	}
}

func TestMarshalTCPSegmentRejectsDataOffsetWithNoOptions(t *testing.T) {
	header := TCPHeader{DataOffset: 6}

	_, err := MarshalTCPSegment(header, []byte("hello"))
	if err != ErrOptionsRequired {
		t.Fatalf("error = %v, want %v", err, ErrOptionsRequired)
	}
}

func TestTCPSegmentWithMaximumOptions(t *testing.T) {
	header := TCPHeader{
		SourcePort: 8080,
		DataOffset: 5, // The options function calculates the actual offset.
		Flags:      FlagACK,
	}
	options := make([]byte, 40)
	payload := []byte("hello")

	data, err := MarshalTCPSegmentWithOptions(header, options, payload)
	if err != nil {
		t.Fatalf("MarshalTCPSegmentWithOptions() returned error: %v", err)
	}

	if len(data) != 60+len(payload) {
		t.Fatalf("segment length = %d, want %d", len(data), 60+len(payload))
	}

	gotHeader, gotOptions, gotPayload, err := ParseTCPSegmentWithOptions(data)
	if err != nil {
		t.Fatalf("ParseTCPSegmentWithOptions() returned error: %v", err)
	}

	if gotHeader.DataOffset != 15 {
		t.Errorf("DataOffset = %d, want 15", gotHeader.DataOffset)
	}
	if len(gotOptions) != 40 {
		t.Errorf("options length = %d, want 40", len(gotOptions))
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Errorf("payload = %q, want %q", gotPayload, payload)
	}
}

func TestMarshalTCPSegmentWithOptionsRejectsTooManyOptions(t *testing.T) {
	header := TCPHeader{DataOffset: 5}
	options := make([]byte, 44)

	_, err := MarshalTCPSegmentWithOptions(header, options, nil)
	if err != ErrInvalidDataOffset {
		t.Fatalf("error = %v, want %v", err, ErrInvalidDataOffset)
	}
}

func TestTCPSegmentWithEmptyPayload(t *testing.T) {
	header := TCPHeader{
		SourcePort: 8080,
		DataOffset: 5,
		Flags:      FlagACK,
	}

	data, err := MarshalTCPSegment(header, nil)
	if err != nil {
		t.Fatalf("MarshalTCPSegment() returned error: %v", err)
	}

	_, payload, err := ParseTCPSegment(data)
	if err != nil {
		t.Fatalf("ParseTCPSegment() returned error: %v", err)
	}
	if len(payload) != 0 {
		t.Errorf("payload length = %d, want 0", len(payload))
	}
}
