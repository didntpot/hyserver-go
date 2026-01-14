package hytale

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/didntpot/hyserver-go/hytale/protocol"
	"github.com/didntpot/hyserver-go/hytale/protocol/packet"
	"github.com/klauspost/compress/zstd"
)

// ReadPacket ...
func (c *Conn) ReadPacket() (pk packet.Packet, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("packet decode: %v", r)
		}
	}()

	packetID, payload, err := ReadFrame(c.stream)
	if err != nil {
		return nil, err
	}

	factory, ok := c.pool[packetID]
	if !ok {
		return nil, fmt.Errorf("unknown packet ID: %d", packetID)
	}

	pk = factory()

	reader := protocol.NewReader(payload)
	pk.Marshal(reader)
	return pk, nil
}

// zstdEncoder ...
var zstdEncoder, _ = zstd.NewWriter(nil,
	zstd.WithEncoderLevel(zstd.SpeedDefault),
	zstd.WithSingleSegment(true),
)

// WritePacket ...
func (c *Conn) WritePacket(pk packet.Packet) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	writer := protocol.NewWriter()
	pk.Marshal(writer)

	data := writer.Data()
	if pk.Compressed() {
		data = zstdEncoder.EncodeAll(data, nil)
	}

	if err := WriteFrame(c.stream, pk.ID(), data); err != nil {
		return err
	}
	return nil
}

const maxPayloadLength = 0x1000000

// ReadFrame ...
func ReadFrame(r io.Reader) (uint32, []byte, error) {
	var length uint32
	if err := binary.Read(r, binary.LittleEndian, &length); err != nil {
		return 0, nil, fmt.Errorf("read length: %w", err)
	}

	var packetID uint32
	if err := binary.Read(r, binary.LittleEndian, &packetID); err != nil {
		return 0, nil, fmt.Errorf("read packet ID: %w", err)
	}

	if length > maxPayloadLength {
		return 0, nil, fmt.Errorf("payload too large: %d", length)
	}

	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, fmt.Errorf("read payload: %w", err)
		}
	}

	return packetID, payload, nil
}

// WriteFrame ...
func WriteFrame(w io.Writer, packetID uint32, payload []byte) error {
	length := uint32(len(payload))

	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, length)
	binary.Write(&buf, binary.LittleEndian, packetID)
	buf.Write(payload)

	_, err := w.Write(buf.Bytes())
	return err
}
