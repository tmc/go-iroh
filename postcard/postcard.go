package postcard

import internalpostcard "github.com/tmc/go-iroh/internal/postcard"

type (
	Encoder     = internalpostcard.Encoder
	Decoder     = internalpostcard.Decoder
	Marshaler   = internalpostcard.Marshaler
	EncoderTo   = internalpostcard.EncoderTo
	DecoderFrom = internalpostcard.DecoderFrom
)

var (
	// ErrTrailingBytes is returned when Unmarshal does not consume all input.
	ErrTrailingBytes = internalpostcard.ErrTrailingBytes
	// ErrOverlongVarint is returned for a varint that is not canonically
	// encoded or whose value does not fit in 64 bits.
	ErrOverlongVarint = internalpostcard.ErrOverlongVarint
)

// Marshal encodes v in postcard format.
func Marshal(v any) ([]byte, error) { return internalpostcard.Marshal(v) }

// Unmarshal decodes postcard data into v.
func Unmarshal(data []byte, v any) error { return internalpostcard.Unmarshal(data, v) }

// NewDecoder returns a decoder reading b.
func NewDecoder(b []byte) *Decoder { return internalpostcard.NewDecoder(b) }
