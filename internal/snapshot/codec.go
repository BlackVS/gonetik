package snapshot

import (
	"github.com/klauspost/compress/zstd"
)

var (
	zstdEnc, _ = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBetterCompression))
	zstdDec, _ = zstd.NewReader(nil)
)

// Compress zstd-compresses a snapshot body for storage.
func Compress(text string) []byte {
	return zstdEnc.EncodeAll([]byte(text), nil)
}

// Decompress reverses Compress.
func Decompress(blob []byte) (string, error) {
	b, err := zstdDec.DecodeAll(blob, nil)
	return string(b), err
}
