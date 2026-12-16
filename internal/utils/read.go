package utils

import (
	"errors"
	"fmt"
	"io"
)

// ErrTooLarge is the error of ReadAllLimited for content past its limit.
var ErrTooLarge = errors.New("content too large")

// ReadAllLimited reads r to its end, as io.ReadAll does, but fails with
// ErrTooLarge once it holds more than limit bytes, rather than reading on into
// memory. It reads through an io.LimitReader, which never returns bytes with
// an error, and returns the first read error whole, so a reader that does
// (a gzip or tar stream, an http.MaxBytesReader) has its error surfaced.
func ReadAllLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}
