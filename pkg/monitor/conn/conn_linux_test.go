package conn

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestCountSocketsSkipsHeaderAndPropagatesErrors(t *testing.T) {
	for input, want := range map[string]uint64{"": 0, "heading\n": 0, "heading\nfirst\n\nsecond": 2} {
		n, err := countSockets(t.Context(), strings.NewReader(input))
		if n != want || err != nil {
			t.Fatalf("%q: got %d %v, want %d", input, n, err, want)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if n, err := countSockets(ctx, strings.NewReader("heading\nrow\n")); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %d %v", n, err)
	}
	reader, writer := io.Pipe()
	writer.CloseWithError(io.ErrUnexpectedEOF)
	defer reader.Close()
	if n, err := countSockets(t.Context(), reader); n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read: %d %v", n, err)
	}
}
