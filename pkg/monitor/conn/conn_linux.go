//go:build linux

package conn

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
)

// Counts do not require process ownership. Stream the four socket tables
// instead of materializing sockets or walking every process's descriptor tree.
func GetState(ctx context.Context) ([]uint64, error) {
	counts := make([]uint64, 2)
	var failures []error
	for i, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := os.Open("/proc/net/" + name)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		count, err := countSockets(ctx, f)
		f.Close()
		if err != nil {
			failures = append(failures, err)
			continue
		}
		counts[i/2] += count
	}
	if len(failures) == 4 {
		return nil, errors.Join(failures...)
	}
	return counts, nil
}

func countSockets(ctx context.Context, r io.Reader) (uint64, error) {
	scanner := bufio.NewScanner(r)
	scanner.Scan() // column header
	var count uint64
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if len(scanner.Bytes()) != 0 {
			count++
		}
	}
	return count, scanner.Err()
}
