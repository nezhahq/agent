package util

import (
	"cmp"
	"context"
	"crypto/md5"
	"fmt"
	"iter"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
)

const MacOSChromeUA = "nezha-agent/1.0"

// ChildEnvironment preserves operator-provided variables but never passes the
// agent's authentication secret into a command, shell or its descendants.
func ChildEnvironment(base []string) []string {
	env := make([]string, 0, len(base))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if !strings.EqualFold(key, "NZ_CLIENT_SECRET") {
			env = append(env, entry)
		}
	}
	return env
}

func IsWindows() bool {
	return os.PathSeparator == '\\' && os.PathListSeparator == ';'
}

func BrowserHeaders() http.Header {
	return http.Header{
		"Accept":          {"text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8"},
		"Accept-Language": {"en,zh-CN;q=0.9,zh;q=0.8"},
		"User-Agent":      {MacOSChromeUA},
	}
}

func ContainsStr(slice []string, str string) bool {
	if str != "" {
		for _, item := range slice {
			if strings.Contains(str, item) {
				return true
			}
		}
	}
	return false
}

func RemoveDuplicate[S ~[]E, E cmp.Ordered](list S) S {
	if list == nil {
		return nil
	}
	out := make([]E, len(list))
	copy(out, list)
	slices.Sort(out)
	return slices.Compact(out)
}

func RotateQueue1(start, i, size int) int {
	return (start + i) % size
}

var resolverStart atomic.Uint64

func RangeRnd[S ~[]E, E any](s S) iter.Seq2[int, E] {
	return func(yield func(int, E) bool) {
		if len(s) == 0 {
			return
		}
		// Periodic probes must not select the same failed resolver on every tick.
		index := int((resolverStart.Add(1) - 1) % uint64(len(s)))
		for i := range len(s) {
			r := RotateQueue1(index, i, len(s))
			if !yield(r, s[r]) {
				break
			}
		}
	}
}

// LookupIP looks up host using the local resolver.
// It returns a slice of that host's IPv4 and IPv6 addresses.
func LookupIP(host string) ([]net.IP, error) {
	return lookupIPWithContext(context.Background(), host)
}

func lookupIPWithContext(ctx context.Context, host string) ([]net.IP, error) {
	defaultResolver := net.Resolver{PreferGo: true}
	addrs, err := defaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, len(addrs))
	for i, ia := range addrs {
		ips[i] = ia.IP
	}
	return ips, nil
}

func SubUintChecked[T Unsigned](a, b T) T {
	if a < b {
		return 0
	}

	return a - b
}

func MD5Sum(str string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(str)))
}

type Unsigned interface {
	~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64
}
