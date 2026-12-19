package main

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"
)

func TestTransportLogBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var b bytes.Buffer
		logger := grpcLogBudget{out: &b}
		msg := make([]byte, 8192)
		for range 100 {
			if n, err := logger.Write(msg); n != len(msg) || err != nil {
				t.Fatal(n, err)
			}
		}
		if b.Len() != 64<<10 || b.Bytes()[4095] != '\n' {
			t.Fatalf("invalid log budget: %d", b.Len())
		}
		time.Sleep(time.Minute)
		logger.Write([]byte("ok"))
		if !bytes.HasSuffix(b.Bytes(), []byte("ok")) {
			t.Fatal("budget failed to reset")
		}
	})
}
