package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeLogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddy.log")
	var out, diag bytes.Buffer
	for _, input := range []string{"111\n222\n333\n", "444\n555\n666\n777\n"} {
		if err := streamRuntimeLog(strings.NewReader(input), &out, &diag, path, 8); err != nil {
			t.Fatal(err)
		}
	}
	if out.String() != "111\n222\n333\n444\n555\n666\n777\n" || diag.Len() != 0 {
		t.Fatalf("%q %q", out.String(), diag.String())
	}
	for suffix, want := range map[string]string{"": "777\n", ".1": "555\n666\n", ".2": "333\n444\n"} {
		b, err := os.ReadFile(path + suffix)
		if err != nil || string(b) != want {
			t.Fatalf("%s got %q: %v", suffix, b, err)
		}
	}
}

func TestRuntimeLogDiskUnavailable(t *testing.T) {
	var out, diag bytes.Buffer
	data := strings.Repeat("a", 128<<10) + "\nlast"
	if err := streamRuntimeLog(strings.NewReader(data), &out, &diag, t.TempDir(), 16<<20); err != nil || out.String() != data || diag.Len() == 0 {
		t.Fatalf("fallback: %v, bytes %d, diag %q", err, out.Len(), diag.String())
	}
}

type logReadCounter struct {
	io.ReaderAt
	n int
}

func (c *logReadCounter) ReadAt(p []byte, off int64) (int, error) {
	n, e := c.ReaderAt.ReadAt(p, off)
	c.n += n
	return n, e
}
func TestTailFileReadsOnlyNecessaryBlocks(t *testing.T) {
	data := strings.Repeat("short line\n", 500000) + strings.Repeat("z", tailBlockSize+12) + "\nfinal\n"
	r := &logReadCounter{ReaderAt: strings.NewReader(data)}
	lines, e := readLogTail(r, int64(len(data)), 220, logTailDefaultMaxBytes)
	if e != nil || len(lines) != 220 || lines[0] != "short line" || len(lines[218]) != tailBlockSize+12 || lines[219] != "final" || r.n != 2*tailBlockSize {
		t.Fatalf("lines=%d, bytes=%d, err=%v", len(lines), r.n, e)
	}
}
func TestTailFilePoll220(t *testing.T) {
	line := `{"level":"error","ts":1780100000,"logger":"http.log.error","msg":"example","request":{"host":"example.invalid","uri":"/","remote_ip":"127.0.0.1"}}` + "\n"
	data := strings.Repeat(line, (64<<20)/len(line)+1)
	r := &logReadCounter{ReaderAt: strings.NewReader(data)}
	lines, e := readLogTail(r, int64(len(data)), 220, logTailDefaultMaxBytes)
	t.Logf("%d bytes read from %d-byte file", r.n, len(data))
	if e != nil || len(lines) != 220 || r.n > 2*tailBlockSize {
		t.Fatal(e, r.n, len(lines))
	}
}
