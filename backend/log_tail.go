package main

import (
	"bytes"
	"io"
	"os"
	"strings"
)

const (
	logTailDefaultMaxBytes = int64(16 << 20)
	logTailDefaultMaxLines = 20000
	tailBlockSize          = 32 << 10
)

func tailFileLines(path string, maxLines int, maxBytes int64) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return readLogTail(f, info.Size(), maxLines, maxBytes)
}

// Scan backwards only until enough lines have been found. The chunks are
// disjoint; do not split a whole 16 MiB window just to display 220 lines.
func readLogTail(r io.ReaderAt, size int64, maxLines int, maxBytes int64) ([]string, error) {
	if size <= 0 {
		return []string{}, nil
	}
	if maxBytes <= 0 {
		maxBytes = logTailDefaultMaxBytes
	}
	start := max(int64(0), size-maxBytes)
	var chunks [][]byte
	total, found := 0, 0
	for pos := size; pos > start; {
		length := min(int64(tailBlockSize), pos-start)
		pos -= length
		chunk := make([]byte, length)
		n, err := r.ReadAt(chunk, pos)
		if err != nil && err != io.EOF {
			return nil, err
		}
		// A concurrent truncate invalidates the offsets. Don't emit NUL padding.
		if n != len(chunk) {
			return []string{}, nil
		}
		if total == 0 {
			chunk = bytes.TrimRight(chunk, "\n")
		}
		if len(chunk) == 0 {
			continue
		}
		offset := len(chunk)
		for maxLines > 0 && found < maxLines {
			i := bytes.LastIndexByte(chunk[:offset], '\n')
			if i < 0 {
				break
			}
			offset = i
			found++
		}
		done := maxLines > 0 && found == maxLines
		if done {
			chunk = chunk[offset+1:]
		} else if pos == start && start > 0 {
			// Omit a partial first line at the byte limit.
			if i := bytes.IndexByte(chunk, '\n'); i >= 0 {
				chunk = chunk[i+1:]
			} else {
				chunk = nil
			}
		}
		chunks = append(chunks, chunk)
		total += len(chunk)
		if done {
			break
		}
	}
	if total == 0 {
		return []string{}, nil
	}
	var b strings.Builder
	b.Grow(total)
	for i := len(chunks) - 1; i >= 0; i-- {
		b.Write(chunks[i])
	}
	return strings.Split(b.String(), "\n"), nil
}
