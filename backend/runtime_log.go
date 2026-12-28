package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

const runtimeLogSize = 16 << 20

// The three services share one pipe. One writer owns the file descriptor and
// rotates by rename, so neither copytruncate nor a second file reader is needed.
// Keep stdout working even if the persistent disk becomes unavailable.
func streamRuntimeLog(src io.Reader, stdout, diagnostics io.Writer, path string, limit int64) error {
	var file *os.File
	var size int64
	open := func() error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		file, size = f, info.Size()
		return nil
	}
	closeFile := func() {
		if file != nil {
			file.Close()
			file = nil
		}
	}
	defer closeFile()
	fallback := func(err error) {
		closeFile()
		fmt.Fprintf(diagnostics, "runtime log: %v; using Docker logs only until restart\n", err)
	}
	if err := open(); err != nil {
		fallback(err)
	}
	input := bufio.NewReaderSize(src, 64<<10)
	for {
		record, err := input.ReadSlice('\n')
		if len(record) > 0 {
			if _, e := stdout.Write(record); e != nil {
				return e
			}
			if file != nil && size > 0 && size+int64(len(record)) > limit {
				closeFile()
				if e := rotateRuntimeLog(path); e != nil {
					fallback(e)
				} else if e = open(); e != nil {
					fallback(e)
				}
			}
			if file != nil {
				n, e := file.Write(record)
				size += int64(n)
				if e != nil {
					fallback(e)
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil && err != bufio.ErrBufferFull {
			return err
		}
	}
}

func rotateRuntimeLog(path string) error {
	if err := os.Rename(path+".1", path+".2"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(path, path+".1")
}
