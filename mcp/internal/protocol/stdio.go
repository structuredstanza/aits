package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// ServeStdio serves newline-delimited JSON-RPC 2.0 messages over r (stdin) and w (stdout).
// It never writes logs to w; all diagnostic output belongs on stderr.
func ServeStdio(ctx context.Context, r io.Reader, w io.Writer, d *Dispatcher) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var writeMu sync.Mutex

	writeResp := func(resp *Response) error {
		if resp == nil {
			return nil
		}
		data, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = w.Write(data)
		return err
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	type readResult struct {
		line []byte
		err  error
	}

	reads := make(chan readResult)
	go func() {
		defer close(reads)
		for {
			line, err := br.ReadBytes('\n')
			select {
			case reads <- readResult{line: line, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case res, ok := <-reads:
			if !ok {
				return nil
			}
			if len(res.line) > 0 {
				trimmed := bytes.TrimSpace(res.line)
				if len(trimmed) > 0 {
					payload := make([]byte, len(trimmed))
					copy(payload, trimmed)
					wg.Add(1)
					go func(msg []byte) {
						defer wg.Done()
						resp := d.HandleRaw(ctx, msg)
						_ = writeResp(resp)
					}(payload)
				}
			}

			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				return res.err
			}
		}
	}
}
