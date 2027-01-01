// Package input reads httpx output files. It detects the format, splits the
// input into batches on one goroutine and lets callers decode the batches on
// others, so a large file is never held in memory.
package input

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/8GROPHY/httpxray/internal/model"
)

// Format is an input file format.
type Format string

// Supported formats.
const (
	Auto  Format = "auto"
	JSONL Format = "jsonl"
	JSON  Format = "json" // an array, or pretty-printed objects
	CSV   Format = "csv"
	Text  Format = "txt"
)

// ParseFormat reads a format name.
func ParseFormat(s string) (Format, error) {
	switch f := Format(strings.ToLower(strings.TrimSpace(s))); f {
	case "", Auto:
		return Auto, nil
	case JSONL, JSON, CSV, Text:
		return f, nil
	case "text":
		return Text, nil
	}
	return "", fmt.Errorf("unknown input format %q (want auto, jsonl, json, csv or txt)", s)
}

const (
	batchBytes   = 512 << 10
	batchRows    = 1000
	peekBytes    = 64 << 10
	maxLineBytes = 64 << 20
)

// Batch is a group of undecoded records.
type Batch struct {
	Source string
	Format Format
	Seq    int // global order, for deterministic results

	data   []byte
	ends   []int
	header []string
	rows   [][]string
	layout []string
}

// Len returns the number of undecoded records.
func (b *Batch) Len() int { return len(b.ends) + len(b.rows) }

// Decode parses every record in the batch. The record passed to fn is only
// valid when err is nil.
func (b *Batch) Decode(fn func(r *model.Record, err error)) {
	emit := func(r *model.Record, err error) {
		if r != nil {
			r.Source = b.Source
		}
		fn(r, err)
	}
	for _, row := range b.rows {
		emit(decodeCSVRow(b.header, row))
	}
	start := 0
	for _, end := range b.ends {
		item := b.data[start:end]
		start = end
		if b.Format == Text {
			emit(decodeText(string(item), b.layout))
		} else {
			emit(decodeJSON(item))
		}
	}
}

// Stats describes what was read from one file.
type Stats struct {
	File    string `json:"file"`
	Format  Format `json:"format"`
	Bytes   int64  `json:"bytes"`
	Skipped int    `json:"oversized_lines,omitempty"`
}

// Reader reads input files into batches.
type Reader struct {
	Format Format
	Layout []string // explicit text layout, or nil to guess
	seq    int
}

// ReadFile sends the file's batches to emit. The path "-" reads standard
// input. emit returns false to stop early.
func (rd *Reader) ReadFile(path string, emit func(*Batch) bool) (Stats, error) {
	if path == "-" {
		return rd.Read("stdin", os.Stdin, emit)
	}
	f, err := os.Open(path)
	if err != nil {
		return Stats{File: path}, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.IsDir() {
		return Stats{File: path}, fmt.Errorf("%s is a directory", path)
	}
	return rd.Read(path, f, emit)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// Read sends the stream's batches to emit.
func (rd *Reader) Read(name string, src io.Reader, emit func(*Batch) bool) (Stats, error) {
	st := Stats{File: name, Format: rd.Format}
	cr := &countingReader{r: src}
	defer func() { st.Bytes = cr.n }()

	br, err := normalise(cr)
	if err != nil {
		return st, fmt.Errorf("%s: %w", name, err)
	}
	if st.Format == "" || st.Format == Auto {
		head, err := br.Peek(peekBytes)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return st, fmt.Errorf("%s: %w", name, err)
		}
		st.Format = Detect(head)
	}
	send := func(b *Batch) bool {
		b.Source, b.Format, b.layout, b.Seq = name, st.Format, rd.Layout, rd.seq
		rd.seq++
		return emit(b)
	}
	switch st.Format {
	case CSV:
		err = readCSV(br, send)
	case JSON:
		err = readJSON(br, send)
	default:
		st.Skipped, err = readLines(br, send)
	}
	st.Bytes = cr.n
	if err != nil {
		return st, fmt.Errorf("%s: %w", name, err)
	}
	return st, nil
}

// normalise undoes gzip and the UTF-16 that Windows PowerShell's ">" writes.
func normalise(r io.Reader) (*bufio.Reader, error) {
	br := bufio.NewReaderSize(r, 256<<10)
	if head, _ := br.Peek(2); len(head) == 2 && head[0] == 0x1f && head[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		br = bufio.NewReaderSize(gz, 256<<10)
	}
	head, _ := br.Peek(3)
	switch {
	case bytes.HasPrefix(head, []byte{0xef, 0xbb, 0xbf}):
		_, _ = br.Discard(3)
	case bytes.HasPrefix(head, []byte{0xff, 0xfe}):
		_, _ = br.Discard(2)
		br = bufio.NewReaderSize(&utf16Reader{src: br}, 256<<10)
	case bytes.HasPrefix(head, []byte{0xfe, 0xff}):
		_, _ = br.Discard(2)
		br = bufio.NewReaderSize(&utf16Reader{src: br, big: true}, 256<<10)
	}
	return br, nil
}

type utf16Reader struct {
	src     *bufio.Reader
	big     bool
	pending []byte
}

func (u *utf16Reader) unit() (rune, error) {
	var b [2]byte
	if _, err := io.ReadFull(u.src, b[:]); err != nil {
		return 0, io.EOF
	}
	if u.big {
		return rune(b[0])<<8 | rune(b[1]), nil
	}
	return rune(b[1])<<8 | rune(b[0]), nil
}

func (u *utf16Reader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(u.pending) > 0 {
			c := copy(p[n:], u.pending)
			u.pending = u.pending[c:]
			n += c
			continue
		}
		r, err := u.unit()
		if err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		if utf16.IsSurrogate(r) {
			r2, _ := u.unit()
			r = utf16.DecodeRune(r, r2)
		}
		u.pending = utf8.AppendRune(u.pending[:0], r)
	}
	return n, nil
}

// Detect guesses the format from the first bytes of a file.
func Detect(head []byte) Format {
	t := bytes.TrimLeft(head, " \t\r\n")
	if len(t) == 0 {
		return Text
	}
	if t[0] == '[' {
		return JSON
	}
	line, _, complete := bytes.Cut(t, []byte("\n"))
	line = bytes.TrimSpace(line)
	if t[0] == '{' {
		if !complete || json.Valid(line) {
			return JSONL
		}
		// A line that opens an object but does not close it is the start of
		// pretty-printed JSON; anything else is a damaged JSONL line.
		if len(line) < 3 || bytes.HasSuffix(line, []byte(",")) {
			return JSON
		}
		return JSONL
	}
	if isCSVHeader(string(line)) {
		return CSV
	}
	return Text
}

func isCSVHeader(line string) bool {
	hasURL, n := false, 0
	for _, c := range strings.Split(strings.ToLower(line), ",") {
		c = strings.ReplaceAll(strings.Trim(strings.TrimSpace(c), `"`), "-", "_")
		switch c {
		case "url", "input", "host":
			hasURL = true
			n++
		case "timestamp", "port", "title", "status_code", "scheme", "webserver", "content_type", "method", "tech":
			n++
		}
	}
	return hasURL && n >= 2
}

func readLines(br *bufio.Reader, send func(*Batch) bool) (skipped int, err error) {
	b := &Batch{data: make([]byte, 0, batchBytes+8<<10)}
	for {
		start := len(b.data)
		tooLong := false
		var rerr error
		for {
			var frag []byte
			frag, rerr = br.ReadSlice('\n')
			if len(b.data)-start+len(frag) > maxLineBytes {
				tooLong = true
				b.data = b.data[:start]
			}
			if !tooLong {
				b.data = append(b.data, frag...)
			}
			if !errors.Is(rerr, bufio.ErrBufferFull) {
				break
			}
		}
		if tooLong {
			skipped++
		}
		if len(bytes.TrimSpace(b.data[start:])) > 0 {
			b.ends = append(b.ends, len(b.data))
		} else {
			b.data = b.data[:start]
		}
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return skipped, rerr
		}
		if (rerr != nil || len(b.data) >= batchBytes) && len(b.ends) > 0 {
			if !send(b) {
				return skipped, nil
			}
			b = &Batch{data: make([]byte, 0, batchBytes+8<<10)}
		}
		if rerr != nil {
			return skipped, nil
		}
	}
}

func readJSON(br *bufio.Reader, send func(*Batch) bool) error {
	dec := json.NewDecoder(br)
	first, err := firstByte(br)
	if err != nil {
		return err
	}
	if first == '[' {
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	b := &Batch{}
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if len(b.ends) > 0 {
				send(b)
			}
			return fmt.Errorf("invalid JSON near byte %d: %w", dec.InputOffset(), err)
		}
		b.data = append(b.data, raw...)
		b.ends = append(b.ends, len(b.data))
		if len(b.data) >= batchBytes {
			if !send(b) {
				return nil
			}
			b = &Batch{}
		}
	}
	if len(b.ends) > 0 {
		send(b)
	}
	return nil
}

func firstByte(br *bufio.Reader) (byte, error) {
	for {
		c, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c, br.UnreadByte()
		}
	}
}

func readCSV(br *bufio.Reader, send func(*Batch) bool) error {
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	header, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	b := &Batch{header: header}
	for {
		row, err := cr.Read()
		if err != nil && !errors.Is(err, io.EOF) {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				b.rows = append(b.rows, nil) // counted as malformed by Decode
				continue
			}
			return err
		}
		if err == nil {
			b.rows = append(b.rows, row)
		}
		if (err != nil || len(b.rows) >= batchRows) && len(b.rows) > 0 {
			if !send(b) {
				return nil
			}
			b = &Batch{header: header}
		}
		if err != nil {
			return nil
		}
	}
}
