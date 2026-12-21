// Package vault implements bounded, authenticated recovery archives.
package vault

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

const chunk = 256 << 10

var magic = []byte("NVVAULT1")

const MaxBytes int64 = 512 << 20
const MaxFiles = 4096

func aead(key []byte) (cipher.AEAD, error) {
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func nonce(counter uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}
func frameAAD(header []byte, counter uint64, n uint32) []byte {
	h := sha256.Sum256(header)
	a := make([]byte, 44)
	copy(a, h[:])
	binary.BigEndian.PutUint64(a[32:], counter)
	binary.BigEndian.PutUint32(a[40:], n)
	return a
}

type encryptWriter struct {
	out    io.Writer
	a      cipher.AEAD
	header []byte
	seq    uint64
	buf    []byte
	total  int64
	closed bool
}

func encrypt(out io.Writer, key []byte) (*encryptWriter, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid vault key")
	}
	wrap, e := aead(key)
	if e != nil {
		return nil, e
	}
	dek := make([]byte, 32)
	n := make([]byte, 12)
	if _, e = io.ReadFull(rand.Reader, dek); e != nil {
		return nil, e
	}
	defer clear(dek)
	if _, e = io.ReadFull(rand.Reader, n); e != nil {
		return nil, e
	}
	header := append(append([]byte{}, magic...), n...)
	header = append(header, wrap.Seal(nil, n, dek, magic)...)
	if _, e = out.Write(header); e != nil {
		return nil, e
	}
	a, e := aead(dek)
	if e != nil {
		return nil, e
	}
	return &encryptWriter{out: out, a: a, header: header, buf: make([]byte, 0, chunk)}, nil
}
func (w *encryptWriter) frame(p []byte) error {
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(p)))
	if _, e := w.out.Write(size[:]); e != nil {
		return e
	}
	_, e := w.out.Write(w.a.Seal(nil, nonce(w.seq), p, frameAAD(w.header, w.seq, uint32(len(p)))))
	w.seq++
	return e
}
func (w *encryptWriter) Write(p []byte) (int, error) {
	if w.closed || w.total+int64(len(p)) > MaxBytes+(32<<20) {
		return 0, errors.New("archive limit exceeded")
	}
	n := len(p)
	w.total += int64(n)
	for len(p) > 0 {
		k := min(chunk-len(w.buf), len(p))
		w.buf = append(w.buf, p[:k]...)
		p = p[k:]
		if len(w.buf) == chunk {
			if e := w.frame(w.buf); e != nil {
				return 0, e
			}
			w.buf = w.buf[:0]
		}
	}
	return n, nil
}
func (w *encryptWriter) Close() error {
	if w.closed {
		return errors.New("already closed")
	}
	w.closed = true
	if len(w.buf) > 0 {
		if e := w.frame(w.buf); e != nil {
			return e
		}
	}
	return w.frame(nil)
}

type decryptReader struct {
	in     *bufio.Reader
	a      cipher.AEAD
	header []byte
	seq    uint64
	buf    []byte
	total  int64
	ended  bool
}

func decrypt(in io.Reader, key []byte) (*decryptReader, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid vault key")
	}
	r := bufio.NewReader(in)
	h := make([]byte, 8+12+48)
	if _, e := io.ReadFull(r, h); e != nil || !bytes.Equal(h[:8], magic) {
		return nil, errors.New("invalid vault header")
	}
	wrap, e := aead(key)
	if e != nil {
		return nil, e
	}
	dek, e := wrap.Open(nil, h[8:20], h[20:], magic)
	if e != nil {
		return nil, errors.New("vault key or header authentication failed")
	}
	defer clear(dek)
	a, e := aead(dek)
	if e != nil {
		return nil, e
	}
	return &decryptReader{in: r, a: a, header: h}, nil
}
func (r *decryptReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.buf) == 0 {
		if r.ended {
			return 0, io.EOF
		}
		var size [4]byte
		if _, e := io.ReadFull(r.in, size[:]); e != nil {
			return 0, errors.New("missing authenticated final frame")
		}
		n := binary.BigEndian.Uint32(size[:])
		if n > chunk || r.total+int64(n) > MaxBytes+(32<<20) {
			return 0, errors.New("vault frame limit")
		}
		body := make([]byte, int(n)+r.a.Overhead())
		if _, e := io.ReadFull(r.in, body); e != nil {
			return 0, errors.New("truncated vault frame")
		}
		plain, e := r.a.Open(nil, nonce(r.seq), body, frameAAD(r.header, r.seq, n))
		if e != nil {
			return 0, errors.New("vault frame authentication failed")
		}
		r.seq++
		r.total += int64(n)
		if n == 0 {
			if _, e = r.in.ReadByte(); e != io.EOF {
				return 0, errors.New("trailing vault data")
			}
			r.ended = true
			return 0, io.EOF
		}
		r.buf = plain
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}
