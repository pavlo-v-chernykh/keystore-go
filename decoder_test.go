package keystore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadUint16(t *testing.T) {
	type item struct {
		input  []byte
		number uint16
		err    error
		hash   [sha1.Size]byte
	}

	var table = func() []item {
		table := make([]item, 0, 5)
		table = append(table, item{
			input:  nil,
			number: 0,
			err:    fmt.Errorf("read 2 bytes: %w", io.EOF),
			hash:   sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{},
			number: 0,
			err:    fmt.Errorf("read 2 bytes: %w", io.EOF),
			hash:   sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{1},
			number: 0,
			err:    fmt.Errorf("read 2 bytes: %w", io.ErrUnexpectedEOF),
			hash:   sha1.Sum(nil),
		})
		buf := make([]byte, 2)
		number := uint16(10)
		binary.BigEndian.PutUint16(buf, number)
		table = append(table, item{
			input:  buf,
			number: number,
			err:    nil,
			hash:   sha1.Sum(buf),
		})
		buf = make([]byte, 2)
		number = 0
		binary.BigEndian.PutUint16(buf, number)
		table = append(table, item{
			input:  buf,
			number: number,
			err:    nil,
			hash:   sha1.Sum(buf),
		})

		return table
	}()

	for _, tt := range table {
		d := decoder{
			r: bytes.NewReader(tt.input),
			h: sha1.New(),
		}

		number, err := d.readUint16()
		assert.Equal(t, tt.err, err)

		if err == nil {
			assert.Equal(t, tt.number, number)
		}

		hash := d.h.Sum(nil)
		assert.Equal(t, tt.hash[:], hash)
	}
}

func TestReadUint32(t *testing.T) {
	type item struct {
		input  []byte
		number uint32
		err    error
		hash   [sha1.Size]byte
	}

	var table = func() []item {
		table := make([]item, 0, 5)
		table = append(table, item{
			input:  nil,
			number: 0,
			err:    fmt.Errorf("read 4 bytes: %w", io.EOF),
			hash:   sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{},
			number: 0,
			err:    fmt.Errorf("read 4 bytes: %w", io.EOF),
			hash:   sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{1, 2, 3},
			number: 0,
			err:    fmt.Errorf("read 4 bytes: %w", io.ErrUnexpectedEOF),
			hash:   sha1.Sum(nil),
		})
		buf := make([]byte, 4)
		number := uint32(10)
		binary.BigEndian.PutUint32(buf, number)
		table = append(table, item{
			input:  buf,
			number: number,
			err:    nil,
			hash:   sha1.Sum(buf),
		})
		buf = make([]byte, 4)
		number = 0
		binary.BigEndian.PutUint32(buf, number)
		table = append(table, item{
			input:  buf,
			number: number,
			err:    nil,
			hash:   sha1.Sum(buf),
		})

		return table
	}()

	for _, tt := range table {
		d := decoder{
			r: bytes.NewReader(tt.input),
			h: sha1.New(),
		}

		number, err := d.readUint32()
		assert.Equal(t, tt.err, err)

		if err == nil {
			assert.Equal(t, tt.number, number)
		}

		hash := d.h.Sum(nil)
		assert.Equal(t, tt.hash[:], hash)
	}
}

func TestReadUint64(t *testing.T) {
	type item struct {
		input  []byte
		number uint64
		err    error
		hash   [sha1.Size]byte
	}

	table := func() []item {
		table := make([]item, 0, 5)
		table = append(table, item{
			input:  nil,
			number: 0,
			err:    fmt.Errorf("read 8 bytes: %w", io.EOF),
			hash:   sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{},
			number: 0,
			err:    fmt.Errorf("read 8 bytes: %w", io.EOF),
			hash:   sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{1, 2, 3},
			number: 0,
			err:    fmt.Errorf("read 8 bytes: %w", io.ErrUnexpectedEOF),
			hash:   sha1.Sum(nil),
		})
		buf := make([]byte, 8)

		var number uint64 = 10

		binary.BigEndian.PutUint64(buf, number)

		table = append(table, item{
			input:  buf,
			number: number,
			err:    nil,
			hash:   sha1.Sum(buf),
		})
		buf = make([]byte, 8)
		number = 0
		binary.BigEndian.PutUint64(buf, number)

		table = append(table, item{
			input:  buf,
			number: number,
			err:    nil,
			hash:   sha1.Sum(buf),
		})

		return table
	}()

	for _, tt := range table {
		d := decoder{
			r: bytes.NewReader(tt.input),
			h: sha1.New(),
		}

		number, err := d.readUint64()
		assert.Equal(t, tt.err, err)

		if err == nil {
			assert.Equal(t, tt.number, number)
		}

		hash := d.h.Sum(nil)
		assert.Equal(t, tt.hash[:], hash)
	}
}

func TestReadBytes(t *testing.T) {
	type item struct {
		input   []byte
		readLen uint32
		bytes   []byte
		hash    [sha1.Size]byte
	}

	table := func() []item {
		table := make([]item, 0, 4)
		table = append(table, item{
			input:   nil,
			readLen: 0,
			bytes:   []byte{},
			hash:    sha1.Sum(nil),
		})
		table = append(table, item{
			input:   []byte{1, 2, 3},
			readLen: 3,
			bytes:   []byte{1, 2, 3},
			hash:    sha1.Sum([]byte{1, 2, 3}),
		})
		table = append(table, item{
			input:   []byte{1, 2, 3},
			readLen: 2,
			bytes:   []byte{1, 2},
			hash:    sha1.Sum([]byte{1, 2}),
		})
		buf := func() []byte {
			buf := make([]byte, 10*1024)
			_, err := rand.Read(buf)
			require.NoError(t, err)

			return buf
		}()

		table = append(table, item{
			input:   buf,
			readLen: 9 * 1024,
			bytes:   buf[:9*1024],
			hash:    sha1.Sum(buf[:9*1024]),
		})

		return table
	}()

	for _, tt := range table {
		d := decoder{
			r: bytes.NewReader(tt.input),
			h: sha1.New(),
		}

		bts, err := d.readBytes(tt.readLen)
		require.NoError(t, err)

		assert.Equal(t, tt.bytes, bts)

		hash := d.h.Sum(nil)
		assert.Equal(t, tt.hash[:], hash)
	}
}

func TestReadString(t *testing.T) {
	type item struct {
		input  []byte
		string string
		err    error
		hash   [sha1.Size]byte
	}

	table := func() []item {
		table := make([]item, 0, 4)
		table = append(table, item{
			input:  nil,
			string: "",
			err: fmt.Errorf("read length: %w",
				fmt.Errorf("read 2 bytes: %w",
					io.EOF)),
			hash: sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{},
			string: "",
			err: fmt.Errorf("read length: %w",
				fmt.Errorf("read 2 bytes: %w",
					io.EOF)),
			hash: sha1.Sum(nil),
		})
		table = append(table, item{
			input:  []byte{1, 2, 3},
			string: "",
			err: fmt.Errorf("read body: %w",
				fmt.Errorf("read 258 bytes: %w",
					io.ErrUnexpectedEOF)),
			hash: sha1.Sum([]byte{1, 2}),
		})
		str := "some string to read"
		buf := make([]byte, 2, 2+len(str))
		binary.BigEndian.PutUint16(buf, uint16(len(str))) //nolint:gosec
		buf = append(buf, []byte(str)...)
		table = append(table, item{
			input:  buf,
			string: str,
			err:    nil,
			hash:   sha1.Sum(buf),
		})

		return table
	}()

	for _, tt := range table {
		d := decoder{
			r: bytes.NewReader(tt.input),
			h: sha1.New(),
		}

		str, err := d.readString()
		assert.Equal(t, tt.err, err)
		assert.Equal(t, tt.string, str)

		hash := d.h.Sum(nil)
		assert.Equal(t, tt.hash[:], hash)
	}
}

func TestReadCertificate(t *testing.T) {
	type item struct {
		input   []byte
		version uint32
		cert    Certificate
		err     error
		hash    [sha1.Size]byte
	}

	var table = func() []item {
		table := make([]item, 0, 6)
		table = append(table, item{
			input:   nil,
			version: version01,
			err: fmt.Errorf("read length: %w",
				fmt.Errorf("read 4 bytes: %w",
					io.EOF)),
			hash: sha1.Sum(nil),
		})
		table = append(table, item{
			input:   nil,
			version: version02,
			err: fmt.Errorf("read type: %w",
				fmt.Errorf("read length: %w",
					fmt.Errorf("read 2 bytes: %w",
						io.EOF))),
			hash: sha1.Sum(nil),
		})
		table = append(table, item{
			input:   nil,
			version: 3,
			err:     errors.New("got unknown version"),
			hash:    sha1.Sum(nil),
		})
		table = append(table, func() item {
			input := []byte{0, 0, 0, 0}

			return item{
				input:   input,
				version: version01,
				cert: Certificate{
					Type:    defaultCertificateType,
					Content: []byte{},
				},
				err:  nil,
				hash: sha1.Sum(input),
			}
		}())
		table = append(table, func() item {
			buf := make([]byte, 2, 2+len(defaultCertificateType)+4)
			byteOrder.PutUint16(buf, uint16(len(defaultCertificateType)))
			buf = append(buf, []byte(defaultCertificateType)...)
			buf = append(buf, 0, 0, 0, 0)

			return item{
				input:   buf,
				version: version02,
				cert: Certificate{
					Type:    defaultCertificateType,
					Content: []byte{},
				},
				err:  nil,
				hash: sha1.Sum(buf),
			}
		}())
		table = append(table, func() item {
			buf := make([]byte, 2, 2+len(defaultCertificateType)+4)
			byteOrder.PutUint16(buf, uint16(len(defaultCertificateType)))
			buf = append(buf, []byte(defaultCertificateType)...)
			buf = append(buf, 0, 0, 0, 1)

			return item{
				input:   buf,
				version: version02,
				err: fmt.Errorf("read content: %w",
					fmt.Errorf("read 1 bytes: %w",
						io.EOF)),
				hash: sha1.Sum(buf),
			}
		}())

		return table
	}()

	for _, tt := range table {
		d := decoder{
			r: bytes.NewReader(tt.input),
			h: sha1.New(),
		}

		cert, err := d.readCertificate(tt.version)
		assert.Equal(t, tt.err, err)
		assert.Equal(t, tt.cert, cert)

		hash := d.h.Sum(nil)
		assert.Equal(t, tt.hash[:], hash)
	}
}

func TestReadBytesAcrossChunks(t *testing.T) {
	buf := make([]byte, 3*readChunkSize+123)
	_, err := rand.Read(buf)
	require.NoError(t, err)

	d := decoder{r: bytes.NewReader(buf), h: sha1.New()}

	bts, err := d.readBytes(uint32(len(buf)))
	require.NoError(t, err)
	assert.Equal(t, buf, bts)

	hash := sha1.Sum(buf)
	assert.Equal(t, hash[:], d.h.Sum(nil))
}

func TestReadBytesTruncated(t *testing.T) {
	table := []struct {
		name    string
		input   []byte
		readLen uint32
		err     error
	}{
		{name: "empty input", input: nil, readLen: 3 * readChunkSize, err: io.EOF},
		{name: "truncated within first chunk", input: make([]byte, 10), readLen: 3 * readChunkSize, err: io.ErrUnexpectedEOF},
		{name: "truncated at chunk boundary", input: make([]byte, readChunkSize), readLen: 3 * readChunkSize, err: io.ErrUnexpectedEOF},
		{name: "truncated in later chunk", input: make([]byte, readChunkSize+10), readLen: 3 * readChunkSize, err: io.ErrUnexpectedEOF},
	}

	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			d := decoder{r: bytes.NewReader(tt.input), h: sha1.New()}

			bts, err := d.readBytes(tt.readLen)
			require.ErrorIs(t, err, tt.err)
			assert.Nil(t, bts)

			hash := sha1.Sum(nil)
			assert.Equal(t, hash[:], d.h.Sum(nil), "digest must not be updated on failed read")
		})
	}
}
