package keystore

import (
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"time"
)

const defaultCertificateType = "X509"

// Length and count fields come from untrusted input, so they must never size an
// allocation directly: a few bytes claiming a 4 GiB length would otherwise exhaust
// memory before the digest is checked. The decoder only holds an io.Reader and cannot
// know how much data remains, so it allocates in bounded steps as data actually arrives.
const (
	readChunkSize       = 64 * 1024 // max bytes allocated ahead of data actually read
	maxPreallocCertsNum = 16        // max certificate chain capacity allocated up front
)

type decoder struct {
	r io.Reader
	h hash.Hash
}

func (d decoder) readUint16() (uint16, error) {
	b, err := d.readBytes(2) //nolint:gomnd,mnd
	if err != nil {
		return 0, err
	}

	return byteOrder.Uint16(b), nil
}

func (d decoder) readUint32() (uint32, error) {
	b, err := d.readBytes(4) //nolint:gomnd,mnd
	if err != nil {
		return 0, err
	}

	return byteOrder.Uint32(b), nil
}

func (d decoder) readUint64() (uint64, error) {
	b, err := d.readBytes(8) //nolint:gomnd,mnd
	if err != nil {
		return 0, err
	}

	return byteOrder.Uint64(b), nil
}

// readBytes reads exactly num bytes. Memory grows with the data actually read rather
// than with num, so an oversized num on a short input fails with an error instead of
// allocating num bytes up front.
func (d decoder) readBytes(num uint32) ([]byte, error) {
	result := make([]byte, 0, min(num, readChunkSize))

	for uint32(len(result)) < num { //nolint:gosec // len(result) <= num, which fits in uint32
		start := len(result)
		chunk := int(min(num-uint32(start), readChunkSize)) //nolint:gosec // same as above
		result = slices.Grow(result, chunk)[:start+chunk]

		if _, err := io.ReadFull(d.r, result[start:]); err != nil {
			if errors.Is(err, io.EOF) && start > 0 {
				err = io.ErrUnexpectedEOF
			}

			return nil, fmt.Errorf("read %d bytes: %w", num, err)
		}
	}

	if _, err := d.h.Write(result); err != nil {
		return nil, fmt.Errorf("update digest: %w", err)
	}

	return result, nil
}

func (d decoder) readString() (string, error) {
	strLen, err := d.readUint16()
	if err != nil {
		return "", fmt.Errorf("read length: %w", err)
	}

	strBody, err := d.readBytes(uint32(strLen))
	if err != nil {
		return "", fmt.Errorf("read body: %w", err)
	}

	return string(strBody), nil
}

func (d decoder) readCertificate(version uint32) (Certificate, error) {
	var certType string

	switch version {
	case version01:
		certType = defaultCertificateType
	case version02:
		readCertType, err := d.readString()
		if err != nil {
			return Certificate{}, fmt.Errorf("read type: %w", err)
		}

		certType = readCertType
	default:
		return Certificate{}, errors.New("got unknown version")
	}

	certLen, err := d.readUint32()
	if err != nil {
		return Certificate{}, fmt.Errorf("read length: %w", err)
	}

	certContent, err := d.readBytes(certLen)
	if err != nil {
		return Certificate{}, fmt.Errorf("read content: %w", err)
	}

	certificate := Certificate{
		Type:    certType,
		Content: certContent,
	}

	return certificate, nil
}

func (d decoder) readPrivateKeyEntry(version uint32) (PrivateKeyEntry, error) {
	creationTimeStamp, err := d.readUint64()
	if err != nil {
		return PrivateKeyEntry{}, fmt.Errorf("read creation timestamp: %w", err)
	}

	length, err := d.readUint32()
	if err != nil {
		return PrivateKeyEntry{}, fmt.Errorf("read length: %w", err)
	}

	encryptedPrivateKey, err := d.readBytes(length)
	if err != nil {
		return PrivateKeyEntry{}, fmt.Errorf("read encrypted private key: %w", err)
	}

	certNum, err := d.readUint32()
	if err != nil {
		return PrivateKeyEntry{}, fmt.Errorf("read number of certificates: %w", err)
	}

	chain := make([]Certificate, 0, min(certNum, maxPreallocCertsNum))

	for i := range certNum {
		cert, err := d.readCertificate(version)
		if err != nil {
			return PrivateKeyEntry{}, fmt.Errorf("read %d certificate: %w", i, err)
		}

		chain = append(chain, cert)
	}

	creationDateTime := time.UnixMilli(int64(creationTimeStamp)) //nolint:gosec
	privateKeyEntry := PrivateKeyEntry{
		PrivateKey:       encryptedPrivateKey,
		CreationTime:     creationDateTime,
		CertificateChain: chain,
	}

	return privateKeyEntry, nil
}

func (d decoder) readTrustedCertificateEntry(version uint32) (TrustedCertificateEntry, error) {
	creationTimeStamp, err := d.readUint64()
	if err != nil {
		return TrustedCertificateEntry{}, fmt.Errorf("read creation timestamp: %w", err)
	}

	certificate, err := d.readCertificate(version)
	if err != nil {
		return TrustedCertificateEntry{}, fmt.Errorf("read certificate: %w", err)
	}

	creationDateTime := time.UnixMilli(int64(creationTimeStamp)) //nolint:gosec
	trustedCertificateEntry := TrustedCertificateEntry{
		CreationTime: creationDateTime,
		Certificate:  certificate,
	}

	return trustedCertificateEntry, nil
}

func (d decoder) readEntry(version uint32) (string, interface{}, error) {
	tag, err := d.readUint32()
	if err != nil {
		return "", nil, fmt.Errorf("read tag: %w", err)
	}

	alias, err := d.readString()
	if err != nil {
		return "", nil, fmt.Errorf("read alias: %w", err)
	}

	switch tag {
	case privateKeyTag:
		entry, err := d.readPrivateKeyEntry(version)
		if err != nil {
			return "", nil, fmt.Errorf("read private key entry: %w", err)
		}

		return alias, entry, nil
	case trustedCertificateTag:
		entry, err := d.readTrustedCertificateEntry(version)
		if err != nil {
			return "", nil, fmt.Errorf("read trusted certificate entry: %w", err)
		}

		return alias, entry, nil
	default:
		return "", nil, errors.New("got unknown entry tag")
	}
}
