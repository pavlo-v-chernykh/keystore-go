package keystore

import (
	"fmt"
	"hash"
	"io"
	"math"
)

type encoder struct {
	w io.Writer
	h hash.Hash
}

func (e encoder) writeUint16(value uint16) error {
	var b [2]byte

	byteOrder.PutUint16(b[:], value)

	return e.writeBytes(b[:])
}

func (e encoder) writeUint32(value uint32) error {
	var b [4]byte

	byteOrder.PutUint32(b[:], value)

	return e.writeBytes(b[:])
}

func (e encoder) writeUint64(value uint64) error {
	var b [8]byte

	byteOrder.PutUint64(b[:], value)

	return e.writeBytes(b[:])
}

func (e encoder) writeBytes(value []byte) error {
	_, err := e.w.Write(value)
	if err != nil {
		return fmt.Errorf("write %d bytes: %w", len(value), err)
	}

	_, err = e.h.Write(value)
	if err != nil {
		return fmt.Errorf("update digest: %w", err)
	}

	return nil
}

func (e encoder) writeString(value string) error {
	strLen := len(value)
	if strLen > math.MaxUint16 {
		return fmt.Errorf("got string %d bytes long, max length is %d", strLen, math.MaxUint16)
	}

	err := e.writeUint16(uint16(strLen))
	if err != nil {
		return fmt.Errorf("write length: %w", err)
	}

	err = e.writeBytes([]byte(value))
	if err != nil {
		return fmt.Errorf("write body: %w", err)
	}

	return nil
}

func (e encoder) writeCertificate(cert Certificate) error {
	err := e.writeString(cert.Type)
	if err != nil {
		return fmt.Errorf("write type: %w", err)
	}

	certLen := uint64(len(cert.Content))
	if certLen > math.MaxUint32 {
		return fmt.Errorf("got certificate %d bytes long, max length is %d", certLen, uint64(math.MaxUint32))
	}

	err = e.writeUint32(uint32(certLen))
	if err != nil {
		return fmt.Errorf("write length: %w", err)
	}

	err = e.writeBytes(cert.Content)
	if err != nil {
		return fmt.Errorf("write content: %w", err)
	}

	return nil
}

func (e encoder) writePrivateKeyEntry(alias string, pke PrivateKeyEntry) error {
	err := e.writeUint32(privateKeyTag)
	if err != nil {
		return fmt.Errorf("write tag: %w", err)
	}

	err = e.writeString(alias)
	if err != nil {
		return fmt.Errorf("write alias: %w", err)
	}

	err = e.writeUint64(uint64(pke.CreationTime.UnixMilli()))
	if err != nil {
		return fmt.Errorf("write creation timestamp: %w", err)
	}

	length := uint64(len(pke.PrivateKey))
	if length > math.MaxUint32 {
		return fmt.Errorf("got encrypted content %d bytes long, max length is %d", length, uint64(math.MaxUint32))
	}

	err = e.writeUint32(uint32(length))
	if err != nil {
		return fmt.Errorf("filed to write length: %w", err)
	}

	err = e.writeBytes(pke.PrivateKey)
	if err != nil {
		return fmt.Errorf("write content: %w", err)
	}

	certNum := uint64(len(pke.CertificateChain))
	if certNum > math.MaxUint32 {
		return fmt.Errorf("got certificate chain %d entries long, max number of entries is %d",
			certNum, uint64(math.MaxUint32))
	}

	err = e.writeUint32(uint32(certNum))
	if err != nil {
		return fmt.Errorf("write number of certificates: %w", err)
	}

	for i, cert := range pke.CertificateChain {
		err = e.writeCertificate(cert)
		if err != nil {
			return fmt.Errorf("write %d certificate: %w", i, err)
		}
	}

	return nil
}

func (e encoder) writeTrustedCertificateEntry(alias string, tce TrustedCertificateEntry) error {
	err := e.writeUint32(trustedCertificateTag)
	if err != nil {
		return fmt.Errorf("write tag: %w", err)
	}

	err = e.writeString(alias)
	if err != nil {
		return fmt.Errorf("write alias: %w", err)
	}

	err = e.writeUint64(uint64(tce.CreationTime.UnixMilli()))
	if err != nil {
		return fmt.Errorf("write creation timestamp: %w", err)
	}

	err = e.writeCertificate(tce.Certificate)
	if err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}

	return nil
}
