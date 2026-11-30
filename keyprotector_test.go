package keystore

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Regression test for GHSA-p2mm-jr8q-xx5q: a private key entry whose encrypted
// blob is shorter than salt + digest must yield an error, not a makeslice panic.
func TestGetPrivateKeyEntryShortEncryptedKey(t *testing.T) {
	password := []byte("password")
	minLen := saltLen + sha1.Size

	for blobLen := 0; blobLen <= minLen; blobLen++ {
		t.Run(fmt.Sprintf("blob_len_%d", blobLen), func(t *testing.T) {
			encodedKey, err := asn1.Marshal(encryptedPrivateKeyInfo{
				Algo: pkix.AlgorithmIdentifier{
					Algorithm:  supportedPrivateKeyAlgorithmOid,
					Parameters: asn1.RawValue{Tag: 5}, //nolint:mnd
				},
				PrivateKey: bytes.Repeat([]byte{0x41}, blobLen),
			})
			require.NoError(t, err)

			// Craft the keystore and round-trip it through Store/Load so the
			// malformed entry arrives the way an attacker-supplied file would.
			crafted := New()
			crafted.m["alias"] = PrivateKeyEntry{
				CreationTime: time.Now(),
				PrivateKey:   encodedKey,
				CertificateChain: []Certificate{
					{Type: "X509", Content: readCertificate(t)},
				},
			}

			var buf bytes.Buffer
			require.NoError(t, crafted.Store(&buf, password))

			ks := New()
			require.NoError(t, ks.Load(&buf, password))

			assert.NotPanics(t, func() {
				_, err = ks.GetPrivateKeyEntry("alias", password)
			})
			require.Error(t, err)

			if blobLen < minLen {
				assert.Contains(t, err.Error(), "too short")
			}
		})
	}
}
