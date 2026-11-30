package keystore

import (
	"bytes"
	"encoding/pem"
	"os"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetGetMethods(t *testing.T) {
	ks := New()
	pke := PrivateKeyEntry{
		CreationTime: time.Now(),
		PrivateKey:   readPrivateKey(t),
		CertificateChain: []Certificate{
			{
				Type:    defaultCertificateType,
				Content: readCertificate(t),
			},
		},
	}
	tce := TrustedCertificateEntry{
		CreationTime: time.Now(),
		Certificate: Certificate{
			Type:    defaultCertificateType,
			Content: readCertificate(t),
		},
	}

	const (
		pkeAlias         = "pkeAlias"
		tceAlias         = "tceAlias"
		nonExistentAlias = "nonExistentAlias"
	)

	password := []byte("password")

	err := ks.SetPrivateKeyEntry(pkeAlias, pke, password)
	require.NoError(t, err)

	err = ks.SetTrustedCertificateEntry(tceAlias, tce)
	require.NoError(t, err)

	pkeGet, err := ks.GetPrivateKeyEntry(pkeAlias, password)
	require.NoError(t, err)
	assert.Equal(t, pke, pkeGet)

	chainGet, err := ks.GetPrivateKeyEntryCertificateChain(pkeAlias)
	require.NoError(t, err)
	assert.Equal(t, pke.CertificateChain, chainGet)

	tceGet, err := ks.GetTrustedCertificateEntry(tceAlias)
	require.NoError(t, err)
	assert.Equal(t, tce, tceGet)

	_, err = ks.GetPrivateKeyEntry(nonExistentAlias, password)
	require.ErrorIs(t, err, ErrEntryNotFound)

	_, err = ks.GetTrustedCertificateEntry(nonExistentAlias)
	require.ErrorIs(t, err, ErrEntryNotFound)
}

func TestIsMethods(t *testing.T) {
	ks := New()
	pke := PrivateKeyEntry{
		CreationTime: time.Now(),
		PrivateKey:   readPrivateKey(t),
		CertificateChain: []Certificate{
			{
				Type:    defaultCertificateType,
				Content: readCertificate(t),
			},
		},
	}
	tce := TrustedCertificateEntry{
		CreationTime: time.Now(),
		Certificate: Certificate{
			Type:    defaultCertificateType,
			Content: readCertificate(t),
		},
	}

	const (
		pkeAlias         = "pkeAlias"
		tceAlias         = "tceAlias"
		nonExistentAlias = "nonExistentAlias"
	)

	err := ks.SetPrivateKeyEntry(pkeAlias, pke, []byte("password"))
	require.NoError(t, err)

	err = ks.SetTrustedCertificateEntry(tceAlias, tce)
	require.NoError(t, err)

	assert.True(t, ks.IsPrivateKeyEntry(pkeAlias), "must be a private key entry")
	assert.False(t, ks.IsPrivateKeyEntry(tceAlias), "trusted certificate entry must be skipped")
	assert.False(t, ks.IsPrivateKeyEntry(nonExistentAlias), "non existent alias must be skipped")
	assert.True(t, ks.IsTrustedCertificateEntry(tceAlias), "must be a trusted certificate entry")
	assert.False(t, ks.IsTrustedCertificateEntry(pkeAlias), "private key entry must be skipped")
	assert.False(t, ks.IsTrustedCertificateEntry(nonExistentAlias), "non existent alias must be skipped")
}

func TestAliases(t *testing.T) {
	ks := New()
	pke := PrivateKeyEntry{
		CreationTime: time.Now(),
		PrivateKey:   readPrivateKey(t),
		CertificateChain: []Certificate{
			{
				Type:    defaultCertificateType,
				Content: readCertificate(t),
			},
		},
	}
	tce := TrustedCertificateEntry{
		CreationTime: time.Now(),
		Certificate: Certificate{
			Type:    defaultCertificateType,
			Content: readCertificate(t),
		},
	}

	const (
		pkeAlias = "pke-alias"
		tceAlias = "tce-alias"
	)

	err := ks.SetPrivateKeyEntry(pkeAlias, pke, []byte("password"))
	require.NoError(t, err)

	err = ks.SetTrustedCertificateEntry(tceAlias, tce)
	require.NoError(t, err)

	expectedAliases := []string{pkeAlias, tceAlias}
	sort.Strings(expectedAliases)

	actualAliases := ks.Aliases()
	sort.Strings(actualAliases)

	assert.Equal(t, expectedAliases, actualAliases)
}

func TestLoad(t *testing.T) {
	password := []byte{'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}
	defer zeroing(password)

	f, err := os.Open("./testdata/keystore.jks")
	require.NoError(t, err)

	defer func() {
		err := f.Close()
		require.NoError(t, err)
	}()

	keyStore := New()

	err = keyStore.Load(f, password)
	require.NoError(t, err)

	actualPKE, err := keyStore.GetPrivateKeyEntry("alias", password)
	require.NoError(t, err)

	expectedCT, err := time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", "2017-09-19 17:41:00.016 +0300 EEST")
	require.NoError(t, err)

	assert.Truef(t, actualPKE.CreationTime.Equal(expectedCT),
		"unexpected private key entry creation time: '%v' '%v'", actualPKE.CreationTime, expectedCT)

	assert.Empty(t, actualPKE.CertificateChain, "unexpected private key entry certificate chain length")

	pkPEM, err := os.ReadFile("./testdata/key.pem")
	require.NoError(t, err)

	decodedPK, _ := pem.Decode(pkPEM)

	assert.Equal(t, decodedPK.Bytes, actualPKE.PrivateKey, "unexpected private key")
}

func TestLoadKeyPassword(t *testing.T) {
	password := []byte{'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}
	defer zeroing(password)

	keyPassword := []byte{'k', 'e', 'y', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}
	defer zeroing(keyPassword)

	f, err := os.Open("./testdata/keystore_keypass.jks")
	require.NoError(t, err)

	defer func() {
		err := f.Close()
		require.NoError(t, err)
	}()

	keyStore := New()

	err = keyStore.Load(f, password)
	require.NoError(t, err)

	actualPKE, err := keyStore.GetPrivateKeyEntry("alias", keyPassword)
	require.NoError(t, err)

	expectedCT, err := time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", "2020-10-26 12:01:38.387 +0200 EET")
	require.NoError(t, err)

	assert.Truef(t, actualPKE.CreationTime.Equal(expectedCT),
		"unexpected private key entry creation time: '%v' '%v'", actualPKE.CreationTime, expectedCT)

	assert.Lenf(t, actualPKE.CertificateChain, 1,
		"unexpected private key entry certificate chain length: '%d' '%d'", len(actualPKE.CertificateChain), 0)

	pkPEM, err := os.ReadFile("./testdata/key_keypass.pem")
	require.NoError(t, err)

	decodedPK, _ := pem.Decode(pkPEM)

	assert.Equal(t, decodedPK.Bytes, actualPKE.PrivateKey, "unexpected private key")
}

func readPrivateKey(t *testing.T) []byte {
	t.Helper()

	pkPEM, err := os.ReadFile("./testdata/key.pem")
	require.NoError(t, err)

	b, _ := pem.Decode(pkPEM)
	assert.NotNil(t, b, "should have at least one pem block")
	assert.Equal(t, "PRIVATE KEY", b.Type, "should be a private key")

	return b.Bytes
}

func readCertificate(t *testing.T) []byte {
	t.Helper()

	pkPEM, err := os.ReadFile("./testdata/cert.pem")
	require.NoError(t, err)

	b, _ := pem.Decode(pkPEM)
	assert.NotNil(t, b, "should have at least one pem block")
	assert.Equal(t, "CERTIFICATE", b.Type, "should be a certificate")

	return b.Bytes
}

// TestLoadOversizedLengthFields is a regression test for GHSA-w88p-9hcw-qvm5:
// tiny crafted keystores whose length/count fields claim huge sizes must fail
// with an error instead of allocating memory proportional to the claimed size.
func TestLoadOversizedLengthFields(t *testing.T) {
	be := func(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
	header := func(version uint32) []byte {
		h := append(be(magic), be(version)...)

		return append(h, be(1)...) // one entry
	}
	timestamp := make([]byte, 8)
	emptyAlias := []byte{0, 0}

	table := []struct {
		name  string
		input []byte
	}{
		{
			name: "private key entry with huge certificate count",
			input: concat(header(version01), be(privateKeyTag), emptyAlias, timestamp,
				be(0),          // encrypted private key length
				be(0xFFFFFFFF), // number of certificates
			),
		},
		{
			name: "private key entry with huge private key length",
			input: concat(header(version01), be(privateKeyTag), emptyAlias, timestamp,
				be(0xFFFFFFFF), // encrypted private key length
			),
		},
		{
			name: "private key entry with huge certificate length",
			input: concat(header(version01), be(privateKeyTag), emptyAlias, timestamp,
				be(0),          // encrypted private key length
				be(1),          // number of certificates
				be(0xFFFFFFFF), // certificate length
			),
		},
		{
			name: "trusted certificate entry with huge certificate length",
			input: concat(header(version01), be(trustedCertificateTag), emptyAlias, timestamp,
				be(0xFFFFFFFF), // certificate length
			),
		},
	}

	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			require.Less(t, len(tt.input), 40)

			var before, after runtime.MemStats

			runtime.GC()
			runtime.ReadMemStats(&before)

			err := New().Load(bytes.NewReader(tt.input), []byte("password"))

			runtime.ReadMemStats(&after)

			require.Error(t, err)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20),
				"decoder allocated memory proportional to an untrusted length field")
		})
	}
}

func concat(parts ...[]byte) []byte {
	var result []byte
	for _, p := range parts {
		result = append(result, p...)
	}

	return result
}
