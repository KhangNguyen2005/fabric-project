/*
Copyright University of Utah. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/
package msp

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	"github.com/hyperledger/fabric/common/crypto/pq"
	"github.com/stretchr/testify/require"
)

func TestAlternatePublicKeyVariants(t *testing.T) {
	provider, err := sw.NewDefaultSecurityLevelWithKeystore(sw.NewDummyKeyStore())
	require.NoError(t, err)
	m := &bccspmsp{bccsp: provider}
	algorithms := pq.Algorithms()
	require.GreaterOrEqual(t, len(algorithms), 15)
	for i, a := range algorithms {
		t.Run(a.Name, func(t *testing.T) {
			key, err := a.GenerateKey()
			require.NoError(t, err)
			actual, raw, err := pq.MarshalPublicKey(key.Public())
			require.NoError(t, err)
			require.Equal(t, a.Name, actual.Name)
			ext, err := NewAlternatePublicKeyExtension(a.Name, raw)
			require.NoError(t, err)
			require.False(t, ext.Critical)
			var info alternatePublicKeyInfo
			_, err = asn1.Unmarshal(ext.Value, &info)
			require.NoError(t, err)
			require.Equal(t, a.OID(), info.Algorithm.Algorithm)
			if i < 15 { // Existing CIRCL certificate OIDs must remain unchanged.
				require.Equal(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17 + i}, info.Algorithm.Algorithm)
			}
			cert := &x509.Certificate{Extensions: []pkix.Extension{ext}}
			name, decoded, found, err := alternatePublicKey(cert)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, a.Name, name)
			require.Equal(t, raw, decoded)

			// Every certificate variant can now be imported by software BCCSP.
			_, err = m.importIdentityPublicKey(cert)
			require.NoError(t, err)
			if a.Name == "MLDSA44" {
				require.NoError(t, err)
				legacy := struct {
					Algorithm struct{ Algorithm asn1.ObjectIdentifier }
					PublicKey asn1.BitString
				}{PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8}}
				legacy.Algorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
				oldDER, err := asn1.Marshal(legacy)
				require.NoError(t, err)
				require.Equal(t, oldDER, ext.Value)
			}
			_, err = NewAlternatePublicKeyExtension(a.Name, raw[:len(raw)-1])
			require.Error(t, err)
		})
	}
}

func TestAlternatePublicKeyRejectsMalformedExtensions(t *testing.T) {
	a, _ := pq.Lookup("mldsa44")
	key, err := a.GenerateKey()
	require.NoError(t, err)
	_, raw, err := pq.MarshalPublicKey(key.Public())
	require.NoError(t, err)
	ext, err := NewAlternatePublicKeyExtension(a.Name, raw)
	require.NoError(t, err)
	var original alternatePublicKeyInfo
	_, err = asn1.Unmarshal(ext.Value, &original)
	require.NoError(t, err)

	cases := map[string]func(*alternatePublicKeyInfo){
		"unknown OID": func(i *alternatePublicKeyInfo) { i.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3, 4} },
		"prehash OID": func(i *alternatePublicKeyInfo) {
			i.Algorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 32}
		},
		"NULL parameters": func(i *alternatePublicKeyInfo) { i.Algorithm.Parameters = asn1.NullRawValue },
		"short key":       func(i *alternatePublicKeyInfo) { i.PublicKey = asn1.BitString{Bytes: []byte{0}, BitLength: 8} },
		"unaligned key":   func(i *alternatePublicKeyInfo) { i.PublicKey = asn1.BitString{Bytes: []byte{0}, BitLength: 7} },
	}
	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			info := original
			modify(&info)
			bad := ext
			bad.Value, err = asn1.Marshal(info)
			require.NoError(t, err)
			_, _, found, err := alternatePublicKey(&x509.Certificate{Extensions: []pkix.Extension{bad}})
			require.True(t, found)
			require.Error(t, err)
		})
	}
	// Extra sequence fields must not be silently ignored by encoding/asn1.
	extra, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
		Extra     int
	}{original.Algorithm, original.PublicKey, 1})
	require.NoError(t, err)
	for _, value := range [][]byte{{0}, append(append([]byte(nil), ext.Value...), 0), extra} {
		bad := ext
		bad.Value = value
		_, _, found, err := alternatePublicKey(&x509.Certificate{Extensions: []pkix.Extension{bad}})
		require.True(t, found)
		require.Error(t, err)
	}
	_, _, found, err := alternatePublicKey(&x509.Certificate{Extensions: []pkix.Extension{ext, ext}})
	require.True(t, found)
	require.ErrorContains(t, err, "duplicate")
	_, _, found, err = alternatePublicKey(&x509.Certificate{})
	require.False(t, found)
	require.NoError(t, err)
	_, err = NewAlternatePublicKeyExtension("falcon", raw)
	require.Error(t, err)
}
