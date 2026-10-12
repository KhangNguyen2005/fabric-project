/*
Copyright University of Utah. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package signer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign"
	"github.com/hyperledger/fabric-lib-go/bccsp/pq"
	fabricmsp "github.com/hyperledger/fabric/msp"
	"github.com/stretchr/testify/require"
)

func TestPQSigner(t *testing.T) {
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, a := range pq.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			key, err := a.GenerateKey()
			require.NoError(t, err)
			_, pub, err := pq.MarshalPublicKey(key.Public())
			require.NoError(t, err)
			ext, err := fabricmsp.NewAlternatePublicKeyExtension(a.Name, pub)
			require.NoError(t, err)
			template := &x509.Certificate{SerialNumber: big.NewInt(1), ExtraExtensions: []pkix.Extension{ext}}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &ca.PublicKey, ca)
			require.NoError(t, err)
			dir := t.TempDir()
			conf := Config{MSPID: "PQOrg", IdentityPath: filepath.Join(dir, "cert.pem"), KeyPath: filepath.Join(dir, "key.pem")}
			require.NoError(t, os.WriteFile(conf.IdentityPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
			raw, err := key.(encoding.BinaryMarshaler).MarshalBinary()
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(conf.KeyPath, pem.EncodeToMemory(&pem.Block{Type: a.PEMType(), Bytes: raw}), 0600))
			signer, err := NewSigner(conf)
			require.NoError(t, err)
			msg := []byte("discovery request")
			sig, err := signer.Sign(msg)
			require.NoError(t, err)
			require.True(t, a.Scheme().Verify(key.Public().(sign.PublicKey), msg, sig, nil))
			require.False(t, a.Scheme().Verify(key.Public().(sign.PublicKey), []byte("changed"), sig, nil))
			// A classical key must not silently replace a PQ key bound in the certificate.
			classical, err := x509.MarshalECPrivateKey(ca)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(conf.KeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: classical}), 0600))
			_, err = NewSigner(conf)
			require.ErrorContains(t, err, "PEM label")
		})
	}
}
