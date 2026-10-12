/*
Copyright University of Utah. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/
package msp

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/hyperledger/fabric-lib-go/bccsp"
	libpq "github.com/hyperledger/fabric-lib-go/bccsp/pq"
	"github.com/hyperledger/fabric/common/crypto/pq"
	"github.com/pkg/errors"
)

var (
	// subjectAltPublicKeyInfo is defined by ITU-T X.509 as id-ce 72.
	oidSubjectAltPublicKeyInfo = asn1.ObjectIdentifier{2, 5, 29, 72}
)

type alternatePublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// NewAlternatePublicKeyExtension binds an alternate transaction-signing key
// into a conventionally signed X.509 enrollment certificate.
func NewAlternatePublicKeyExtension(algorithm string, publicKey []byte) (pkix.Extension, error) {
	a, ok := pq.Lookup(algorithm)
	if !ok {
		return pkix.Extension{}, errors.Errorf("unsupported alternate public key algorithm %q", algorithm)
	}
	if err := a.ValidatePublicKey(publicKey); err != nil {
		return pkix.Extension{}, err
	}
	// Pure-scheme identifiers have absent parameters and byte-aligned key bits.
	info := alternatePublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: a.OID()},
		PublicKey: asn1.BitString{Bytes: publicKey, BitLength: len(publicKey) * 8},
	}
	value, err := asn1.Marshal(info)
	if err != nil {
		return pkix.Extension{}, errors.Wrap(err, "marshal alternate public key")
	}
	return pkix.Extension{Id: oidSubjectAltPublicKeyInfo, Value: value}, nil
}

func alternatePublicKey(cert *x509.Certificate) (string, []byte, bool, error) {
	// All signing paths use the same strict certificate-extension decoder.
	return libpq.AlternatePublicKey(cert)
}

func (msp *bccspmsp) importIdentityPublicKey(cert *x509.Certificate) (bccsp.Key, error) {
	algorithm, raw, found, err := alternatePublicKey(cert)
	if err != nil {
		return nil, err
	}
	if !found {
		return msp.bccsp.KeyImport(cert, &bccsp.X509PublicKeyImportOpts{Temporary: true})
	}
	// Import the exact variant bound into the enrollment certificate.
	return msp.bccsp.KeyImport(raw, &bccsp.PQPublicKeyImportOpts{Scheme: algorithm, Temporary: true})
}
