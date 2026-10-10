/*
Copyright University of Utah. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/
package msp

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/hyperledger/fabric-lib-go/bccsp"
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
	var value []byte
	found := false
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(oidSubjectAltPublicKeyInfo) {
			continue
		}
		// Never select one of several conflicting keys or fall back to ECDSA.
		if found {
			return "", nil, true, errors.New("duplicate alternate public key extension")
		}
		value, found = extension.Value, true
	}
	if !found {
		return "", nil, false, nil
	}
	var info alternatePublicKeyInfo
	rest, err := asn1.Unmarshal(value, &info)
	if err != nil {
		return "", nil, true, errors.Wrap(err, "parse alternate public key extension")
	}
	if len(rest) != 0 {
		return "", nil, true, errors.New("trailing data in alternate public key extension")
	}
	if len(info.Algorithm.Parameters.FullBytes) != 0 {
		return "", nil, true, errors.New("alternate public key algorithm parameters must be absent")
	}
	if info.PublicKey.BitLength != len(info.PublicKey.Bytes)*8 {
		return "", nil, true, errors.New("alternate public key must be byte-aligned")
	}
	// Go's ASN.1 decoder can ignore extra sequence fields; require exact DER.
	canonical, err := asn1.Marshal(info)
	if err != nil || !bytes.Equal(canonical, value) {
		return "", nil, true, errors.New("non-canonical alternate public key extension")
	}
	for _, a := range pq.Algorithms() {
		if info.Algorithm.Algorithm.Equal(a.OID()) {
			if err := a.ValidatePublicKey(info.PublicKey.Bytes); err != nil {
				return "", nil, true, err
			}
			return a.Name, info.PublicKey.Bytes, true, nil
		}
	}
	return "", nil, true, errors.Errorf("unsupported alternate public key algorithm OID %s", info.Algorithm.Algorithm)
}

func (msp *bccspmsp) importIdentityPublicKey(cert *x509.Certificate) (bccsp.Key, error) {
	algorithm, raw, found, err := alternatePublicKey(cert)
	if err != nil {
		return nil, err
	}
	if !found {
		return msp.bccsp.KeyImport(cert, &bccsp.X509PublicKeyImportOpts{Temporary: true})
	}
	switch algorithm {
	case bccsp.MLDSA44:
		return msp.bccsp.KeyImport(raw, &bccsp.MLDSA44PublicKeyImportOpts{Temporary: true})
	default:
		// Certificate support does not imply that BCCSP can use this key yet.
		return nil, errors.Errorf("alternate public key algorithm %q is recognized but not supported by this BCCSP provider", algorithm)
	}
}
