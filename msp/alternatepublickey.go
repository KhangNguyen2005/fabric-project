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
	"github.com/pkg/errors"
)

var (
	// subjectAltPublicKeyInfo is defined by ITU-T X.509 as id-ce 72.
	oidSubjectAltPublicKeyInfo = asn1.ObjectIdentifier{2, 5, 29, 72}
	oidMLDSA44                 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
)

type alternatePublicKeyInfo struct {
	Algorithm struct {
		Algorithm asn1.ObjectIdentifier
	}
	PublicKey asn1.BitString
}

// NewAlternatePublicKeyExtension binds an alternate transaction-signing key
// into a conventionally signed X.509 enrollment certificate.
func NewAlternatePublicKeyExtension(algorithm string, publicKey []byte) (pkix.Extension, error) {
	var algorithmOID asn1.ObjectIdentifier
	switch algorithm {
	case bccsp.MLDSA44:
		algorithmOID = oidMLDSA44
	default:
		return pkix.Extension{}, errors.Errorf("unsupported alternate public key algorithm %q", algorithm)
	}
	info := alternatePublicKeyInfo{PublicKey: asn1.BitString{Bytes: publicKey, BitLength: len(publicKey) * 8}}
	info.Algorithm.Algorithm = algorithmOID
	value, err := asn1.Marshal(info)
	if err != nil {
		return pkix.Extension{}, errors.Wrap(err, "marshal alternate public key")
	}
	return pkix.Extension{Id: oidSubjectAltPublicKeyInfo, Value: value}, nil
}

func alternatePublicKey(cert *x509.Certificate) (string, []byte, bool, error) {
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(oidSubjectAltPublicKeyInfo) {
			continue
		}
		var info alternatePublicKeyInfo
		rest, err := asn1.Unmarshal(extension.Value, &info)
		if err != nil {
			return "", nil, true, errors.Wrap(err, "parse alternate public key extension")
		}
		if len(rest) != 0 {
			return "", nil, true, errors.New("trailing data in alternate public key extension")
		}
		if info.Algorithm.Algorithm.Equal(oidMLDSA44) {
			return bccsp.MLDSA44, info.PublicKey.Bytes, true, nil
		}
		return "", nil, true, errors.Errorf("unsupported alternate public key algorithm OID %s", info.Algorithm.Algorithm)
	}
	return "", nil, false, nil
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
		return nil, errors.Errorf("unsupported alternate public key algorithm %q", algorithm)
	}
}
