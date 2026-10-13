/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	libpq "github.com/hyperledger/fabric-lib-go/bccsp/pq"
	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	fabricmsp "github.com/hyperledger/fabric/msp"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hyperledger/fabric/common/crypto/pq"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

func TestDefaultConfigParsing(t *testing.T) {
	config := &Config{}
	err := yaml.Unmarshal([]byte(defaultConfig), &config)
	require.NoError(t, err)
}

func TestPQAlgorithmSelection(t *testing.T) {
	for _, a := range pq.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			org := OrgSpec{
				Domain:   "example.com",
				Template: NodeTemplate{Count: 1, PublicKeyAlgorithm: strings.ToLower(a.Name)},
				Users:    UsersSpec{PublicKeyAlgorithm: strings.ToLower(a.Name)},
				Admin:    AdminSpec{PublicKeyAlgorithm: strings.ToLower(a.Name)},
			}
			require.NoError(t, renderOrgSpec(&org, "peer"))
			require.Equal(t, strings.ToLower(a.Name), org.Specs[0].PublicKeyAlgorithm)
			require.Equal(t, ECDSA, org.CA.PublicKeyAlgorithm)
			org.CA.PublicKeyAlgorithm = a.Name
			require.ErrorContains(t, renderOrgSpec(&org, "peer"), "not CA keys")
		})
	}
	for _, invalid := range []string{"mldsa99", "slh-dsa-sha2-128", "falcon", "hash-ml-dsa-44"} {
		org := OrgSpec{Users: UsersSpec{PublicKeyAlgorithm: invalid}}
		require.Error(t, renderOrgSpec(&org, "peer"))
		org = OrgSpec{Admin: AdminSpec{PublicKeyAlgorithm: invalid}}
		require.Error(t, renderOrgSpec(&org, "peer"))
	}
}

// Administrators may select PQ independently of users and retain their key on extend.
func TestAdminEnrollmentAlgorithms(t *testing.T) {
	algorithms := []string{ECDSA, "MLDSA65", "SLH-DSA-SHA2-128f"}
	for _, a := range pq.Algorithms() {
		if strings.HasPrefix(a.Name, "Falcon-") {
			algorithms = append(algorithms, a.Name)
		}
	}
	for _, algorithm := range algorithms {
		for _, peerOrg := range []bool{true, false} {
			for _, nodeOUs := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/peer=%t/ous=%t", algorithm, peerOrg, nodeOUs), func(t *testing.T) {
					base := t.TempDir()
					org := OrgSpec{Domain: "example.com", EnableNodeOUs: nodeOUs, Admin: AdminSpec{PublicKeyAlgorithm: algorithm}, Template: NodeTemplate{Count: 1}}
					prefix, kind := "orderer", "ordererOrganizations"
					if peerOrg {
						prefix, kind = "peer", "peerOrganizations"
					}
					require.NoError(t, renderOrgSpec(&org, prefix))
					if peerOrg {
						generatePeerOrg(base, org)
					} else {
						generateOrdererOrg(base, org)
					}
					adminDir := filepath.Join(base, kind, org.Domain, "users", "Admin@"+org.Domain, "msp")
					certFile := filepath.Join(adminDir, "signcerts", "Admin@"+org.Domain+"-cert.pem")
					encoded, err := os.ReadFile(certFile)
					require.NoError(t, err)
					block, _ := pem.Decode(encoded)
					require.NotNil(t, block)
					cert, err := x509.ParseCertificate(block.Bytes)
					require.NoError(t, err)
					name, _, found, err := libpq.AlternatePublicKey(cert)
					require.NoError(t, err)
					require.Equal(t, algorithm != ECDSA, found)
					if found {
						require.Equal(t, algorithm, name)
					}
					require.Equal(t, x509.ECDSA, cert.PublicKeyAlgorithm)
					config, err := fabricmsp.GetLocalMspConfig(adminDir, nil, "AdminOrg")
					require.NoError(t, err)
					ks, err := sw.NewFileBasedKeyStore(nil, filepath.Join(adminDir, "keystore"), false)
					require.NoError(t, err)
					provider, err := fabricmsp.NewBccspMspWithKeyStore(fabricmsp.MSPv3_0, ks, nil)
					require.NoError(t, err)
					require.NoError(t, provider.Setup(config))
					signer, err := provider.GetDefaultSigningIdentity()
					require.NoError(t, err)
					require.NoError(t, signer.Validate())
					msg := []byte("administrative configuration update")
					sig, err := signer.Sign(msg)
					require.NoError(t, err)
					require.NoError(t, signer.GetPublicVersion().Verify(msg, sig))
					if !nodeOUs {
						copied, err := os.ReadFile(filepath.Join(base, kind, org.Domain, "msp", "admincerts", "Admin@"+org.Domain+"-cert.pem"))
						require.NoError(t, err)
						require.Equal(t, encoded, copied)
					}
					previous := *inputDir
					*inputDir = base
					defer func() { *inputDir = previous }()
					org.Admin.PublicKeyAlgorithm = "MLDSA87"
					if peerOrg {
						extendPeerOrg(org)
					} else {
						extendOrdererOrg(org)
					}
					after, err := os.ReadFile(certFile)
					require.NoError(t, err)
					require.Equal(t, encoded, after, "extend must not rotate existing admins")
				})
			}
		}
	}
}
