/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/
package msp_test

import (
	"encoding"
	mspproto "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"testing"

	"crypto/tls"
	"crypto/x509"
	"encoding/pem"

	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	"github.com/hyperledger/fabric/common/crypto/pq"
	"github.com/hyperledger/fabric/internal/cryptogen/ca"
	"github.com/hyperledger/fabric/internal/cryptogen/msp"
	fabricmsp "github.com/hyperledger/fabric/msp"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

const (
	testCAOrg              = "example.com"
	testCAName             = "ca" + "." + testCAOrg
	testName               = "peer0"
	testCountry            = "US"
	testProvince           = "California"
	testLocality           = "San Francisco"
	testOrganizationalUnit = "Hyperledger Fabric"
	testStreetAddress      = "testStreetAddress"
	testPostalCode         = "123456"
	ECDSA                  = "ecdsa"
	ED25519                = "ed25519"
	MLDSA44                = "mldsa44"
)

var testDir = filepath.Join(os.TempDir(), "msp-test")

func testGenerateLocalMSP(t *testing.T, nodeOUs bool) {
	cleanup(testDir)

	err := msp.GenerateLocalMSP(testDir, testName, nil, &ca.CA{}, &ca.CA{}, msp.PEER, nodeOUs, ECDSA)
	require.Error(t, err, "Empty CA should have failed")

	caDir := filepath.Join(testDir, "ca")
	tlsCADir := filepath.Join(testDir, "tlsca")
	mspDir := filepath.Join(testDir, "msp")
	tlsDir := filepath.Join(testDir, "tls")

	// generate signing CA
	signCA, err := ca.NewCA(caDir, testCAOrg, testCAName, testCountry, testProvince, testLocality, testOrganizationalUnit, testStreetAddress, testPostalCode, ECDSA)
	require.NoError(t, err, "Error generating CA")
	// generate TLS CA
	tlsCA, err := ca.NewCA(tlsCADir, testCAOrg, testCAName, testCountry, testProvince, testLocality, testOrganizationalUnit, testStreetAddress, testPostalCode, ECDSA)
	require.NoError(t, err, "Error generating CA")

	require.NotEmpty(t, signCA.SignCert.Subject.Country, "country cannot be empty.")
	require.Equal(t, testCountry, signCA.SignCert.Subject.Country[0], "Failed to match country")
	require.NotEmpty(t, signCA.SignCert.Subject.Province, "province cannot be empty.")
	require.Equal(t, testProvince, signCA.SignCert.Subject.Province[0], "Failed to match province")
	require.NotEmpty(t, signCA.SignCert.Subject.Locality, "locality cannot be empty.")
	require.Equal(t, testLocality, signCA.SignCert.Subject.Locality[0], "Failed to match locality")
	require.NotEmpty(t, signCA.SignCert.Subject.OrganizationalUnit, "organizationalUnit cannot be empty.")
	require.Equal(t, testOrganizationalUnit, signCA.SignCert.Subject.OrganizationalUnit[0], "Failed to match organizationalUnit")
	require.NotEmpty(t, signCA.SignCert.Subject.StreetAddress, "streetAddress cannot be empty.")
	require.Equal(t, testStreetAddress, signCA.SignCert.Subject.StreetAddress[0], "Failed to match streetAddress")
	require.NotEmpty(t, signCA.SignCert.Subject.PostalCode, "postalCode cannot be empty.")
	require.Equal(t, testPostalCode, signCA.SignCert.Subject.PostalCode[0], "Failed to match postalCode")

	// generate local MSP for nodeType=PEER
	err = msp.GenerateLocalMSP(testDir, testName, nil, signCA, tlsCA, msp.PEER, nodeOUs, ECDSA)
	require.NoError(t, err, "Failed to generate local MSP")

	// check to see that the right files were generated/saved
	mspFiles := []string{
		filepath.Join(mspDir, "cacerts", testCAName+"-cert.pem"),
		filepath.Join(mspDir, "tlscacerts", testCAName+"-cert.pem"),
		filepath.Join(mspDir, "keystore"),
		filepath.Join(mspDir, "signcerts", testName+"-cert.pem"),
	}
	if nodeOUs {
		mspFiles = append(mspFiles, filepath.Join(mspDir, "config.yaml"))
	} else {
		mspFiles = append(mspFiles, filepath.Join(mspDir, "admincerts", testName+"-cert.pem"))
	}

	tlsFiles := []string{
		filepath.Join(tlsDir, "ca.crt"),
		filepath.Join(tlsDir, "server.key"),
		filepath.Join(tlsDir, "server.crt"),
	}

	for _, file := range mspFiles {
		require.Equal(t, true, checkForFile(file),
			"Expected to find file "+file)
	}
	for _, file := range tlsFiles {
		require.Equal(t, true, checkForFile(file),
			"Expected to find file "+file)
	}

	// generate local MSP for nodeType=CLIENT
	err = msp.GenerateLocalMSP(testDir, testName, nil, signCA, tlsCA, msp.CLIENT, nodeOUs, ECDSA)
	require.NoError(t, err, "Failed to generate local MSP")
	// check all
	for _, file := range mspFiles {
		require.Equal(t, true, checkForFile(file),
			"Expected to find file "+file)
	}

	for _, file := range tlsFiles {
		require.Equal(t, true, checkForFile(file),
			"Expected to find file "+file)
	}

	tlsCA.Name = "test/fail"
	err = msp.GenerateLocalMSP(testDir, testName, nil, signCA, tlsCA, msp.CLIENT, nodeOUs, ECDSA)
	require.Error(t, err, "Should have failed with CA name 'test/fail'")
	signCA.Name = "test/fail"
	err = msp.GenerateLocalMSP(testDir, testName, nil, signCA, tlsCA, msp.ORDERER, nodeOUs, ECDSA)
	require.Error(t, err, "Should have failed with CA name 'test/fail'")
	t.Log(err)
	cleanup(testDir)
}

func TestGenerateLocalMSPWithNodeOU(t *testing.T) {
	testGenerateLocalMSP(t, true)
}

func TestGenerateLocalMSPWithoutNodeOU(t *testing.T) {
	testGenerateLocalMSP(t, false)
}

func TestGenerateAndUseMLDSA44LocalMSP(t *testing.T) {
	baseDir := t.TempDir()
	signCA, err := ca.NewCA(filepath.Join(baseDir, "ca"), testCAOrg, testCAName, testCountry, testProvince, testLocality, testOrganizationalUnit, testStreetAddress, testPostalCode, ECDSA)
	require.NoError(t, err)
	tlsCA, err := ca.NewCA(filepath.Join(baseDir, "tlsca"), testCAOrg, "tls"+testCAName, testCountry, testProvince, testLocality, testOrganizationalUnit, testStreetAddress, testPostalCode, ECDSA)
	require.NoError(t, err)

	err = msp.GenerateLocalMSP(baseDir, testName, nil, signCA, tlsCA, msp.PEER, true, MLDSA44)
	require.NoError(t, err)

	config, err := fabricmsp.GetLocalMspConfig(filepath.Join(baseDir, "msp"), nil, "MLDSAOrg")
	require.NoError(t, err)
	keyStore, err := sw.NewFileBasedKeyStore(nil, filepath.Join(baseDir, "msp", "keystore"), false)
	require.NoError(t, err)
	provider, err := fabricmsp.NewBccspMspWithKeyStore(fabricmsp.MSPv3_0, keyStore, nil)
	require.NoError(t, err)
	require.NoError(t, provider.Setup(config))
	identity, err := provider.GetDefaultSigningIdentity()
	require.NoError(t, err)
	message := []byte("Fabric endorsement payload")
	signature, err := identity.Sign(message)
	require.NoError(t, err)
	require.NoError(t, identity.GetPublicVersion().Verify(message, signature))
	require.NoError(t, identity.Validate())

	tlsPEM, err := os.ReadFile(filepath.Join(baseDir, "tls", "server.crt"))
	require.NoError(t, err)
	tlsBlock, _ := pem.Decode(tlsPEM)
	tlsCert, err := x509.ParseCertificate(tlsBlock.Bytes)
	require.NoError(t, err)
	require.Equal(t, x509.ECDSA, tlsCert.PublicKeyAlgorithm)
}

func testGenerateVerifyingMSP(t *testing.T, nodeOUs bool) {
	caDir := filepath.Join(testDir, "ca")
	tlsCADir := filepath.Join(testDir, "tlsca")
	mspDir := filepath.Join(testDir, "msp")
	// generate signing CA
	signCA, err := ca.NewCA(caDir, testCAOrg, testCAName, testCountry, testProvince, testLocality, testOrganizationalUnit, testStreetAddress, testPostalCode, ECDSA)
	require.NoError(t, err, "Error generating CA")
	// generate TLS CA
	tlsCA, err := ca.NewCA(tlsCADir, testCAOrg, testCAName, testCountry, testProvince, testLocality, testOrganizationalUnit, testStreetAddress, testPostalCode, ECDSA)
	require.NoError(t, err, "Error generating CA")

	err = msp.GenerateVerifyingMSP(mspDir, signCA, tlsCA, nodeOUs, ECDSA)
	require.NoError(t, err, "Failed to generate verifying MSP")

	// check to see that the right files were generated/saved
	files := []string{
		filepath.Join(mspDir, "cacerts", testCAName+"-cert.pem"),
		filepath.Join(mspDir, "tlscacerts", testCAName+"-cert.pem"),
	}

	if nodeOUs {
		files = append(files, filepath.Join(mspDir, "config.yaml"))
	} else {
		files = append(files, filepath.Join(mspDir, "admincerts", testCAName+"-cert.pem"))
	}

	for _, file := range files {
		require.Equal(t, true, checkForFile(file),
			"Expected to find file "+file)
	}

	tlsCA.Name = "test/fail"
	err = msp.GenerateVerifyingMSP(mspDir, signCA, tlsCA, nodeOUs, ECDSA)
	require.Error(t, err, "Should have failed with CA name 'test/fail'")
	signCA.Name = "test/fail"
	err = msp.GenerateVerifyingMSP(mspDir, signCA, tlsCA, nodeOUs, ECDSA)
	require.Error(t, err, "Should have failed with CA name 'test/fail'")
	t.Log(err)
	cleanup(testDir)
}

func TestGenerateVerifyingMSPWithNodeOU(t *testing.T) {
	testGenerateVerifyingMSP(t, true)
}

func TestGenerateVerifyingMSPWithoutNodeOU(t *testing.T) {
	testGenerateVerifyingMSP(t, true)
}

func TestExportConfig(t *testing.T) {
	path := filepath.Join(testDir, "export-test")
	configFile := filepath.Join(path, "config.yaml")
	caFile := "ca.pem"
	t.Log(path)
	err := os.MkdirAll(path, 0o755)
	if err != nil {
		t.Fatalf("failed to create test directory: [%s]", err)
	}

	err = msp.ExportConfig(path, caFile, true)
	require.NoError(t, err)

	configBytes, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("failed to read config file: [%s]", err)
	}

	config := &fabricmsp.Configuration{}
	err = yaml.Unmarshal(configBytes, config)
	if err != nil {
		t.Fatalf("failed to unmarshal config: [%s]", err)
	}
	require.True(t, config.NodeOUs.Enable)
	require.Equal(t, caFile, config.NodeOUs.ClientOUIdentifier.Certificate)
	require.Equal(t, msp.CLIENTOU, config.NodeOUs.ClientOUIdentifier.OrganizationalUnitIdentifier)
	require.Equal(t, caFile, config.NodeOUs.PeerOUIdentifier.Certificate)
	require.Equal(t, msp.PEEROU, config.NodeOUs.PeerOUIdentifier.OrganizationalUnitIdentifier)
	require.Equal(t, caFile, config.NodeOUs.AdminOUIdentifier.Certificate)
	require.Equal(t, msp.ADMINOU, config.NodeOUs.AdminOUIdentifier.OrganizationalUnitIdentifier)
	require.Equal(t, caFile, config.NodeOUs.OrdererOUIdentifier.Certificate)
	require.Equal(t, msp.ORDEREROU, config.NodeOUs.OrdererOUIdentifier.OrganizationalUnitIdentifier)
}

func cleanup(dir string) {
	os.RemoveAll(dir)
}

func checkForFile(file string) bool {
	if _, err := os.Stat(file); os.IsNotExist(err) {
		return false
	}
	return true
}

func TestPQEnrollmentKeepsTLSClassical(t *testing.T) {
	issuer, err := ca.NewCA(t.TempDir(), "Example", "ca", "", "", "", "", "", "", ECDSA)
	require.NoError(t, err)
	for _, a := range pq.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, msp.GenerateLocalMSP(dir, "peer", nil, issuer, issuer, msp.PEER, true, a.Name))
			pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls", "server.crt"), filepath.Join(dir, "tls", "server.key"))
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(pair.Certificate[0])
			require.NoError(t, err)
			require.Equal(t, x509.ECDSA, cert.PublicKeyAlgorithm)
			require.NoError(t, cert.CheckSignatureFrom(issuer.SignCert))
			for _, ext := range cert.Extensions {
				require.NotEqual(t, "2.5.29.72", ext.Id.String())
			}
		})
	}
}

// Exercise persisted keys, public-only verification, and embedded key validation.
func TestPQMSPSigningAfterReload(t *testing.T) {
	for _, a := range pq.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			base := t.TempDir()
			signCA, err := ca.NewCA(filepath.Join(base, "ca"), testCAOrg, testCAName, testCountry, testProvince, testLocality, testOrganizationalUnit, testStreetAddress, testPostalCode, ECDSA)
			require.NoError(t, err)
			require.NoError(t, msp.GenerateLocalMSP(base, testName, nil, signCA, signCA, msp.PEER, true, a.Name))
			config, err := fabricmsp.GetLocalMspConfig(filepath.Join(base, "msp"), nil, "PQOrg")
			require.NoError(t, err)
			ks, err := sw.NewFileBasedKeyStore(nil, filepath.Join(base, "msp", "keystore"), false)
			require.NoError(t, err)
			local, err := fabricmsp.NewBccspMspWithKeyStore(fabricmsp.MSPv3_0, ks, nil)
			require.NoError(t, err)
			require.NoError(t, local.Setup(config))
			identity, err := local.GetDefaultSigningIdentity()
			require.NoError(t, err)
			msg := []byte("PQ endorsement message")
			sig, err := identity.Sign(msg)
			require.NoError(t, err)
			serialized, err := identity.Serialize()
			require.NoError(t, err)
			var inner mspproto.FabricMSPConfig
			require.NoError(t, proto.Unmarshal(config.Config, &inner))
			inner.SigningIdentity = nil
			verifierConfig := proto.Clone(config).(*mspproto.MSPConfig)
			verifierConfig.Config, err = proto.Marshal(&inner)
			require.NoError(t, err)
			verifier, err := fabricmsp.NewBccspMspWithKeyStore(fabricmsp.MSPv3_0, sw.NewDummyKeyStore(), nil)
			require.NoError(t, err)
			require.NoError(t, verifier.Setup(verifierConfig))
			public, err := verifier.DeserializeIdentity(serialized)
			require.NoError(t, err)
			require.NoError(t, public.Validate())
			require.NoError(t, public.Verify(msg, sig))
			require.Error(t, public.Verify([]byte("tampered"), sig))
			// A dummy keystore forces the KeyMaterial fallback during MSP setup.
			require.NoError(t, proto.Unmarshal(config.Config, &inner))
			files, err := os.ReadDir(filepath.Join(base, "msp", "keystore"))
			require.NoError(t, err)
			require.Len(t, files, 1)
			material, err := os.ReadFile(filepath.Join(base, "msp", "keystore", files[0].Name()))
			require.NoError(t, err)
			inner.SigningIdentity.PrivateSigner = &mspproto.KeyInfo{KeyMaterial: material}
			setupEmbedded := func() (fabricmsp.MSP, error) {
				embedded := proto.Clone(config).(*mspproto.MSPConfig)
				embedded.Config, err = proto.Marshal(&inner)
				require.NoError(t, err)
				provider, err := fabricmsp.NewBccspMspWithKeyStore(fabricmsp.MSPv3_0, sw.NewDummyKeyStore(), nil)
				require.NoError(t, err)
				return provider, provider.Setup(embedded)
			}
			embedded, err := setupEmbedded()
			require.NoError(t, err)
			embeddedSigner, err := embedded.GetDefaultSigningIdentity()
			require.NoError(t, err)
			sig, err = embeddedSigner.Sign(msg)
			require.NoError(t, err)
			require.NoError(t, public.Verify(msg, sig))
			wrong, err := a.GenerateKey()
			require.NoError(t, err)
			raw, err := wrong.(encoding.BinaryMarshaler).MarshalBinary()
			require.NoError(t, err)
			inner.SigningIdentity.PrivateSigner.KeyMaterial = pem.EncodeToMemory(&pem.Block{Type: a.PEMType(), Bytes: raw})
			_, err = setupEmbedded()
			require.ErrorContains(t, err, "does not match enrollment certificate")
			block, _ := pem.Decode(material)
			block.Type = "WRONG PRIVATE KEY"
			inner.SigningIdentity.PrivateSigner.KeyMaterial = pem.EncodeToMemory(block)
			_, err = setupEmbedded()
			require.ErrorContains(t, err, "PEM label does not match")
		})
	}
}
