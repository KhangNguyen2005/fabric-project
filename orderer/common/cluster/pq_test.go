/*
Copyright University of Utah. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cluster_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/hyperledger/fabric-lib-go/bccsp/pq"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	fabricmsp "github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/orderer/common/cluster"
	"github.com/hyperledger/fabric/orderer/common/cluster/mocks"
	"github.com/stretchr/testify/require"
)

type pqAuthSigner struct{ crypto.Signer }

func (s pqAuthSigner) Sign(msg []byte) ([]byte, error) {
	return s.Signer.Sign(rand.Reader, msg, crypto.Hash(0))
}

type capturePQAuth struct {
	orderer.ClusterNodeService_StepClient
	ctx     context.Context
	request *orderer.ClusterNodeServiceStepRequest
}

func (s *capturePQAuth) Context() context.Context { return s.ctx }

func (s *capturePQAuth) Send(req *orderer.ClusterNodeServiceStepRequest) error {
	s.request = req
	return nil
}

func TestPQClusterAuthentication(t *testing.T) {
	ctx := pqTLSContext(t)
	classical, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	certificate := func(exts []pkix.Extension, public crypto.PublicKey) []byte {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), ExtraExtensions: exts}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, classical)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	destination := certificate(nil, &classical.PublicKey)
	// Existing classical authentication still hashes only ECDSA messages.
	msg := []byte("classical authentication")
	signature, err := classical.Sign(rand.Reader, cluster.SHA256Digest(msg), crypto.SHA256)
	require.NoError(t, err)
	require.NoError(t, cluster.VerifySignature(destination, msg, signature))
	require.Error(t, cluster.VerifySignature(destination, []byte("changed"), signature))
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, cluster.VerifySignature(certificate(nil, edPublic), msg, ed25519.Sign(edPrivate, msg)))

	for _, a := range pq.Algorithms() {
		t.Run(a.Name, func(t *testing.T) {
			key, err := a.GenerateKey()
			require.NoError(t, err)
			_, raw, err := pq.MarshalPublicKey(key.Public())
			require.NoError(t, err)
			ext, err := fabricmsp.NewAlternatePublicKeyExtension(a.Name, raw)
			require.NoError(t, err)
			source := certificate([]pkix.Extension{ext}, &classical.PublicKey)
			captured := &capturePQAuth{ctx: ctx}
			client := &cluster.NodeClientStream{StepClient: captured, SourceNodeID: 1, DestinationNodeID: 2, Channel: "pqchannel", Signer: pqAuthSigner{key}}
			require.NoError(t, client.Auth())
			svc := &cluster.ClusterService{Logger: flogging.MustGetLogger("pq-auth-test"), MembershipByChannel: make(map[string]*cluster.ChannelMembersConfig), NodeIdentity: destination}
			svc.ConfigureNodeCerts("pqchannel", []*common.Consenter{{Id: 1, Identity: source}, {Id: 2, Identity: destination}})
			serverStream := &mocks.ClusterStepStream{}
			serverStream.On("Context").Return(ctx)
			_, err = svc.VerifyAuthRequest(serverStream, captured.request)
			require.NoError(t, err)
			auth := captured.request.GetNodeAuthrequest()
			auth.Signature[0] ^= 1
			_, err = svc.VerifyAuthRequest(serverStream, captured.request)
			require.ErrorContains(t, err, "signature mismatch")
			// Renewal changes the classical placeholder, but retains the operational PQ key.
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			renewed := certificate([]pkix.Extension{ext}, &other.PublicKey)
			equal, err := cluster.CompareCertPublicKeys(source, renewed)
			require.NoError(t, err)
			require.True(t, equal)
			equal, err = cluster.CompareCertPublicKeys(source, destination)
			require.NoError(t, err)
			require.False(t, equal)

			differentRaw := append([]byte(nil), raw...)
			differentRaw[len(differentRaw)-1] ^= 1
			differentExt, err := fabricmsp.NewAlternatePublicKeyExtension(a.Name, differentRaw)
			require.NoError(t, err)
			equal, err = cluster.CompareCertPublicKeys(source, certificate([]pkix.Extension{differentExt}, &classical.PublicKey))
			require.NoError(t, err)
			require.False(t, equal)
			changed := ext
			changed.Value = []byte{0}
			malformed := certificate([]pkix.Extension{changed}, &classical.PublicKey)
			require.Error(t, cluster.VerifySignature(malformed, []byte("msg"), []byte("sig")))
			_, err = cluster.CompareCertPublicKeys(source, malformed)
			require.Error(t, err)
		})
	}
}

// TLS exporters work over an in-memory connection; no listening socket is needed.
func pqTLSContext(t *testing.T) context.Context {
	pair, err := ca.NewServerCertKeyPair("localhost")
	require.NoError(t, err)
	certificate, err := tls.X509KeyPair(pair.Cert, pair.Key)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(ca.CertBytes()))
	left, right := net.Pipe()
	t.Cleanup(func() { left.Close(); right.Close() })
	require.NoError(t, left.SetDeadline(time.Now().Add(10*time.Second)))
	require.NoError(t, right.SetDeadline(time.Now().Add(10*time.Second)))
	server := tls.Server(left, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13})
	client := tls.Client(right, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	require.NoError(t, client.Handshake())
	require.NoError(t, <-done)
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: client.ConnectionState()}})
}
