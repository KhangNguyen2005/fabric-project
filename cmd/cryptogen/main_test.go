/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/
package main

import (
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
	}
}
