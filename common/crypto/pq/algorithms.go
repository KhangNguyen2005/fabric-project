/*
Copyright University of Utah. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package pq shares certificate algorithm definitions with BCCSP.
package pq

import (
	"crypto"
	libpq "github.com/hyperledger/fabric-lib-go/bccsp/pq"
)

// Algorithm is shared so certificate and BCCSP key formats cannot drift.
type Algorithm = libpq.Algorithm

func Algorithms() []Algorithm              { return libpq.Algorithms() }
func Lookup(name string) (Algorithm, bool) { return libpq.Lookup(name) }
func MarshalPublicKey(key crypto.PublicKey) (Algorithm, []byte, error) {
	return libpq.MarshalPublicKey(key)
}
