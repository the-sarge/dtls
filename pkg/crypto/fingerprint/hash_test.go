// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package fingerprint

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
)

func TestHashFromString(t *testing.T) {
	t.Run("InvalidHashAlgorithm", func(t *testing.T) {
		_, err := HashFromString("invalid-hash-algorithm")
		assert.ErrorIs(t, err, dtlserrors.ErrFingerprintInvalidHashAlgorithm)
	})
	t.Run("ValidHashAlgorithm", func(t *testing.T) {
		h, err := HashFromString("sha-512")
		require.NoError(t, err)
		assert.Equal(t, crypto.SHA512, h)
	})
	t.Run("ValidCaseInsensitiveHashAlgorithm", func(t *testing.T) {
		h, err := HashFromString("SHA-512")
		require.NoError(t, err)
		assert.Equal(t, crypto.SHA512, h)
	})
}

func TestStringFromHash_Roundtrip(t *testing.T) {
	for _, h := range nameToHash() {
		s, err := StringFromHash(h)
		require.NoError(t, err)

		h2, err := HashFromString(s)
		require.NoError(t, err)
		assert.Equal(t, h, h2)
	}
}
