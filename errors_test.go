// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errExample = errors.New("an example error")

func TestErrorUnwrap(t *testing.T) {
	err := fmt.Errorf("handshake failed: %w", errExample)

	require.ErrorIs(t, err, errExample)
	assert.ErrorIs(t, errors.Unwrap(err), errExample)
}

func TestErrorNetError(t *testing.T) {
	err := temporaryNetworkError{err: errExample}

	var ne net.Error
	require.ErrorAs(t, err, &ne)
	require.ErrorIs(t, err, errExample)
	assert.False(t, ne.Timeout())
	assert.True(t, ne.Temporary()) //nolint:staticcheck // Verifies deprecated net.Error.Temporary() compatibility.
	assert.Equal(t, "an example error", ne.Error())
}
