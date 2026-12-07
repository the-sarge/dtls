// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package handshake

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandshakeMessageServerHelloDone(t *testing.T) {
	rawServerHelloDone := []byte{}
	parsedServerHelloDone := &MessageServerHelloDone{}

	c := &MessageServerHelloDone{}
	require.NoError(t, c.Unmarshal(rawServerHelloDone))
	assert.Equal(t, parsedServerHelloDone, c)

	raw, err := c.Marshal()
	require.NoError(t, err)
	assert.Equal(t, rawServerHelloDone, raw)
}
