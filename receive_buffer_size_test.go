// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlsnet "github.com/pion/dtls/v4/internal/net"
)

func TestWithReceiveBufferSizeValidation(t *testing.T) {
	for _, size := range []int{-1, 0, dtlsnet.MaxInboundDatagramSize + 1, 1 << 20} {
		_, err := buildConfig(WithReceiveBufferSize(size))
		require.ErrorIs(t, err, dtlserrors.ErrInvalidReceiveBufferSize)
	}

	for _, size := range []int{minReceiveBufferSize, 16384, dtlsnet.MaxInboundDatagramSize} {
		config, err := buildConfig(WithReceiveBufferSize(size))
		require.NoError(t, err)
		assert.Equal(t, size, config.ReceiveBufferSize)
	}
}
