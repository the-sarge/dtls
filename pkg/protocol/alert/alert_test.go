// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package alert

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
)

func TestAlert(t *testing.T) {
	for _, test := range []struct {
		Name               string
		Data               []byte
		Want               *Alert
		WantUnmarshalError error
	}{
		{
			Name: "Valid Alert",
			Data: []byte{0x02, 0x0A},
			Want: &Alert{
				Level:       Fatal,
				Description: UnexpectedMessage,
			},
		},
		{
			Name:               "Invalid alert length",
			Data:               []byte{0x00},
			Want:               &Alert{},
			WantUnmarshalError: dtlserrors.ErrBufferTooSmall,
		},
	} {
		a := &Alert{}
		require.ErrorIs(t, a.Unmarshal(test.Data), test.WantUnmarshalError)
		assert.Equal(t, test.Want, a)

		if test.WantUnmarshalError != nil {
			return
		}

		data, marshalErr := a.Marshal()
		require.NoError(t, marshalErr)
		assert.Equal(t, test.Data, data)
	}
}

func TestCertificateRequiredDescription(t *testing.T) {
	assert.Equal(t, CertificateRequired, Description(116))
	assert.Equal(t, "CertificateRequired", CertificateRequired.String())
}
