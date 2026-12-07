// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.25

// Synctest already detects goroutine leaks and deadlocks natively, so test.TimeOut/test.CheckRoutines are intentionally omitted here.

package dtls

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dtlsstate "github.com/pion/dtls/v4/internal/state"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/extension"
	"github.com/pion/dtls/v4/pkg/protocol/recordlayer"
)

// Assert that a DTLS Server only responds with RenegotiationInfo if a ClientHello contained that
// extension according to RFC5746 section 3.6, RFC5246 section 7.4.1.4 and RFC5746 section 4.2.

func TestApplicationDataQueueLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		ca, cb := packetPipe()
		defer func() {
			assert.NoError(t, ca.Close())
		}()
		defer func() {
			assert.NoError(t, cb.Close())
		}()

		done := make(chan struct{})
		go func() {
			serverCert, err := selfsign.GenerateSelfSigned()
			assert.NoError(t, err)

			dconn, err := Server(cb, cb.RemoteAddr(), WithCertificates(serverCert))
			assert.NoError(t, err)

			go func() {
				for range 5 {
					select {
					case <-done:
						return
					case <-time.After(1 * time.Second):
					}
					dconn.lock.RLock()
					qlen := len(dconn.encryptedPackets)
					dconn.lock.RUnlock()
					assert.GreaterOrEqual(t, maxAppDataPacketQueueSize, qlen, "too many encrypted packets enqueued")
				}
			}()
			assert.Error(t, dconn.HandshakeContext(ctx))
			close(done)
		}()
		extensions := []extension.Value{}

		time.Sleep(50 * time.Millisecond)

		require.NoError(t, sendClientHello([]byte{}, ca, 0, extensions))

		time.Sleep(50 * time.Millisecond)

		for i := range 1000 {
			// Send an application data packet
			packet, err := marshalTestRecord(recordlayer.RecordConfig{
				Version:        protocol.Version1_2,
				SequenceNumber: uint64(3),
				Epoch:          1, // use an epoch greater than 0
			}, &protocol.ApplicationData{
				Data: []byte{1, 2, 3, 4},
			})
			require.NoError(t, err)
			_, err = ca.Write(packet)
			require.NoError(t, err)
			if i%100 == 0 {
				time.Sleep(10 * time.Millisecond)
			}
		}
		time.Sleep(1 * time.Second)
		require.NoError(t, ca.Close())
		<-done
		synctest.Wait()
	})
}

type finishedACKTestConn struct {
	net.PacketConn
	server   *Conn
	sequence uint64
	acks     atomic.Int32
}

func (c *finishedACKTestConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	if len(data) != 0 && protocol.IsDTLS13Ciphertext(protocol.ContentType(data[0])) && data[0]&3 == 3 {
		record, err := recordlayer.ParseRecord(data, 0)
		if err != nil {
			return 0, err
		}
		generation, err := c.server.writeTrafficGeneration(3)
		if err != nil {
			return 0, err
		}
		protection := testRecordProtection13{TrafficProtection: generation.Protection, capabilities: dtlsstate.CommonState(c.server.state).CipherSuite.Capabilities()}
		header := recordlayer.CiphertextConfig{EpochLow: 3, SequenceNumber: uint16(record.SequenceNumber() & 0xffff), TwoByteSequence: record.SequenceBytes() == 2, LengthPresent: record.LengthPresent()}
		opened, err := protection.OpenRecord(header, c.sequence, record.Payload())
		c.sequence++
		if err != nil {
			return 0, err
		}
		if opened.RealType == protocol.ContentTypeACK && c.acks.Add(1) == 1 {
			return len(data), nil
		}
	}

	return c.PacketConn.WriteTo(data, addr)
}

func TestClientHandshakeCompletesBeforeFinishedACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certificate, err := selfsign.GenerateSelfSigned()
		require.NoError(t, err)
		clientTransport, serverTransport := packetPipe()
		filtered := &finishedACKTestConn{PacketConn: serverTransport}
		client, err := Client(clientTransport, clientTransport.RemoteAddr(),
			WithInsecureSkipVerify(true), WithMinVersion(protocol.Version1_3), WithFlightInterval(time.Second))
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })
		server, err := Server(filtered, serverTransport.RemoteAddr(), WithCertificates(certificate),
			WithMinVersion(protocol.Version1_3), WithFlightInterval(time.Second))
		require.NoError(t, err)
		t.Cleanup(func() { _ = server.Close() })
		filtered.server = server

		// Finish the handshake and key update before Finished can be retransmitted.
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second/2)
		defer cancel()
		done := make(chan error, 2)
		go func() { done <- client.HandshakeContext(ctx) }()
		go func() { done <- server.HandshakeContext(ctx) }()
		require.NoError(t, <-done)
		require.NoError(t, <-done)
		require.NoError(t, client.UpdateKeys(ctx, KeyUpdateOptions{}))
		_, err = client.Write([]byte("application data"))
		require.NoError(t, err)
		buffer := make([]byte, 64)
		n, err := server.Read(buffer)
		require.NoError(t, err)
		require.Equal(t, "application data", string(buffer[:n]))
		require.Less(t, time.Since(started), time.Second)
		cancel() // Completion must leave retransmissions independent of this context.

		acks := filtered.acks.Load()
		time.Sleep(time.Second)
		synctest.Wait()
		require.Greater(t, filtered.acks.Load(), acks, "Finished must still be retransmitted")
		state, ok := client.ConnectionState()
		require.True(t, ok)
		require.Equal(t, uint64(4), state.KeyUsage.WriteEpoch, "Finished retransmission must preserve updated keys")
		acks = filtered.acks.Load()
		time.Sleep(4 * time.Second)
		synctest.Wait()
		require.Equal(t, acks, filtered.acks.Load(), "ACK must stop final-flight retransmission")
	})
}

type heldDTLS12Record struct {
	data []byte
	addr net.Addr
}

type delayedDTLS12FinishedConn struct {
	net.PacketConn

	mu           sync.Mutex
	held         []heldDTLS12Record
	released     bool
	discarded    bool
	finishedHeld chan struct{}
	heldOnce     sync.Once
}

func newDelayedDTLS12FinishedConn(conn net.PacketConn) *delayedDTLS12FinishedConn {
	return &delayedDTLS12FinishedConn{
		PacketConn:   conn,
		finishedHeld: make(chan struct{}),
	}
}

func (c *delayedDTLS12FinishedConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	passthrough := c.released || c.discarded
	c.mu.Unlock()
	if passthrough {
		return c.PacketConn.WriteTo(data, addr)
	}

	records, err := recordlayer.UnpackDatagram(data, recordlayer.UnpackDatagramConfig{
		TargetVersion: protocol.Version1_2,
	})
	if err != nil {
		return 0, err
	}

	var forward []byte
	var held [][]byte
	for _, rec := range records {
		parsed, parseErr := recordlayer.ParseRecord(rec, 0)
		if parseErr != nil {
			return 0, parseErr
		}
		if parsed.Epoch() == 1 && parsed.ContentType() == protocol.ContentTypeHandshake {
			held = append(held, bytes.Clone(rec))
		} else {
			forward = append(forward, rec...)
		}
	}
	if len(held) == 0 {
		return c.PacketConn.WriteTo(data, addr)
	}

	// Preserve original non-Finished record bytes (such as a coalesced
	// ChangeCipherSpec) and deliver them before signaling that Finished is held.
	if len(forward) != 0 {
		if _, err = c.PacketConn.WriteTo(forward, addr); err != nil {
			return 0, err
		}
	}

	c.mu.Lock()
	if c.discarded {
		c.mu.Unlock()

		return len(data), nil
	}
	if c.released {
		c.mu.Unlock()
		for _, rec := range held {
			if _, err = c.PacketConn.WriteTo(rec, addr); err != nil {
				return 0, err
			}
		}

		return len(data), nil
	}
	for _, rec := range held {
		c.held = append(c.held, heldDTLS12Record{data: rec, addr: addr})
	}
	c.mu.Unlock()
	c.heldOnce.Do(func() { close(c.finishedHeld) })

	return len(data), nil
}

func (c *delayedDTLS12FinishedConn) releaseFinished() error {
	c.mu.Lock()
	if c.discarded {
		c.mu.Unlock()

		return nil
	}
	c.released = true
	held := c.held
	c.held = nil
	c.mu.Unlock()

	for _, rec := range held {
		if _, err := c.PacketConn.WriteTo(rec.data, rec.addr); err != nil {
			return err
		}
	}

	return nil
}

func (c *delayedDTLS12FinishedConn) discardHeld() {
	c.mu.Lock()
	c.discarded = true
	c.held = nil
	c.mu.Unlock()
}

func TestDTLS12EarlyReadOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var wg sync.WaitGroup
		defer wg.Wait()

		certificate, err := selfsign.GenerateSelfSigned()
		require.NoError(t, err)

		clientTransport, serverTransport := packetPipe()
		defer func() {
			_ = clientTransport.Close()
			_ = serverTransport.Close()
		}()

		filtered := newDelayedDTLS12FinishedConn(serverTransport)
		defer filtered.discardHeld()

		client, err := Client(
			clientTransport,
			clientTransport.RemoteAddr(),
			WithInsecureSkipVerify(true),
			WithMinVersion(protocol.Version1_2),
			WithMaxVersion(protocol.Version1_2),
		)
		require.NoError(t, err)
		defer func() { _ = client.Close() }()

		server, err := Server(
			filtered,
			serverTransport.RemoteAddr(),
			WithCertificates(certificate),
			WithMinVersion(protocol.Version1_2),
			WithMaxVersion(protocol.Version1_2),
		)
		require.NoError(t, err)
		defer func() { _ = server.Close() }()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.NoError(t, client.SetDeadline(deadline))
		require.NoError(t, server.SetDeadline(deadline))

		clientDone := make(chan error, 1)
		serverDone := make(chan error, 1)
		wg.Add(2)
		go func() {
			defer wg.Done()
			clientDone <- client.HandshakeContext(ctx)
		}()
		go func() {
			defer wg.Done()
			serverDone <- server.HandshakeContext(ctx)
		}()

		select {
		case err = <-serverDone:
			require.NoError(t, err)
		case <-ctx.Done():
			require.NoError(t, ctx.Err())
		}
		select {
		case <-filtered.finishedHeld:
		case <-ctx.Done():
			require.NoError(t, ctx.Err())
		}

		// Server has finished locally while its Finished record is still held.
		// Send two distinct protected application records before releasing Finished.
		_, err = server.Write([]byte("early-1"))
		require.NoError(t, err)
		_, err = server.Write([]byte("early-2"))
		require.NoError(t, err)

		synctest.Wait()

		client.lock.RLock()
		earlyLen := len(client.earlyData)
		encryptedLen := len(client.encryptedPackets)
		client.lock.RUnlock()
		require.False(t, client.isHandshakeCompletedSuccessfully(), "expected client handshake incomplete while Finished is held")
		require.Equal(t, 2, earlyLen, "expected both early records queued before Finished")
		require.Zero(t, encryptedLen, "expected no early records left in encrypted queue")
		require.Empty(t, client.decrypted, "expected established channel empty before Finished")

		// Release Finished and complete establishment before sending the live record.
		require.NoError(t, filtered.releaseFinished())
		select {
		case err = <-clientDone:
			require.NoError(t, err)
		case <-ctx.Done():
			require.NoError(t, ctx.Err())
		}

		_, err = server.Write([]byte("established-3"))
		require.NoError(t, err)

		synctest.Wait()

		client.lock.RLock()
		earlyLen = len(client.earlyData)
		client.lock.RUnlock()
		require.Equal(t, 2, earlyLen, "expected both early records still queued before first Read")
		require.Len(t, client.decrypted, 1, "expected one established record queued before first Read")

		buf := make([]byte, 64)
		for _, want := range []string{"early-1", "early-2", "established-3"} {
			var n int
			n, err = client.Read(buf)
			require.NoError(t, err)
			require.Equal(t, want, string(buf[:n]))
		}
	})
}
