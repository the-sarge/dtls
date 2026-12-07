// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtlshandshake

import (
	"cmp"
	"slices"

	"github.com/pion/dtls/v4/pkg/protocol"
)

// reliableFlight tracks one flight's pending logical handshake fragments
// independently of the record numbers assigned to each transmission.
type reliableFlight struct {
	seeded  bool
	records map[protocol.RecordNumber][]SentHandshakeFragment
	pending map[SentHandshakeFragment]struct{}
}

func (f *reliableFlight) reset() {
	f.seeded = false
	f.records = nil
	f.pending = nil
}

func (f *reliableFlight) track(result *WriteResult) {
	if result == nil {
		return
	}
	f.trackRecords(result.TrackedRecords)
}

func (f *reliableFlight) trackRecords(records []SentHandshakeRecord) {
	if len(records) == 0 {
		return
	}
	if f.records == nil {
		f.records = map[protocol.RecordNumber][]SentHandshakeFragment{}
	}
	if !f.seeded {
		if f.pending == nil {
			f.pending = map[SentHandshakeFragment]struct{}{}
		}
		for _, record := range records {
			for _, fragment := range record.Fragments {
				f.pending[fragment] = struct{}{}
			}
		}
		f.seeded = true
	}
	for _, record := range records {
		f.records[record.Number] = slices.Clone(record.Fragments)
	}
}

func (f *reliableFlight) hasPending() bool {
	return len(f.pending) != 0
}

func (f *reliableFlight) forEachRecord(fn func(protocol.RecordNumber)) {
	for number := range f.records {
		fn(number)
	}
}

func (f *reliableFlight) acknowledge(acks []protocol.ACK) ACKResult {
	result := ACKResult{}
	changed := map[uint16]struct{}{}
	for _, ack := range acks {
		result.Empty = result.Empty || len(ack.Records) == 0
		f.acknowledgeInto(ack.Records, changed)
	}
	result.Messages = f.progressForChanged(changed)

	return result
}

func (f *reliableFlight) acknowledgeRecords(records []protocol.RecordNumber) ACKResult {
	changed := map[uint16]struct{}{}
	f.acknowledgeInto(records, changed)

	return ACKResult{Messages: f.progressForChanged(changed)}
}

func (f *reliableFlight) acknowledgeInto(records []protocol.RecordNumber, changed map[uint16]struct{}) {
	for _, number := range records {
		for _, fragment := range f.records[number] {
			if acknowledgeFragments(f.pending, fragment) {
				changed[fragment.MessageSequence] = struct{}{}
			}
		}
	}
}

func (f *reliableFlight) progressForChanged(changed map[uint16]struct{}) []MessageACKProgress {
	if len(changed) == 0 {
		return nil
	}
	messages := make([]MessageACKProgress, 0, len(changed))
	for sequence := range changed {
		pending := f.pendingForMessage(sequence)
		messages = append(messages, MessageACKProgress{
			MessageSequence: sequence,
			Changed:         true,
			Complete:        len(pending) == 0,
		})
	}
	slices.SortFunc(messages, func(a, b MessageACKProgress) int {
		return cmp.Compare(a.MessageSequence, b.MessageSequence)
	})

	return messages
}

func acknowledgeFragments(pending map[SentHandshakeFragment]struct{}, ack SentHandshakeFragment) bool {
	if len(pending) == 0 {
		return false
	}
	if _, ok := pending[ack]; ok {
		delete(pending, ack)

		return true
	}
	changed := false
	var added []SentHandshakeFragment
	for fragment := range pending {
		if fragment.MessageSequence != ack.MessageSequence {
			continue
		}
		start, end := max(fragment.Offset, ack.Offset), min(fragment.Offset+fragment.Length, ack.Offset+ack.Length)
		if start >= end && fragment != ack {
			continue
		}
		delete(pending, fragment)
		if start > fragment.Offset {
			added = append(added, SentHandshakeFragment{
				MessageSequence: fragment.MessageSequence,
				Offset:          fragment.Offset,
				Length:          start - fragment.Offset,
			})
		}
		if end < fragment.Offset+fragment.Length {
			added = append(added, SentHandshakeFragment{
				MessageSequence: fragment.MessageSequence,
				Offset:          end,
				Length:          fragment.Offset + fragment.Length - end,
			})
		}
		changed = true
	}
	for _, fragment := range added {
		pending[fragment] = struct{}{}
	}

	return changed
}

func (f *reliableFlight) pendingForMessage(sequence uint16) map[uint32]uint32 {
	pending := map[uint32]uint32{}
	for fragment := range f.pending {
		if fragment.MessageSequence == sequence {
			pending[fragment.Offset] = fragment.Length
		}
	}

	return pending
}
