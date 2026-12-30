// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAddExecSpeedPlateau(t *testing.T) {
	oldOver := *flagOver
	t.Cleanup(func() { *flagOver = oldOver })
	*flagOver = "coverage"

	// Coverage stops growing at sample 15.
	var data []map[string]uint64
	for i := range uint64(121) {
		data = append(data, map[string]uint64{
			"coverage":   min(i, 15),
			"exec total": i * 30,
		})
	}
	addExecSpeed(data)

	speeds := make(map[int]uint64)
	for i, record := range data {
		if speed, ok := record["exec speed"]; ok {
			speeds[i] = speed
		}
	}
	// There must be no speed at sample 120, since coverage has not changed since sample 20.
	assert.Equal(t, map[int]uint64{100: 200000, 110: 600000}, speeds)
}
