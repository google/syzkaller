// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package blob

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLocalStorage(t *testing.T) {
	storage := NewLocalStorage(t.TempDir())
	var uris []string
	for i := range 2 {
		content := fmt.Sprintf("object #%d", i)
		uri, err := storage.Write(bytes.NewReader([]byte(content)), fmt.Sprint(i))
		assert.NoError(t, err)
		uris = append(uris, uri)
	}
	for i, uri := range uris {
		readBytes, err := ReadAllBytes(storage, uri)
		assert.NoError(t, err)
		assert.EqualValues(t, fmt.Sprintf("object #%d", i), readBytes)
	}
	_, err := storage.Read(localStoragePrefix + "abcdef")
	assert.Error(t, err)
	_, err = storage.Read("abcdef")
	assert.Error(t, err)
}

func TestLocalStorageTraversal(t *testing.T) {
	base := t.TempDir()
	folder := filepath.Join(base, "blobs")
	assert.NoError(t, os.Mkdir(folder, 0755))
	assert.NoError(t, os.WriteFile(filepath.Join(base, "secret"), []byte("secret"), 0600))

	storage := NewLocalStorage(folder)
	_, err := storage.Read(localStoragePrefix + "../secret")
	assert.Error(t, err)
}
