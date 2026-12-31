// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package blob

import (
	"bytes"
	"io"
	"testing"

	gcsmocks "github.com/google/syzkaller/pkg/gcs/mocks"
	"github.com/stretchr/testify/assert"
)

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error {
	return nil
}

func TestGCSWrite(t *testing.T) {
	client := gcsmocks.NewClient(t)
	driver := &gcsDriver{bucket: "syzbot-blobs", client: client}
	client.On("FileWriter", "syzbot-blobs/Session/abcd/Test/name", "", "gzip").
		Return(nopWriteCloser{&bytes.Buffer{}}, nil).Once()
	uri, err := driver.Write(bytes.NewReader([]byte("data")), "Session", "abcd", "Test", "name")
	assert.NoError(t, err)
	assert.EqualValues(t, "gcs://syzbot-blobs/Session/abcd/Test/name", uri)

	// The parts come from the uploading service, they must not push the object out of the bucket.
	_, err = driver.Write(bytes.NewReader([]byte("data")), "Session", "../../../other-bucket/obj")
	assert.Error(t, err)
}

func TestGCSParseURI(t *testing.T) {
	driver := &gcsDriver{bucket: "syzbot-blobs"}
	bucket, object, err := driver.parseURI("gcs://syzbot-blobs/Session/abcd/Test/name")
	assert.NoError(t, err)
	assert.EqualValues(t, "syzbot-blobs", bucket)
	assert.EqualValues(t, "Session/abcd/Test/name", object)

	for _, uri := range []string{
		"not-a-uri",
		"gcs://other-bucket/obj",
		"gcs://syzbot-blobs/../other-bucket/obj",
		"gcs://syzbot-blobs/Session/../../other-bucket/obj",
	} {
		_, _, err := driver.parseURI(uri)
		assert.Error(t, err, uri)
	}
}
