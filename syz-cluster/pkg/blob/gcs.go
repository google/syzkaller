// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package blob provides storage abstractions and cloud storage implementations
// for storing and retrieving testing artifacts such as logs and test data.
package blob

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/google/syzkaller/pkg/gcs"
)

type gcsDriver struct {
	bucket string
	client gcs.Client
}

func NewGCSClient(ctx context.Context, bucket string) (Storage, error) {
	client, err := gcs.NewClient(ctx)
	if err != nil {
		return nil, err
	}
	return &gcsDriver{
		bucket: bucket,
		client: client,
	}, nil
}

func (gcs *gcsDriver) Write(source io.Reader, parts ...string) (string, error) {
	if len(parts) == 0 {
		return "", fmt.Errorf("no identifiers for the object were passed to Write")
	}
	name, err := objectName(parts...)
	if err != nil {
		return "", err
	}
	object := path.Join(gcs.bucket, name)
	w, err := gcs.client.FileWriter(object, "", "gzip")
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(w)
	if _, err := io.Copy(gz, source); err != nil {
		gz.Close()
		w.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		w.Close()
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return "gcs://" + object, nil
}

func (gcs *gcsDriver) Read(uri string) (io.ReadCloser, error) {
	bucket, object, err := gcs.parseURI(uri)
	if err != nil {
		return nil, err
	}
	return gcs.client.FileReader(path.Join(bucket, object))
}

var gcsObjectRe = regexp.MustCompile(`^gcs://([\w-]+)/(.+)$`)

func (gcs *gcsDriver) parseURI(uri string) (string, string, error) {
	match := gcsObjectRe.FindStringSubmatch(uri)
	if len(match) == 0 {
		return "", "", fmt.Errorf("invalid GCS URI")
	} else if match[1] != gcs.bucket {
		return "", "", fmt.Errorf("unexpected GCS bucket")
	}
	object, err := objectName(match[2])
	if err != nil {
		return "", "", err
	}
	return gcs.bucket, object, nil
}

// objectName joins the parts into an object name relative to the bucket.
// Write() and Read() prepend the bucket with path.Join(), which cleans the result, so a ".."
// element would consume the bucket name and address an object in a different bucket instead.
func objectName(parts ...string) (string, error) {
	name := path.Join(parts...)
	for _, elem := range strings.Split(name, "/") {
		if elem == "" || elem == "." || elem == ".." {
			return "", fmt.Errorf("invalid object name %q", name)
		}
	}
	return name, nil
}
