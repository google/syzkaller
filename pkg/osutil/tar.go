// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package osutil

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"strings"
)

func TarGzDirectory(dir string, writer io.Writer) error {
	gzw := gzip.NewWriter(writer)
	defer gzw.Close()
	return tarDirectory(dir, gzw)
}

func tarDirectory(dir string, writer io.Writer) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	tw := tar.NewWriter(writer)
	defer tw.Close()

	return fs.WalkDir(root.FS(), ".", func(relPath string, d fs.DirEntry, err error) error {
		if err != nil || relPath == "." {
			return err
		}
		typ := d.Type()
		if !typ.IsDir() && !typ.IsRegular() {
			// Only folders and regular files.
			return nil
		}
		if typ.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			header, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			header.Name = relPath
			if !strings.HasSuffix(header.Name, "/") {
				header.Name += "/"
			}
			return tw.WriteHeader(header)
		}
		// Open regular files via os.Root with O_NONBLOCK to avoid escaping root or blocking on FIFOs.
		f, err := root.OpenFile(relPath, openRegularFlags, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := regularFileStat(f)
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = relPath
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		_, err = io.CopyN(tw, f, info.Size())
		return err
	})
}
