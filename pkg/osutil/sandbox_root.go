// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package osutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

var (
	maxSandboxReadSize = int64(64 << 20) // 64 MiB for in-memory SandboxRoot.ReadFile
	maxSandboxCopySize = int64(16 << 30) // 16 GiB for on-disk SandboxRoot.CopyFileTo
)

// SandboxRoot provides access to a directory whose contents may be controlled by untrusted
// (e.g. sandboxed) code. On top of the os.Root guarantees (no escaping from the directory
// via ".." or symlinks), it never reads from or writes through anything but regular files.
type SandboxRoot struct {
	root *os.Root
}

func OpenSandboxRoot(dir string) (*SandboxRoot, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &SandboxRoot{root: root}, nil
}

func (r *SandboxRoot) Close() error {
	return r.root.Close()
}

func (r *SandboxRoot) Remove(name string) error {
	return r.root.Remove(name)
}

// WalkDir walks the file tree rooted at dir similarly to fs.WalkDir.
func (r *SandboxRoot) WalkDir(dir string, fn fs.WalkDirFunc) error {
	return fs.WalkDir(r.root.FS(), dir, fn)
}

// Open opens a regular file confined to the root without blocking on FIFOs.
func (r *SandboxRoot) Open(name string) (*os.File, error) {
	f, err := r.root.OpenFile(name, openRegularFlags, 0)
	if err != nil {
		return nil, err
	}
	if _, err := regularFileStat(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ReadFile reads a regular file up to maxSandboxReadSize bytes.
func (r *SandboxRoot) ReadFile(name string) ([]byte, error) {
	f, err := r.root.OpenFile(name, openRegularFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := regularFileStat(f)
	if err != nil {
		return nil, err
	}
	if stat.Size() > maxSandboxReadSize {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", name, maxSandboxReadSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSandboxReadSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSandboxReadSize {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", name, maxSandboxReadSize)
	}
	return data, nil
}

// CopyFileTo atomically copies a regular file name to dst outside of the directory.
// Unlike CopyFile, it does not preserve untrusted permissions or modification time.
func (r *SandboxRoot) CopyFileTo(name, dst string) error {
	f, err := r.root.OpenFile(name, openRegularFlags, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return copyFileLimited(f, dst, false, maxSandboxCopySize)
}

// MkdirAll creates name and any missing parent directories inside the root,
// rejecting symlinks in any path component and setting newly created directories
// to be owned by the sandbox user.
func (r *SandboxRoot) MkdirAll(name string) error {
	parts, err := splitLocalPath(name)
	if err != nil {
		return err
	}
	cur := r.root
	var opened []*os.Root
	defer func() {
		for _, sub := range slices.Backward(opened) {
			sub.Close()
		}
	}()
	for _, part := range parts {
		info, err := cur.Lstat(part)
		if errors.Is(err, fs.ErrNotExist) {
			if err := cur.Mkdir(part, DefaultDirPerm); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if err := sandboxChownInRoot(cur, part); err != nil {
				return err
			}
			info, err = cur.Lstat(part)
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return &fs.PathError{Op: "mkdir", Path: name, Err: syscall.ELOOP}
		}
		if !info.IsDir() {
			return &fs.PathError{Op: "mkdir", Path: name, Err: syscall.ENOTDIR}
		}
		next, err := openSubDirNoSymlink(cur, part, info, name)
		if err != nil {
			return err
		}
		opened = append(opened, next)
		cur = next
	}
	return nil
}

// WriteFile atomically replaces name with a regular file owned by the sandbox user
// (see SandboxChown), so that sandboxed code can modify it. If name is a symlink or a hard link,
// the link itself is replaced, and its target is left intact.
// Symlinks in any intermediate parent directory component are rejected.
func (r *SandboxRoot) WriteFile(name string, data []byte) error {
	parts, err := splitLocalPath(name)
	if err != nil {
		return err
	}
	cur := r.root
	var opened []*os.Root
	defer func() {
		for _, sub := range slices.Backward(opened) {
			sub.Close()
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		info, err := cur.Lstat(part)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return &fs.PathError{Op: "open", Path: name, Err: syscall.ELOOP}
		}
		if !info.IsDir() {
			return &fs.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
		}
		next, err := openSubDirNoSymlink(cur, part, info, name)
		if err != nil {
			return err
		}
		opened = append(opened, next)
		cur = next
	}
	base := parts[len(parts)-1]
	tmpFile := fmt.Sprintf("%v.%x.tmp", base, rand.Uint64())
	// O_EXCL guarantees that we create a new file rather than open an existing one or follow a symlink.
	f, err := cur.OpenFile(tmpFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, DefaultFilePerm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = sandboxChownFile(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = cur.Rename(tmpFile, base)
	}
	if err != nil {
		cur.Remove(tmpFile)
	}
	return err
}

func splitLocalPath(name string) ([]string, error) {
	if !filepath.IsLocal(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	clean := filepath.Clean(name)
	if clean == "." {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	return strings.Split(filepath.ToSlash(clean), "/"), nil
}

func openSubDirNoSymlink(parent *os.Root, part string, expected fs.FileInfo, fullPath string) (*os.Root, error) {
	sub, err := parent.OpenRoot(part)
	if err != nil {
		return nil, err
	}
	actual, err := sub.Stat(".")
	if err != nil {
		sub.Close()
		return nil, err
	}
	if !os.SameFile(expected, actual) {
		sub.Close()
		return nil, &fs.PathError{Op: "open", Path: fullPath, Err: syscall.ELOOP}
	}
	return sub, nil
}
