// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package osutil

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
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

// ReadFile reads a regular file, failing if it exceeds 64 MiB.
func (r *SandboxRoot) ReadFile(name string) ([]byte, error) {
	return r.readFile(name, maxSandboxReadSize)
}

func (r *SandboxRoot) readFile(name string, maxBytes int64) ([]byte, error) {
	f, err := r.root.OpenFile(name, openRegularFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := regularFileStat(f)
	if err != nil {
		return nil, err
	}
	if stat.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", name, maxBytes)
	}
	initCap := min(max(stat.Size(), 0)+bytes.MinRead, maxBytes+1)
	buf := bytes.NewBuffer(make([]byte, 0, initCap))
	if _, err := io.Copy(buf, io.LimitReader(f, maxBytes+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", name, maxBytes)
	}
	return buf.Bytes(), nil
}

// CopyFileTo atomically copies a regular file name to dst outside of the directory.
// Unlike CopyFile, it does not preserve untrusted permissions or modification time.
func (r *SandboxRoot) CopyFileTo(name, dst string) error {
	return r.copyFileTo(name, dst, maxSandboxCopySize)
}

func (r *SandboxRoot) copyFileTo(name, dst string, maxBytes int64) error {
	f, err := r.root.OpenFile(name, openRegularFlags, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return copyFile(f, dst, false, maxBytes)
}

// MkdirAll creates name and any missing parent directories inside the root,
// rejecting symlinks in any path component and setting newly created directories
// to be owned by the sandbox user (assuming no concurrent untrusted modifications).
func (r *SandboxRoot) MkdirAll(name string) error {
	parts, err := splitLocalPath("mkdir", name, true)
	if err != nil {
		return err
	}
	for i := 1; i <= len(parts); i++ {
		dir := filepath.Join(parts[:i]...)
		info, err := r.root.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			if err := r.root.Mkdir(dir, DefaultDirPerm); err == nil {
				if err := sandboxChownInRoot(r.root, dir); err != nil {
					return err
				}
			} else if !errors.Is(err, fs.ErrExist) {
				return err
			}
			info, err = r.root.Lstat(dir)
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
	}
	return nil
}

// WriteFile atomically replaces name with a regular file owned by the sandbox user
// (see SandboxChown), so that sandboxed code can modify it. If name is a symlink or a hard link,
// the link itself is replaced, and its target is left intact.
// Symlinks in any intermediate parent directory component are rejected (assuming no concurrent
// untrusted modifications to the root).
func (r *SandboxRoot) WriteFile(name string, data []byte) error {
	if err := r.checkParentDirs(name); err != nil {
		return err
	}
	tmpFile := fmt.Sprintf("%v.%x.tmp", name, rand.Uint64())
	// O_EXCL guarantees that we create a new file rather than open an existing one or follow a symlink.
	f, err := r.root.OpenFile(tmpFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, DefaultFilePerm)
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
		err = r.root.Rename(tmpFile, name)
	}
	if err != nil {
		r.root.Remove(tmpFile)
	}
	return err
}

func (r *SandboxRoot) checkParentDirs(name string) error {
	parts, err := splitLocalPath("open", name, false)
	if err != nil {
		return err
	}
	for i := 1; i < len(parts); i++ {
		info, err := r.root.Lstat(filepath.Join(parts[:i]...))
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return &fs.PathError{Op: "open", Path: name, Err: syscall.ELOOP}
		}
		if !info.IsDir() {
			return &fs.PathError{Op: "open", Path: name, Err: syscall.ENOTDIR}
		}
	}
	return nil
}

func splitLocalPath(op, name string, allowDir bool) ([]string, error) {
	if !filepath.IsLocal(name) {
		return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	slashed := filepath.ToSlash(name)
	if !allowDir && (strings.HasSuffix(slashed, "/") || slashed == "." || strings.HasSuffix(slashed, "/.")) {
		return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	var parts []string
	for part := range strings.SplitSeq(slashed, "/") {
		if part == ".." {
			// Reject ".." rather than cleaning it away so intermediate symlinks are not bypassed.
			return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
		}
		if part == "" || part == "." {
			continue
		}
		parts = append(parts, part)
	}
	if !allowDir && len(parts) == 0 {
		return nil, &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return parts, nil
}
