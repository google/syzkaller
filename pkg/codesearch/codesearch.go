// Copyright 2025 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package codesearch provides C-level symbol indexing and fast regex-based code search capabilities.
package codesearch

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/clangtool/tooltest"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/pkg/osutil"
)

type Index struct {
	db      *Database
	srcDirs []string
}

type Command struct {
	Name  string
	NArgs int
	Func  func(*Index, []string) (string, error)
}

// Commands are used to run unit tests and for the syz-codesearch tool.
var Commands = []Command{
	{
		Name:  "dir-index",
		NArgs: 1,
		Func: func(index *Index, args []string) (string, error) {
			subdirs, files, err := DirIndex(index.srcDirs, args[0])
			if err != nil {
				return "", err
			}
			b := new(strings.Builder)
			fmt.Fprintf(b, "directory %v subdirs:\n", args[0])
			for _, subdir := range subdirs {
				fmt.Fprintf(b, " - %v\n", subdir)
			}
			fmt.Fprintf(b, "\ndirectory %v files:\n", args[0])
			for _, file := range files {
				fmt.Fprintf(b, " - %v\n", file)
			}
			return b.String(), nil
		}},
	{
		Name:  "read-file",
		NArgs: 3,
		Func: func(index *Index, args []string) (string, error) {
			firstLine, err := strconv.Atoi(args[1])
			if err != nil {
				return "", fmt.Errorf("failed to parse first line %q: %w", args[1], err)
			}
			lineCount, err := strconv.Atoi(args[2])
			if err != nil {
				return "", fmt.Errorf("failed to parse line count %q: %w", args[2], err)
			}
			return ReadFile(index.srcDirs, args[0], firstLine, lineCount)
		}},
	{
		Name:  "file-index",
		NArgs: 1,
		Func: func(index *Index, args []string) (string, error) {
			entities, err := index.FileIndex(args[0])
			if err != nil {
				return "", err
			}
			b := new(strings.Builder)
			fmt.Fprintf(b, "file %v defines the following entities:\n\n", args[0])
			for _, ent := range entities {
				fmt.Fprintf(b, "%v %v\n", ent.Kind, ent.Name)
			}
			return b.String(), nil
		}},
	{
		Name:  "def-comment",
		NArgs: 2,
		Func: func(index *Index, args []string) (string, error) {
			info, err := index.DefinitionComment(args[0], args[1])
			if err != nil {
				return "", err
			}
			if info.Body == "" {
				return fmt.Sprintf("%v %v is defined in %v and is not commented\n",
					info.Kind, args[1], info.File), nil
			}
			return fmt.Sprintf("%v %v is defined in %v and commented as:\n\n%v",
				info.Kind, args[1], info.File, info.Body), nil
		}},
	{
		Name:  "def-source",
		NArgs: 2,
		Func: func(index *Index, args []string) (string, error) {
			info, err := index.DefinitionSource(args[0], args[1])
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%v %v is defined in %v:\n\n%v", info.Kind, args[1], info.File, info.Body), nil
		}},
	{
		Name:  "find-references",
		NArgs: 5,
		Func: func(index *Index, args []string) (string, error) {
			contextLines, err := strconv.Atoi(args[3])
			if err != nil {
				return "", fmt.Errorf("failed to parse number of context lines %q: %w", args[3], err)
			}
			outputLimit, err := strconv.Atoi(args[4])
			if err != nil {
				return "", fmt.Errorf("failed to parse output limit %q: %w", args[4], err)
			}
			refs, totalCount, err := index.FindReferences(args[0], args[1], args[2], contextLines, outputLimit)
			if err != nil {
				return "", err
			}
			b := new(strings.Builder)
			fmt.Fprintf(b, "%v has %v references:\n\n", args[1], totalCount)
			for _, ref := range refs {
				fmt.Fprintf(b, "%v %v %v it at %v:%v\n%v\n\n",
					ref.ReferencingEntityKind, ref.ReferencingEntityName, ref.ReferenceKind,
					ref.SourceFile, ref.SourceLine, ref.SourceSnippet)
			}
			return b.String(), nil
		}},
	{
		Name:  "struct-layout",
		NArgs: 0,
		Func: func(index *Index, args []string) (string, error) {
			if len(args) != 2 && len(args) != 3 {
				return "", fmt.Errorf("codesearch command struct-layout requires 2 or 3 args, but %v provided",
					len(args))
			}
			var fieldOffset *uint
			if len(args) == 3 {
				val, err := strconv.ParseUint(args[2], 10, 64)
				if err != nil {
					return "", fmt.Errorf("bad offset: %w", err)
				}
				fieldOffset = new(uint)
				*fieldOffset = uint(val)
			}
			fields, err := index.GetStructLayout(args[0], args[1], fieldOffset)
			if err != nil {
				return "", err
			}
			b := new(strings.Builder)
			fmt.Fprintf(b, "struct %v has %v fields:\n", args[1], len(fields))
			for _, f := range fields {
				fmt.Fprintf(b, "[%v - %v] %v\n", f.OffsetBits, f.OffsetBits+f.SizeBits, f.Name)
			}
			return b.String(), nil
		}},
	{
		Name:  "find-function-at-line",
		NArgs: 2,
		Func: func(index *Index, args []string) (string, error) {
			line, err := strconv.Atoi(args[1])
			if err != nil {
				return "", fmt.Errorf("failed to parse line number %q: %w", args[1], err)
			}
			info, err := index.FindFunctionAtLine(args[0], line)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%v %v is defined in %v:\n\n%v", info.Kind, info.Name, info.File, info.Body), nil
		}},
}

func IsSourceFile(file string) bool {
	return sourceFiles[file] || sourceExtensions[filepath.Ext(file)]
}

var (
	// Files and extensions we want to keep in the build dir and make available to LLM agents.
	sourceExtensions = map[string]bool{".c": true, ".h": true, ".S": true, ".rs": true}
	sourceFiles      = map[string]bool{
		".config": true,
	}
)

func NewIndex(databaseFile string, srcDirs []string) (*Index, error) {
	db, err := osutil.ReadJSON[*Database](databaseFile)
	if err != nil {
		return nil, err
	}
	return &Index{
		db:      db,
		srcDirs: srcDirs,
	}, nil
}

func NewTestIndex(t *testing.T, dir string) *Index {
	db := tooltest.LoadOutput[Database](t, dir)
	return &Index{db, []string{dir}}
}

func (index *Index) Command(cmd string, args []string) (string, error) {
	for _, meta := range Commands {
		if cmd == meta.Name {
			if meta.NArgs != 0 && len(args) != meta.NArgs {
				return "", fmt.Errorf("codesearch command %v requires %v args, but %v provided",
					cmd, meta.NArgs, len(args))
			}
			return meta.Func(index, args)
		}
	}
	return "", fmt.Errorf("unknown codesearch command %v", cmd)
}

type Entity struct {
	Kind string
	Name string
}

func (index *Index) FileIndex(file string) ([]Entity, error) {
	file = filepath.Clean(file)
	// This allows to distinguish missing files from files that don't define anything.
	if _, err := ReadFile(index.srcDirs, file, 1, 1); err != nil {
		return nil, err
	}
	var entities []Entity
	for _, def := range index.db.Definitions {
		if def.Body.File == file {
			entities = append(entities, Entity{
				Kind: def.Kind.String(),
				Name: def.Name,
			})
		}
	}
	return entities, nil
}

type EntityInfo struct {
	Name string
	File string
	Kind string
	Body string
}

func (index *Index) DefinitionComment(contextFile, name string) (*EntityInfo, error) {
	return index.definitionSource(contextFile, name, true)
}

func (index *Index) DefinitionSource(contextFile, name string) (*EntityInfo, error) {
	return index.definitionSource(contextFile, name, false)
}

// maxKernelSymbolNameLen is a deliberate identifier length cap;
// kernel KSYM_NAME_LEN is larger.
const maxKernelSymbolNameLen = 128

// validKernelSymbolNameRe matches a C identifier optionally followed by compiler
// optimization suffixes such as .constprop.0 or .isra.0.
var validKernelSymbolNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)*$`)

// ValidKernelSymbolName reports whether name is a valid kernel symbol identifier.
func ValidKernelSymbolName(name string) bool {
	return len(name) <= maxKernelSymbolNameLen && validKernelSymbolNameRe.MatchString(name)
}

// HasFunction reports whether name matches an EntityKindFunction definition with a body
// in the Clang AST index (C functions only).
func (index *Index) HasFunction(name string) bool {
	return slices.ContainsFunc(index.db.Definitions, func(def *Definition) bool {
		return def.Kind == EntityKindFunction && def.Name == name
	})
}

func (index *Index) FindFunctionAtLine(file string, line int) (*EntityInfo, error) {
	for _, def := range index.db.Definitions {
		if def.Body.File != file || def.Kind != EntityKindFunction {
			continue
		}
		if int(def.Body.StartLine) <= line && int(def.Body.EndLine) >= line {
			return index.definitionSource(file, def.Name, false)
		}
	}
	return nil, aflow.BadCallError("no function found at line %v in file %v", line, file)
}

func (index *Index) definitionSource(contextFile, name string, comment bool) (*EntityInfo, error) {
	def := index.findDefinition(contextFile, name)
	if def == nil {
		return nil, aflow.BadCallError("requested entity does not exist")
	}
	lineRange := def.Body
	if comment {
		lineRange = def.Comment
	}
	src, err := index.formatSource(lineRange)
	if err != nil {
		return nil, err
	}
	return &EntityInfo{
		Name: def.Name,
		File: def.Body.File,
		Kind: def.Kind.String(),
		Body: src,
	}, nil
}

type ReferenceInfo struct {
	ReferencingEntityKind string `jsonschema:"Kind of the referencing entity (function, struct, etc)."`
	ReferencingEntityName string `jsonschema:"Name of the referencing entity."`
	ReferenceKind         string `jsonschema:"Kind of the reference (calls, takes-address, reads, writes-to, etc)."`
	SourceFile            string `jsonschema:"Source file of the reference."`
	SourceLine            int    `jsonschema:"Source line of the reference."`
	SourceSnippet         string `jsonschema:"Surrounding code snippet, if requested." json:",omitempty"`
}

func (index *Index) FindReferences(contextFile, name, srcPrefix string, contextLines, outputLimit int) (
	[]ReferenceInfo, int, error) {
	// Just in case LLM decides to reference structs/fields with the tag.
	name = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(name),
		"struct "), "union "))
	// We don't export each field as a separate definition,
	// so we do just name-based match for them.
	isField := strings.Contains(name, "::")
	target := index.findDefinition(contextFile, name)
	if target == nil && !isField {
		return nil, 0, aflow.BadCallError("requested entity does not exist")
	}
	if srcPrefix != "" {
		srcPrefix = filepath.Clean(srcPrefix)
	}
	contextLines = min(contextLines, 10000)
	totalCount := 0
	var results []ReferenceInfo
	for _, def := range index.db.Definitions {
		if !strings.HasPrefix(def.Body.File, srcPrefix) {
			continue
		}
		for _, ref := range def.Refs {
			// TODO: this mis-handles the following case:
			// the target is a non-static 'foo' in some file,
			// the reference is in another file and refers to a static 'foo'
			// defined in that file (which is not the target 'foo').
			if ref.Name != name || !isField && (ref.EntityKind != target.Kind ||
				target.IsStatic && !strings.HasSuffix(target.Body.File, ".h") &&
					target.Body.File != def.Body.File) {
				continue
			}
			totalCount++
			if totalCount > outputLimit {
				continue
			}
			snippet := ""
			refFile := ref.File
			if refFile == "" {
				refFile = def.Body.File
			}
			if contextLines > 0 {
				lines := LineRange{
					File:      refFile,
					StartLine: uint32(max(1, int(ref.Line)-contextLines)),
					EndLine:   ref.Line + uint32(contextLines),
				}
				if refFile == def.Body.File {
					lines.StartLine = max(def.Body.StartLine, lines.StartLine)
					lines.EndLine = min(def.Body.EndLine, lines.EndLine)
				}
				if lines.StartLine <= lines.EndLine {
					var err error
					snippet, err = index.formatSource(lines)
					if err != nil {
						log.Logf(1, "codesearch: failed to format source snippet for %s:%d: %v", refFile, ref.Line, err)
						snippet = ""
					}
				}
			}
			results = append(results, ReferenceInfo{
				ReferencingEntityKind: def.Kind.String(),
				ReferencingEntityName: def.Name,
				ReferenceKind:         ref.Kind.String(),
				SourceFile:            refFile,
				SourceLine:            int(ref.Line),
				SourceSnippet:         snippet,
			})
		}
	}
	return results, totalCount, nil
}

func (index *Index) findDefinition(contextFile, name string) *Definition {
	var weakMatch, veryWeakMatch *Definition
	for _, def := range index.db.Definitions {
		if def.Name != name {
			continue
		}
		if def.Body.File == contextFile {
			return def
		}
		// Strictly speaking there may be several different static functions in different headers,
		// but we ignore such possibility for now.
		if !def.IsStatic || strings.HasSuffix(def.Body.File, ".h") {
			weakMatch = def
		}
		veryWeakMatch = def
	}
	if weakMatch != nil {
		return weakMatch
	}
	return veryWeakMatch
}

func (index *Index) GetStructLayout(contextFile, name string, fieldOffset *uint) ([]FieldInfo, error) {
	def := index.findDefinition(contextFile, name)
	if def == nil {
		return nil, aflow.BadCallError("requested entity does not exist")
	}
	if def.Kind != EntityKindStruct && def.Kind != EntityKindUnion {
		return nil, aflow.BadCallError("requested entity %v is not a struct/union (is %v)", name, def.Kind)
	}
	if fieldOffset == nil {
		return def.Fields, nil
	}
	var res []FieldInfo
	targetBits := uint64(*fieldOffset) * 8
	for _, f := range def.Fields {
		if f.OffsetBits <= targetBits && targetBits <= f.OffsetBits+f.SizeBits {
			res = append(res, f)
		}
	}
	return res, nil
}

func (index *Index) formatSource(lines LineRange) (string, error) {
	if lines.File == "" {
		return "", nil
	}
	relFile, err := cleanRelPath(lines.File)
	if err != nil {
		return "", err
	}
	for _, dir := range index.srcDirs {
		data, err := osutil.ReadFileInRoot(dir, relFile)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		fullPath := filepath.Join(dir, relFile)
		return formatSourceData(data, fullPath, int(lines.StartLine), int(lines.EndLine))
	}
	return "", fmt.Errorf("codesearch: can't find %q file in any of %v", lines.File, index.srcDirs)
}

func formatSourceData(data []byte, file string, start, end int) (string, error) {
	lines := splitSourceLines(data)
	if start < 1 || end < start {
		return "", fmt.Errorf("codesearch: bad line range [%v-%v] for file %v with %v lines",
			start, end, file, len(lines))
	}
	return formatSourceLines(lines, start, end), nil
}

func splitSourceLines(data []byte) [][]byte {
	lines := bytes.Split(data, []byte{'\n'})
	if last := len(lines) - 1; last >= 0 && len(lines[last]) == 0 {
		return lines[:last]
	}
	return lines
}

func formatSourceLines(lines [][]byte, start, end int) string {
	start = max(1, start)
	end = min(len(lines), end)
	if start > end {
		return ""
	}
	b := new(strings.Builder)
	for i := start - 1; i < end; i++ {
		fmt.Fprintf(b, "%4v:\t%s\n", i+1, lines[i])
	}
	return b.String()
}

func cleanRelPath(path string) (string, error) {
	path = filepath.Clean(strings.TrimLeft(filepath.FromSlash(path), string(filepath.Separator)))
	if strings.Contains(path, "..") {
		return "", aflow.BadCallError("path is outside of the source tree")
	}
	return path, nil
}

func dirIndex(root, subdir string) (bool, []string, []string, error) {
	entries, err := osutil.ReadDirInRoot(root, subdir)
	if err != nil {
		if os.IsNotExist(err) {
			err = nil
		}
		if errno, ok := errors.AsType[syscall.Errno](err); ok && errno == syscall.ENOTDIR {
			err = aflow.BadCallError("the path is not a directory")
		}
		return false, nil, nil, err
	}
	var subdirs, files []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			// These are internal things like .git, etc.
		} else if entry.IsDir() {
			subdirs = append(subdirs, entry.Name())
		} else if IsSourceFile(filepath.Join(subdir, entry.Name())) || isDocumentationFile(entry.Name()) {
			files = append(files, entry.Name())
		}
	}
	return true, subdirs, files, err
}

func isDocumentationFile(file string) bool {
	ext := filepath.Ext(file)
	return ext == ".txt" || ext == ".rst" || ext == ".md"
}

func DirIndex(srcDirs []string, dir string) ([]string, []string, error) {
	relDir, err := cleanRelPath(dir)
	if err != nil {
		return nil, nil, err
	}
	exists := false
	var subdirs, files []string
	for _, root := range srcDirs {
		exists1, subdirs1, files1, err := dirIndex(root, relDir)
		if err != nil {
			return nil, nil, err
		}
		if exists1 {
			exists = true
		}
		subdirs = append(subdirs, subdirs1...)
		files = append(files, files1...)
	}
	if !exists {
		return nil, nil, aflow.BadCallError("the directory does not exist")
	}
	slices.Sort(subdirs)
	slices.Sort(files)
	// Dedup dirs across src/build trees,
	// also dedup files, but hopefully there are no duplicates.
	subdirs = slices.Compact(subdirs)
	files = slices.Compact(files)
	return subdirs, files, nil
}

func ReadFile(srcDirs []string, file string, firstLine, lineCount int) (string, error) {
	relFile, err := cleanRelPath(file)
	if err != nil {
		return "", err
	}
	firstLine = max(1, firstLine)
	lineCount = max(1, min(100, lineCount))
	for _, dir := range srcDirs {
		data, err := osutil.ReadFileInRoot(dir, relFile)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if errno, ok := errors.AsType[syscall.Errno](err); ok && errno == syscall.EISDIR {
				return "", aflow.BadCallError("the file is a directory")
			}
			return "", err
		}
		lines := splitSourceLines(data)
		if firstLine > len(lines) {
			return "", aflow.BadCallError("file %v does not have line %v, it has only %v lines",
				file, firstLine, len(lines))
		}
		return formatSourceLines(lines, firstLine, firstLine+lineCount-1), nil
	}
	return "", aflow.BadCallError("the file does not exist")
}
