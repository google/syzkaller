// Copyright 2016 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package symbolizer

import (
	"bytes"
	"cmp"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
)

type Symbol struct {
	Addr uint64
	Size int
}

// ReadTextSymbols returns list of text symbols in the binary bin.
func ReadTextSymbols(bin string) (map[string][]Symbol, error) {
	return read(bin, true)
}

// ReadRodataSymbols returns list of rodata symbols in the binary bin.
func ReadRodataSymbols(bin string) (map[string][]Symbol, error) {
	return read(bin, false)
}

func read(bin string, text bool) (map[string][]Symbol, error) {
	raw, err := load(bin, text)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(raw, func(a, b elf.Symbol) int {
		return cmp.Compare(b.Value, a.Value)
	})
	symbols := make(map[string][]Symbol)
	// Function sizes reported by the Linux kernel do not match symbol tables.
	// The kernel computes size of a symbol based on the start of the next symbol.
	// We need to do the same to match kernel sizes to be able to find the right
	// symbol across multiple symbols with the same name.
	var prevAddr uint64
	var prevSize int
	for _, symb := range raw {
		size := int(symb.Size)
		if text {
			if symb.Value == prevAddr {
				size = prevSize
			} else if prevAddr != 0 {
				size = int(prevAddr - symb.Value)
			}
			prevAddr, prevSize = symb.Value, size
		}
		symbols[symb.Name] = append(symbols[symb.Name], Symbol{symb.Value, size})
	}
	return symbols, nil
}

const (
	maxSymbolSectionSize = 64 << 20 // 64 MiB (~2.8M ELF64 symbols)
	maxSymbolNameBytes   = 64 << 20 // 64 MiB cumulative decoded symbol names
)

// checkSymbolSection rejects compressed symbol sections (including legacy .zdebug* ZLIB sections)
// and sections exceeding maxSymbolSectionSize.
func checkSymbolSection(sec *elf.Section) error {
	if sec == nil {
		return nil
	}
	if sec.Flags&elf.SHF_COMPRESSED != 0 || strings.HasPrefix(sec.Name, ".zdebug") {
		return fmt.Errorf("compressed ELF symbol section %q is not supported", sec.Name)
	}
	if sec.Size > maxSymbolSectionSize {
		return fmt.Errorf("ELF section %q size %d exceeds limit %d", sec.Name, sec.Size, maxSymbolSectionSize)
	}
	return nil
}

func checkSymbolSections(file *elf.File) (*elf.Section, *elf.Section, *elf.Section, error) {
	symSec := file.SectionByType(elf.SHT_SYMTAB)
	if symSec == nil {
		return nil, nil, nil, elf.ErrNoSymbols
	}
	if err := checkSymbolSection(symSec); err != nil {
		return nil, nil, nil, err
	}
	if symSec.Link == 0 || uint64(symSec.Link) >= uint64(len(file.Sections)) {
		return nil, nil, nil, fmt.Errorf("invalid ELF string table link %d", symSec.Link)
	}
	strSec := file.Sections[symSec.Link]
	if err := checkSymbolSection(strSec); err != nil {
		return nil, nil, nil, err
	}
	shndxSec := file.SectionByType(elf.SHT_SYMTAB_SHNDX)
	if err := checkSymbolSection(shndxSec); err != nil {
		return nil, nil, nil, err
	}
	return symSec, strSec, shndxSec, nil
}

func readSymbolSection(sec *elf.Section) ([]byte, error) {
	if sec == nil {
		return nil, nil
	}
	initCap := min(sec.Size+bytes.MinRead, maxSymbolSectionSize+1)
	buf := bytes.NewBuffer(make([]byte, 0, initCap))
	if _, err := io.Copy(buf, io.LimitReader(sec.Open(), maxSymbolSectionSize+1)); err != nil {
		return nil, err
	}
	if buf.Len() > maxSymbolSectionSize {
		return nil, fmt.Errorf("ELF section %q exceeds limit %d", sec.Name, maxSymbolSectionSize)
	}
	return buf.Bytes(), nil
}

func parseSymEntry(class elf.Class, bo binary.ByteOrder, entry []byte) (uint32, uint64, uint64, elf.SectionIndex) {
	if class == elf.ELFCLASS32 {
		return bo.Uint32(entry[0:4]),
			uint64(bo.Uint32(entry[4:8])),
			uint64(bo.Uint32(entry[8:12])),
			elf.SectionIndex(bo.Uint16(entry[14:16]))
	}
	return bo.Uint32(entry[0:4]),
		bo.Uint64(entry[8:16]),
		bo.Uint64(entry[16:24]),
		elf.SectionIndex(bo.Uint16(entry[6:8]))
}

func readBoundedString(strData []byte, off uint32, remBudget *int64) (string, error) {
	if uint64(off) >= uint64(len(strData)) {
		return "", fmt.Errorf("ELF symbol name offset %d out of bounds", off)
	}
	tail := strData[off:]
	if int64(len(tail)) > *remBudget {
		tail = tail[:*remBudget]
	}
	end := bytes.IndexByte(tail, 0)
	if end < 0 {
		if int64(len(tail)) >= *remBudget {
			return "", fmt.Errorf("ELF symbol names exceed budget of %d bytes", maxSymbolNameBytes)
		}
		return "", fmt.Errorf("unterminated ELF symbol name at offset %d", off)
	}
	*remBudget -= int64(end) + 1
	return string(tail[:end]), nil
}

func load(bin string, text bool) ([]elf.Symbol, error) {
	file, err := elf.Open(bin)
	if err != nil {
		return nil, fmt.Errorf("failed to open ELF file %v: %w", bin, err)
	}
	defer file.Close()
	symSec, strSec, shndxSec, err := checkSymbolSections(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read ELF symbols: %w", err)
	}
	symData, err := readSymbolSection(symSec)
	if err != nil {
		return nil, fmt.Errorf("failed to read ELF symbols: %w", err)
	}
	strData, err := readSymbolSection(strSec)
	if err != nil {
		return nil, fmt.Errorf("failed to read ELF symbols: %w", err)
	}
	shndxData, err := readSymbolSection(shndxSec)
	if err != nil {
		return nil, fmt.Errorf("failed to read ELF symbols: %w", err)
	}
	return parseSymbols(file, symData, strData, shndxData, text)
}

func parseSymbols(file *elf.File, symData, strData, shndxData []byte, text bool) ([]elf.Symbol, error) {
	entrySize := elf.Sym64Size
	if file.Class == elf.ELFCLASS32 {
		entrySize = elf.Sym32Size
	}
	if len(symData)%entrySize != 0 {
		return nil, fmt.Errorf("ELF symbol table length %d is not a multiple of %d", len(symData), entrySize)
	}
	wantSection := make([]bool, len(file.Sections))
	for i, sect := range file.Sections {
		isText := sect.Type == elf.SHT_PROGBITS &&
			sect.Flags&elf.SHF_ALLOC != 0 &&
			sect.Flags&elf.SHF_EXECINSTR != 0
		// Note: x86_64 vmlinux .rodata is marked as writable and according to flags it looks like .data,
		// so we look at the name.
		wantSection[i] = text && isText || !text && sect.Name == ".rodata"
	}
	var symbols []elf.Symbol
	remNameBytes := int64(maxSymbolNameBytes)
	numSyms := len(symData) / entrySize
	for i := 1; i < numSyms; i++ {
		nameOff, value, size, shndx := parseSymEntry(file.Class, file.ByteOrder, symData[i*entrySize:(i+1)*entrySize])
		if size == 0 {
			continue
		}
		var secIdx uint64
		if shndx == elf.SHN_XINDEX {
			if uint64(i)*4+4 > uint64(len(shndxData)) {
				continue
			}
			secIdx = uint64(file.ByteOrder.Uint32(shndxData[i*4:]))
		} else if shndx >= elf.SHN_LORESERVE {
			continue
		} else {
			secIdx = uint64(shndx)
		}
		if secIdx >= uint64(len(file.Sections)) || !wantSection[secIdx] {
			continue
		}
		name, err := readBoundedString(strData, nameOff, &remNameBytes)
		if err != nil {
			return nil, err
		}
		symbols = append(symbols, elf.Symbol{
			Name:  name,
			Value: value,
			Size:  size,
		})
	}
	return symbols, nil
}
