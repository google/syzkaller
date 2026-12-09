// Copyright 2016 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package symbolizer

import (
	"bytes"
	"cmp"
	"debug/elf"
	"fmt"
	"io"
	"slices"
)

const (
	maxSymtabSectionSize int64 = 64 << 20 // 64 MiB (~2.8M ELF64 symbols)
	maxStrtabSectionSize int64 = 64 << 20 // 64 MiB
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

func load(bin string, text bool) ([]elf.Symbol, error) {
	file, err := elf.Open(bin)
	if err != nil {
		return nil, fmt.Errorf("failed to open ELF file %v: %w", bin, err)
	}
	defer file.Close()
	allSymbols, err := readBoundedSymbols(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read ELF symbols: %w", err)
	}
	var symbols []elf.Symbol
	for _, symb := range allSymbols {
		if symb.Size == 0 || symb.Section < 0 || int(symb.Section) >= len(file.Sections) {
			continue
		}
		sect := file.Sections[symb.Section]
		isText := sect.Type == elf.SHT_PROGBITS &&
			sect.Flags&elf.SHF_ALLOC != 0 &&
			sect.Flags&elf.SHF_EXECINSTR != 0
		// Note: x86_64 vmlinux .rodata is marked as writable and according to flags it looks like .data,
		// so we look at the name.
		if text && !isText || !text && sect.Name != ".rodata" {
			continue
		}
		symbols = append(symbols, symb)
	}
	return symbols, nil
}

func readBoundedELFSection(sec *elf.Section, limit int64) ([]byte, error) {
	if sec.Size > uint64(limit) {
		return nil, fmt.Errorf("ELF section %q size %d exceeds limit %d", sec.Name, sec.Size, limit)
	}
	readLimit := limit
	if sec.Flags&elf.SHF_COMPRESSED != 0 && int64(sec.Size) < readLimit {
		readLimit = int64(sec.Size)
	}
	data, err := io.ReadAll(io.LimitReader(sec.Open(), readLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > readLimit {
		return nil, fmt.Errorf("ELF section %q exceeds limit %d", sec.Name, readLimit)
	}
	return data, nil
}

func readBoundedSymbols(file *elf.File) ([]elf.Symbol, error) {
	symSec := file.SectionByType(elf.SHT_SYMTAB)
	if symSec == nil {
		return nil, elf.ErrNoSymbols
	}
	if symSec.Link == 0 || int(symSec.Link) >= len(file.Sections) {
		return nil, fmt.Errorf("invalid symbol string table index %d", symSec.Link)
	}
	strSec := file.Sections[symSec.Link]

	symData, err := readBoundedELFSection(symSec, maxSymtabSectionSize)
	if err != nil {
		return nil, err
	}
	strData, err := readBoundedELFSection(strSec, maxStrtabSectionSize)
	if err != nil {
		return nil, err
	}

	var shndxData []byte
	if shndxSec := file.SectionByType(elf.SHT_SYMTAB_SHNDX); shndxSec != nil {
		shndxData, err = readBoundedELFSection(shndxSec, maxSymtabSectionSize)
		if err != nil {
			return nil, err
		}
	}

	var entrySize int
	switch file.Class {
	case elf.ELFCLASS64:
		entrySize = elf.Sym64Size
	case elf.ELFCLASS32:
		entrySize = elf.Sym32Size
	default:
		return nil, fmt.Errorf("unsupported ELF class %v", file.Class)
	}
	if len(symData)%entrySize != 0 {
		return nil, fmt.Errorf("length of symbol section is not a multiple of %d", entrySize)
	}
	if len(symData) <= entrySize {
		return nil, nil
	}

	bo := file.ByteOrder
	count := len(symData)/entrySize - 1
	symbols := make([]elf.Symbol, 0, count)
	for idx := 1; idx <= count; idx++ {
		off := idx * entrySize
		var (
			nameOff uint32
			sym     elf.Symbol
		)
		if file.Class == elf.ELFCLASS64 {
			nameOff = bo.Uint32(symData[off : off+4])
			sym.Info = symData[off+4]
			sym.Other = symData[off+5]
			sym.Section = elf.SectionIndex(bo.Uint16(symData[off+6 : off+8]))
			sym.Value = bo.Uint64(symData[off+8 : off+16])
			sym.Size = bo.Uint64(symData[off+16 : off+24])
		} else {
			nameOff = bo.Uint32(symData[off : off+4])
			sym.Value = uint64(bo.Uint32(symData[off+4 : off+8]))
			sym.Size = uint64(bo.Uint32(symData[off+8 : off+12]))
			sym.Info = symData[off+12]
			sym.Other = symData[off+13]
			sym.Section = elf.SectionIndex(bo.Uint16(symData[off+14 : off+16]))
		}
		if sym.Section == elf.SHN_XINDEX && len(shndxData) >= (idx+1)*4 {
			sym.Section = elf.SectionIndex(bo.Uint32(shndxData[idx*4 : (idx+1)*4]))
		}
		name, _ := elfString(strData, int(nameOff))
		sym.Name = name
		symbols = append(symbols, sym)
	}
	return symbols, nil
}

func elfString(section []byte, start int) (string, bool) {
	if start < 0 || start >= len(section) {
		return "", false
	}
	end := bytes.IndexByte(section[start:], 0)
	if end < 0 {
		return "", false
	}
	return string(section[start : start+end]), true
}
