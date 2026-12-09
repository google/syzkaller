// Copyright 2016 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package symbolizer

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestSymbols(t *testing.T) {
	symbols, err := ReadTextSymbols("testdata/nm.test.out")
	if err != nil {
		t.Fatalf("failed to read symbols: %v", err)
	}
	t.Logf("symbols: %+v", symbols)
	if len(symbols) != 5 {
		t.Fatalf("got %v symbols, want 5", len(symbols))
	}
	{
		s := symbols["barfoo"]
		if len(s) != 1 {
			t.Fatalf("got %v barfoo symbols, want 1", len(s))
		}
		if s[0].Addr != 0x400507 {
			t.Fatalf("bad barfoo address: 0x%x", s[0].Addr)
		}
		if s[0].Size != 0x30 {
			t.Fatalf("bad barfoo size: 0x%x", s[0].Size)
		}
	}
	{
		s := symbols["foobar"]
		if len(s) != 2 {
			t.Fatalf("got %v foobar symbols, want 2", len(s))
		}
		want := []Symbol{
			{
				Addr: 0x4004fa,
				Size: 0xd,
			},
			{
				Addr: 0x4004ed,
				Size: 0xd,
			},
		}
		if !symcmp(want[0], s[0]) && !symcmp(want[0], s[1]) {
			t.Fatalf("foobar symbol %+v not found", want[0])
		}
		if !symcmp(want[1], s[0]) && !symcmp(want[1], s[1]) {
			t.Fatalf("foobar symbol %+v not found", want[1])
		}
	}
}

func symcmp(want, got Symbol) bool {
	if want.Addr != got.Addr {
		return false
	}
	if want.Size != got.Size {
		return false
	}
	return true
}

func buildTestELFCompressedStrtab(t *testing.T, declaredSize uint64, payload []byte) string {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	var strtabData bytes.Buffer
	if err := binary.Write(&strtabData, binary.LittleEndian, elf.Chdr64{
		Type:      uint32(elf.COMPRESS_ZLIB),
		Size:      declaredSize,
		Addralign: 1,
	}); err != nil {
		t.Fatal(err)
	}
	strtabData.Write(zbuf.Bytes())

	shstrtab := []byte("\x00.shstrtab\x00.text\x00.symtab\x00.strtab\x00")
	textData := make([]byte, 16)
	var symtab bytes.Buffer
	// Index 0: STN_UNDEF.
	if err := binary.Write(&symtab, binary.LittleEndian, elf.Sym64{}); err != nil {
		t.Fatal(err)
	}
	// Index 1: symbol "foo" in section 2 (.text).
	if err := binary.Write(&symtab, binary.LittleEndian, elf.Sym64{
		Name:  1,
		Info:  elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC),
		Shndx: 2,
		Value: 0x1000,
		Size:  0x10,
	}); err != nil {
		t.Fatal(err)
	}

	const ehdrSize = 64
	shstrOff := uint64(ehdrSize)
	textOff := shstrOff + uint64(len(shstrtab))
	symtabOff := textOff + uint64(len(textData))
	strtabOff := symtabOff + uint64(symtab.Len())
	shoff := strtabOff + uint64(strtabData.Len())
	pad := (8 - (shoff % 8)) % 8
	shoff += pad

	var out bytes.Buffer
	var ehdr elf.Header64
	copy(ehdr.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	ehdr.Type = uint16(elf.ET_EXEC)
	ehdr.Machine = uint16(elf.EM_X86_64)
	ehdr.Version = uint32(elf.EV_CURRENT)
	ehdr.Shoff = shoff
	ehdr.Ehsize = ehdrSize
	ehdr.Shentsize = 64
	ehdr.Shnum = 5
	ehdr.Shstrndx = 1

	if err := binary.Write(&out, binary.LittleEndian, &ehdr); err != nil {
		t.Fatal(err)
	}
	out.Write(shstrtab)
	out.Write(textData)
	out.Write(symtab.Bytes())
	out.Write(strtabData.Bytes())
	if pad > 0 {
		out.Write(make([]byte, pad))
	}

	shdrs := []elf.Section64{
		{},
		{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: shstrOff, Size: uint64(len(shstrtab)), Addralign: 1},
		{
			Name:      11,
			Type:      uint32(elf.SHT_PROGBITS),
			Flags:     uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR),
			Off:       textOff,
			Size:      uint64(len(textData)),
			Addralign: 16,
		},
		{
			Name:      17,
			Type:      uint32(elf.SHT_SYMTAB),
			Off:       symtabOff,
			Size:      uint64(symtab.Len()),
			Link:      4,
			Addralign: 8,
			Entsize:   24,
		},
		{
			Name:      25,
			Type:      uint32(elf.SHT_STRTAB),
			Flags:     uint64(elf.SHF_COMPRESSED),
			Off:       strtabOff,
			Size:      uint64(strtabData.Len()),
			Addralign: 1,
		},
	}
	for _, s := range shdrs {
		if err := binary.Write(&out, binary.LittleEndian, &s); err != nil {
			t.Fatal(err)
		}
	}

	p := filepath.Join(t.TempDir(), "test.elf")
	if err := os.WriteFile(p, out.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadSymbolsCompressedSectionBounds(t *testing.T) {
	// Valid compressed .strtab within limit works normally.
	validStrtab := []byte("\x00foo\x00")
	validELF := buildTestELFCompressedStrtab(t, uint64(len(validStrtab)), validStrtab)
	syms, err := ReadTextSymbols(validELF)
	if err != nil {
		t.Fatalf("expected valid compressed ELF to parse: %v", err)
	}
	if len(syms["foo"]) != 1 || syms["foo"][0].Addr != 0x1000 || syms["foo"][0].Size != 0x10 {
		t.Fatalf("unexpected symbols: %+v", syms)
	}

	// Declared uncompressed size exceeding limit is rejected without decompressing.
	oversizedELF := buildTestELFCompressedStrtab(t, uint64(maxStrtabSectionSize)+1, validStrtab)
	if _, err := ReadTextSymbols(oversizedELF); err == nil {
		t.Fatalf("expected error for oversized compressed .strtab")
	}

	// Stream expanding past declared compressed size is rejected.
	mismatchedPayload := bytes.Repeat([]byte("a"), 4096)
	mismatchedELF := buildTestELFCompressedStrtab(t, 16, mismatchedPayload)
	if _, err := ReadTextSymbols(mismatchedELF); err == nil {
		t.Fatalf("expected error when compressed stream exceeds declared size")
	}
}
