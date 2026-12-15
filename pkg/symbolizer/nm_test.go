// Copyright 2016 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package symbolizer

import (
	"debug/elf"
	"testing"

	"github.com/stretchr/testify/require"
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

func TestCheckSymbolSections(t *testing.T) {
	makeFile := func(symName, strName string, symFlags elf.SectionFlag, symSize, strSize uint64, link uint32) *elf.File {
		symHdr := elf.SectionHeader{
			Name:  symName,
			Type:  elf.SHT_SYMTAB,
			Flags: symFlags,
			Size:  symSize,
			Link:  link,
		}
		strHdr := elf.SectionHeader{
			Name: strName,
			Type: elf.SHT_STRTAB,
			Size: strSize,
		}
		return &elf.File{
			Sections: []*elf.Section{
				{},
				{SectionHeader: symHdr},
				{SectionHeader: strHdr},
			},
		}
	}
	_, _, _, err := checkSymbolSections(makeFile(".symtab", ".strtab", 0, 1024, 1024, 2))
	require.NoError(t, err)
	_, _, _, err = checkSymbolSections(makeFile(".symtab", ".strtab", elf.SHF_COMPRESSED, 1024, 1024, 2))
	require.Error(t, err)
	_, _, _, err = checkSymbolSections(makeFile(".zdebug_symtab", ".strtab", 0, 1024, 1024, 2))
	require.Error(t, err)
	_, _, _, err = checkSymbolSections(makeFile(".symtab", ".zdebug_strtab", 0, 1024, 1024, 2))
	require.Error(t, err)
	_, _, _, err = checkSymbolSections(makeFile(".symtab", ".strtab", 0, maxSymbolSectionSize+1, 1024, 2))
	require.Error(t, err)
	_, _, _, err = checkSymbolSections(makeFile(".symtab", ".strtab", 0, 1024, maxSymbolSectionSize+1, 2))
	require.Error(t, err)
	// High-bit Link value must fail cleanly even on 32-bit platforms.
	_, _, _, err = checkSymbolSections(makeFile(".symtab", ".strtab", 0, 1024, 1024, 0xffffffff))
	require.Error(t, err)
}

func TestReadBoundedString(t *testing.T) {
	strData := []byte("\x00hello\x00world\x00")
	budget := int64(12)
	s, err := readBoundedString(strData, 1, &budget)
	require.NoError(t, err)
	require.Equal(t, "hello", s)
	s, err = readBoundedString(strData, 1, &budget)
	require.NoError(t, err)
	require.Equal(t, "hello", s)
	// Budget is now exhausted; repeated offset must error instead of amplifying memory/CPU.
	_, err = readBoundedString(strData, 1, &budget)
	require.Error(t, err)

	budget = 64
	_, err = readBoundedString([]byte("unterminated"), 0, &budget)
	require.Error(t, err)
	_, err = readBoundedString(strData, 99, &budget)
	require.Error(t, err)
}
