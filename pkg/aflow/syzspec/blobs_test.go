// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package syzspec

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBlobPlaceholders(t *testing.T) {
	var store BlobStore
	input := `syz_mount_image$btrfs(&AUTO='btrfs\x00', &AUTO='./file0\x00', 0x0, &AUTO, 0x1, AUTO, &AUTO="$` +
		`eJzs3W2MXFX9B/Azs9tt2f8/ZosBAV/ULpCgpLRsLLpUdgcSiqSBTAAToEALWqG2` +
		`PENQHsJQCVqxYbVWUwOKbCIuQWgTbSUUGWEp2LRhu4AWi1QUFUJAI1LQQjTcuWd2` +
		`5s7O7gZDW+DzaWbOPfM759xzLzdh+uI7DQ==")`

	// Test ReplaceBlobs.
	replaced := store.ReplaceBlobs(input)
	// The length of the output should be much smaller.
	require.Less(t, len(replaced), len(input))
	require.Contains(t, replaced, "$BLOB_")
	require.NotContains(t, replaced, "$eJ")

	// Test RestoreBlobs.
	restored := store.RestoreBlobs(replaced)
	require.Equal(t, input, restored)
}

func TestMultipleBlobs(t *testing.T) {
	var store BlobStore
	input := `syz_mount_image$btrfs(&AUTO="$` +
		`eJzs3W2MXFX9B/Azs9tt2f8/ZosBAV/ULpCgpLRsLLpUdgcSiqSBTAAToEALWqG2` +
		`PENQHsJQCVqxYbVWUwOKbCIuQWgTbSUUGWEp2LRhu4AWi1QUFUJAI1LQQjTcuWd2` +
		`5s7O7gZDW+DzaWbOPfM759xzLzdh+uI7DQ==")
syz_mount_image$f2fs(&AUTO="$` +
		`eJzs3D9vG2UcB/DfNbQCWkqEGNh4JEByJGKd7aSCskRUVQdIFdEyMji2Y7lN7ChO` +
		`nNCJhT8vgg0m3gMvgI2lQ98BEhsSS4UE8t0FoYqhgInB+Xyku+/dc9ffc491y+9U` +
		`JYBzazn9/FMWV+O5iFiKiCsRxXFWbYWNMl6JiFcj4sIftqwa/33gUkQ8HxFXp8XL` +
		`mll16atvP/vo6x/ee+PLb75byr/4/Mf5rRqYt9cjYm+/PD7eK3PUL/NeNd6eDIrc` +
		`W5tUWV7Yu1+dj8o87m0XFY7bp/e1i2z1y/tH+0fjae7stjvT7A92ivH9YTnheNI/` +
		`rVP8g3vtg+K829sucjAeFdl/UD7XSZUPxodlnW5V7+OifBwenmY53jvplevZv19k` +
		`Z3hYjZd1R93eyTQnVVbTRXf77/++/xfvD4ZHJ2nSOxgPRsO0Xm/k9Xz1oHNtNc8b` +
		`b7dW+932Tudar7nWbe+spVpvYzzaXUm1fqeTardu3FhJjbzerOdvplu3P0y73VSb` +
		`5ruD4dHhYHe8kpr11nq9sZJea6Q7m1tp64ObNze37qbN0TDdHk1SK0+N1vX15vXW` +
		`2nrzt3UzJu59Z+p7IznY8F4gQD+Mv0/MA/6f/1/6H/P/fq1b/wjXi==")`

	replaced := store.ReplaceBlobs(input)
	require.Contains(t, replaced, "$BLOB_")

	restored := store.RestoreBlobs(replaced)
	require.Equal(t, input, restored)
}

func TestNonCompressedBase64Blob(t *testing.T) {
	var store BlobStore
	// Non-compressed base64 blob >= 128 chars.
	nonCompressedB64 := `"$SGVsbG8gV29ybGQhIFRoaXMgaXMgYSB0ZXN0IG9mIGEgbm9uLWNvbXByZXNzZWQg` +
		`YmFzZTY0IGJsb2IgdGhhdCBpcyBsb25nIGVub3VnaCB0byBleGNlZWQgdGhlIDEyOCBjaGFyYWN0ZXIgdGhyZXNob2xkLi4u"`
	input := `syz_mount_image$ext4(&AUTO=` + nonCompressedB64 + `)`

	replaced := store.ReplaceBlobs(input)
	require.Contains(t, replaced, "$BLOB_")
	require.NotContains(t, replaced, "SGVsbG8gV29ybGQh")

	restored := store.RestoreBlobs(replaced)
	require.Equal(t, input, restored)
}

func TestShortStringNotReplaced(t *testing.T) {
	var store BlobStore
	// String shorter than minBlobLen (128) should be kept as-is.
	input := `syz_mount_image$btrfs(&AUTO='btrfs\x00', &AUTO="./short_file_path\x00")`
	replaced := store.ReplaceBlobs(input)
	require.Equal(t, input, replaced)
}

func TestZeroValueBlobStore(t *testing.T) {
	var store BlobStore
	input := `syz_mount_image$btrfs(&AUTO="$` +
		`eJzs3W2MXFX9B/Azs9tt2f8/ZosBAV/ULpCgpLRsLLpUdgcSiqSBTAAToEALWqG2` +
		`PENQHsJQCVqxYbVWUwOKbCIuQWgTbSUUGWEp2LRhu4AWi1QUFUJAI1LQQjTcuWd2` +
		`5s7O7gZDW+DzaWbOPfM759xzLzdh+uI7DQ==")`

	// Should work safely with empty/nil map on RestoreBlobs.
	require.Equal(t, "unrelated text", store.RestoreBlobs("unrelated text"))

	// Should lazily initialize on ReplaceBlobs.
	replaced := store.ReplaceBlobs(input)
	require.Contains(t, replaced, "$BLOB_")

	restored := store.RestoreBlobs(replaced)
	require.Equal(t, input, restored)
}

func TestSingleQuotedDoubleQuoteDoesNotDesyncBlobs(t *testing.T) {
	var store BlobStore
	// Regression test: an escaped double quote inside a single-quoted syzlang
	// literal (as seen in syz_mount_image$ntfs3) must not desynchronize matching
	// of subsequent large double-quoted ANYBLOB / compressed base64 blobs.
	anyHex := `"77696e646f77735f6e616d65732c61636c2c6e6f68696464656e2c696f636861727365743d63703733372c` +
		`7370617273652c646973636172642c77696e646f77735f6e616d65732c00"`
	imgBlob := `"$eJzs3W2MXFX9B/Azs9tt2f8/ZosBAV/ULpCgpLRsLLpUdgcSiqSBTAAToEALWqG2` +
		`PENQHsJQCVqxYbVWUwOKbCIuQWgTbSUUGWEp2LRhu4AWi1QUFUJAI1LQQjTcuWd2` +
		`5s7O7gZDW+DzaWbOPfM759xzLzdh+uI7DQ=="`
	input := `syz_mount_image$ntfs3(&(0x7f0000000000), &(0x7f0000000040)='\x13\xbe\"\x06\x00', 0x0, ` +
		`&(0x7f00000000c0)=ANY=[@ANYBLOB=` + anyHex + `], 0x8, 0x1f7a6, &(0x7f0000021940)=` + imgBlob + `)`

	replaced := store.ReplaceBlobs(input)
	assert.NotContains(t, replaced, "$eJzs3W2M")
	assert.NotContains(t, replaced, "77696e646f77735f")
	assert.Contains(t, replaced, `'\x13\xbe\"\x06\x00'`)
	assert.Contains(t, replaced, `], 0x8, 0x1f7a6, &(0x7f0000021940)=`)
	assert.Equal(t, 2, strings.Count(replaced, "$BLOB_"))
	assert.Less(t, len(replaced), len(input))

	restored := store.RestoreBlobs(replaced)
	assert.Equal(t, input, restored)
}

func TestUnmatchedQuotesAcrossLinesDoNotSwallowBlobs(t *testing.T) {
	imgBlob := `"$eJzs3W2MXFX9B/Azs9tt2f8/ZosBAV/ULpCgpLRsLLpUdgcSiqSBTAAToEALWqG2` +
		`PENQHsJQCVqxYbVWUwOKbCIuQWgTbSUUGWEp2LRhu4AWi1QUFUJAI1LQQjTcuWd2` +
		`5s7O7gZDW+DzaWbOPfM759xzLzdh+uI7DQ=="`

	for _, tc := range []struct {
		name    string
		comment string
	}{
		{name: "single quote", comment: "# don't skip the blob on the next line"},
		{name: "double quote", comment: `# stray " in comment`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var store BlobStore
			input := tc.comment + "\n" +
				`syz_mount_image$btrfs(&AUTO=` + imgBlob + `, &AUTO='btrfs\x00')` + "\n"

			replaced := store.ReplaceBlobs(input)
			require.NotContains(t, replaced, "$eJzs3W2M")
			require.Contains(t, replaced, "$BLOB_")
			require.Contains(t, replaced, tc.comment)
			require.Contains(t, replaced, `'btrfs\x00'`)

			restored := store.RestoreBlobs(replaced)
			require.Equal(t, input, restored)
		})
	}
}

func TestReplaceStringLiterals(t *testing.T) {
	longSingle := `'` + strings.Repeat("x", minBlobLen+16) + `'`
	tests := []struct {
		name        string
		input       string
		wantOutput  string
		wantMatches []string
	}{
		{
			name:        "single-quoted escapes and embedded double quote",
			input:       `a='foo\\', b='x\'y"z', c="hello"`,
			wantOutput:  `a='foo\\', b='x\'y"z', c=<R>`,
			wantMatches: []string{`"hello"`},
		},
		{
			name:        "long single-quoted literal skipped",
			input:       `a=` + longSingle + `, b="hi"`,
			wantOutput:  `a=` + longSingle + `, b=<R>`,
			wantMatches: []string{`"hi"`},
		},
		{
			name:        "multiline adjacent double-quoted sequence",
			input:       "memcpy(p, \"aaa\"\n  \"bbb\"\n  \"ccc\", 9);",
			wantOutput:  `memcpy(p, <R>, 9);`,
			wantMatches: []string{"\"aaa\"\n  \"bbb\"\n  \"ccc\""},
		},
		{
			name:        "empty literals",
			input:       `a='', b=""`,
			wantOutput:  `a='', b=<R>`,
			wantMatches: []string{`""`},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotMatches []string
			gotOutput := ReplaceStringLiterals(tc.input, func(match string) string {
				gotMatches = append(gotMatches, match)
				return "<R>"
			})
			assert.Equal(t, tc.wantOutput, gotOutput)
			assert.Equal(t, tc.wantMatches, gotMatches)
		})
	}
}
