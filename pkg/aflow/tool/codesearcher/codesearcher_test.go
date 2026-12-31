// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package codesearcher

import (
	"path/filepath"
	"testing"

	"github.com/google/syzkaller/pkg/aflow"
	"github.com/google/syzkaller/pkg/codesearch"
	"github.com/stretchr/testify/require"
)

func TestStructLayout(t *testing.T) {
	aflow.TestTool(t, ToolStructLayout,
		createIndex(t),
		structLayoutArgs{
			Name: "struct_in_c_file",
		},
		structLayoutResult{
			Fields: []structLayoutField{
				{Name: "X", OffsetBits: 0, SizeBits: 32},
				{Name: "by_value", OffsetBits: 32, SizeBits: 64},
			},
		},
		``,
	)
}

func TestStructLayoutNonExistent(t *testing.T) {
	aflow.TestTool(t, ToolStructLayout,
		createIndex(t),
		structLayoutArgs{
			Name: "non-existent-name",
		},
		structLayoutResult{},
		`requested entity does not exist`,
	)
}

func TestDefinitionSourceOmitContextFile(t *testing.T) {
	aflow.TestTool(t, ToolDefinitionSource,
		createIndex(t),
		defSourceArgs{
			Name: "open",
		},
		defSourceResult{
			SourceFile: "source0.c",
			SourceCode: `  11:	/*
  12:	 * Comment about open.
  13:	 */
  14:	int open()
  15:	{
  16:		return 0;
  17:	}
`,
		},
		``,
	)
}

func TestDefinitionCommentOmitContextFile(t *testing.T) {
	aflow.TestTool(t, ToolDefinitionComment,
		createIndex(t),
		defCommentArgs{
			Name: "open",
		},
		defCommentResult{
			Kind: "function",
			Comment: `  11:	/*
  12:	 * Comment about open.
  13:	 */
`,
		},
		``,
	)
}

func TestExtractFunctionOuterFunc(t *testing.T) {
	aflow.TestAction(t, ActionExtractFunction, "",
		extractFunctionArgs{
			Index:     createIndex(t).Index,
			OuterFile: "source0.c",
			OuterFunc: "open",
		},
		extractFunctionResult{
			FunctionName: "open",
			FunctionSource: `  11:	/*
  12:	 * Comment about open.
  13:	 */
  14:	int open()
  15:	{
  16:		return 0;
  17:	}
`,
		},
		"",
	)
}

func TestExtractFunctionOuterLine(t *testing.T) {
	aflow.TestAction(t, ActionExtractFunction, "",
		extractFunctionArgs{
			Index:     createIndex(t).Index,
			OuterFile: "source0.c",
			OuterLine: 15,
		},
		extractFunctionResult{
			FunctionName: "open",
			FunctionSource: `  11:	/*
  12:	 * Comment about open.
  13:	 */
  14:	int open()
  15:	{
  16:		return 0;
  17:	}
`,
		},
		"",
	)
}

func TestExtractFunctionFallbackFileLine(t *testing.T) {
	aflow.TestAction(t, ActionExtractFunction, "",
		extractFunctionArgs{
			Index:     createIndex(t).Index,
			OuterFile: "source0.c",
			OuterLine: 1,
			File:      "source0.c",
			Line:      15,
		},
		extractFunctionResult{
			FunctionName: "open",
			FunctionSource: `  11:	/*
  12:	 * Comment about open.
  13:	 */
  14:	int open()
  15:	{
  16:		return 0;
  17:	}
`,
		},
		"",
	)
}

func TestExtractFunctionNotFound(t *testing.T) {
	aflow.TestAction(t, ActionExtractFunction, "",
		extractFunctionArgs{
			Index: createIndex(t).Index,
			File:  "source0.c",
			Line:  1,
		},
		extractFunctionResult{},
		"no function found at line 1 in file source0.c",
	)
}

func TestCheckSymbolsExist(t *testing.T) {
	idx := createIndex(t).Index
	for _, tc := range []struct {
		name    string
		symbols []string
	}{
		{name: "nil", symbols: nil},
		{name: "empty", symbols: []string{}},
		{name: "single", symbols: []string{"open"}},
		{name: "multiple", symbols: []string{"open", "close"}},
		{name: "constprop", symbols: []string{"open.constprop.0"}},
		{name: "isra_part", symbols: []string{"open.isra.0.part.1"}},
		{name: "constprop_cold", symbols: []string{"open.constprop.0.cold"}},
	} {
		t.Run("found/"+tc.name, func(t *testing.T) {
			aflow.TestAction(t, CheckSymbolsExist, "",
				checkSymbolsExistArgs{Index: idx, CheckSymbols: tc.symbols},
				struct{}{}, "",
			)
		})
	}

	failures := []struct {
		name    string
		symbols []string
		wantErr string
	}{
		{
			name:    "trailing_dot",
			symbols: []string{"open."},
			wantErr: `invalid kernel symbol name "open."`,
		},
		{
			name:    "bad_suffix",
			symbols: []string{"open.bad suffix"},
			wantErr: `invalid kernel symbol name "open.bad suffix"`,
		},
		{
			name:    "empty_element",
			symbols: []string{""},
			wantErr: `invalid kernel symbol name ""`,
		},
		{
			name:    "nonexistent",
			symbols: []string{"no_such_func"},
			wantErr: `symbol "no_such_func" not found in kernel index`,
		},
		{
			name:    "second_missing",
			symbols: []string{"open", "no_such_func"},
			wantErr: `symbol "no_such_func" not found in kernel index`,
		},
		{
			name:    "struct_name",
			symbols: []string{"struct_in_c_file"},
			wantErr: `symbol "struct_in_c_file" not found in kernel index`,
		},
	}
	for _, tc := range failures {
		t.Run("fail/"+tc.name, func(t *testing.T) {
			aflow.TestAction(t, CheckSymbolsExist, "",
				checkSymbolsExistArgs{Index: idx, CheckSymbols: tc.symbols},
				struct{}{}, tc.wantErr,
			)
			_, err := checkSymbolsExist(aflow.NewTestContext(t),
				checkSymbolsExistArgs{Index: idx, CheckSymbols: tc.symbols})
			require.True(t, aflow.IsFlowError(err), "expected FlowError for %q, got %v", tc.symbols, err)
		})
	}
}

func createIndex(t *testing.T) prepareResult {
	return prepareResult{
		Index: index{codesearch.NewTestIndex(t, filepath.FromSlash("../../../codesearch/testdata"))},
	}
}
