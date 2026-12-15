// Copyright 2023 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/build"
	"github.com/google/syzkaller/pkg/cover"
	gcsmocks "github.com/google/syzkaller/pkg/gcs/mocks"
	"github.com/google/syzkaller/pkg/mgrconfig"
	"github.com/google/syzkaller/pkg/osutil"
	"github.com/google/syzkaller/pkg/vcs"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type dashapiMock struct {
	mock.Mock
}

func (dm *dashapiMock) BuilderPoll(manager string) (*dashapi.BuilderPollResp, error) {
	args := dm.Called(manager)
	return args.Get(0).(*dashapi.BuilderPollResp), args.Error(1)
}

func (dm *dashapiMock) ClientInfo() (*dashapi.ClientInfoResp, error) {
	args := dm.Called()
	return args.Get(0).(*dashapi.ClientInfoResp), args.Error(1)
}

// We don't care about the methods below for now.
func (dm *dashapiMock) ReportBuildError(req *dashapi.BuildErrorReq) error { return nil }
func (dm *dashapiMock) UploadBuild(build *dashapi.Build) error            { return nil }
func (dm *dashapiMock) LogError(name, msg string, args ...any)            {}
func (dm *dashapiMock) CommitPoll() (*dashapi.CommitPollResp, error)      { return nil, nil }
func (dm *dashapiMock) UploadCommits(commits []dashapi.Commit) error      { return nil }

func TestManagerPollCommits(t *testing.T) {
	// Mock a repository.
	baseDir := t.TempDir()
	repo := vcs.CreateTestRepo(t, baseDir, "")
	var lastCommit *vcs.Commit
	for _, title := range []string{
		"unrelated commit one",
		"commit1 title",
		"unrelated commit two",
		"commit3 title",
		`title with fix

Reported-by: foo+abcd000@bar.com`,
		"unrelated commit three",
	} {
		lastCommit = repo.CommitChange(title)
	}

	vcsRepo, err := vcs.NewRepo(targets.TestOS, targets.TestArch64, baseDir, vcs.OptPrecious)
	if err != nil {
		t.Fatal(err)
	}

	mock := new(dashapiMock)
	mgr := Manager{
		name:   "test-manager",
		dash:   mock,
		repo:   vcsRepo,
		mgrcfg: &ManagerConfig{},
	}

	// Mock BuilderPoll().
	commits := []string{
		"commit1 title",
		"commit2 title",
		"commit3 title",
		"commit4 title",
	}
	// Let's trigger sampling as well.
	for i := range 100 {
		commits = append(commits, fmt.Sprintf("test%d", i))
	}
	mock.On("BuilderPoll", "test-manager").Return(&dashapi.BuilderPollResp{
		PendingCommits: commits,
		ReportEmail:    "foo@bar.com",
	}, nil)

	matches, fixCommits, err := mgr.pollCommits(lastCommit.Hash)
	if err != nil {
		t.Fatal(err)
	}

	foundCommits := map[string]bool{}
	// Call it several more times to catch all commits.
	for range 100 {
		for _, name := range matches {
			foundCommits[name] = true
		}
		matches, _, err = mgr.pollCommits(lastCommit.Hash)
		if err != nil {
			t.Fatal(err)
		}
	}

	var foundCommitsSlice []string
	for title := range foundCommits {
		foundCommitsSlice = append(foundCommitsSlice, title)
	}
	assert.ElementsMatch(t, foundCommitsSlice, []string{
		"commit1 title", "commit3 title",
	})
	assert.Len(t, fixCommits, 1)
	commit := fixCommits[0]
	assert.Equal(t, commit.Title, "title with fix")
	assert.ElementsMatch(t, commit.BugIDs, []string{"abcd000"})
}

func TestUploadCoverReport(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantError string
	}{
		{
			name:   "direct upload ok",
			status: http.StatusOK,
			body:   "<html>coverage</html>",
		},
		{
			name:      "http error",
			status:    http.StatusInternalServerError,
			body:      "failed to parse DWARF\n",
			wantError: "failed to get report: failed to GET /cover, httpStatus 500: failed to parse DWARF",
		},
		{
			name:   "error body truncated",
			status: http.StatusInternalServerError,
			body:   strings.Repeat("x", maxHTTPErrorBodySize+100),
			wantError: "failed to get report: failed to GET /cover, httpStatus 500: " +
				strings.Repeat("x", maxHTTPErrorBodySize),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var coverPath string
			coverServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				coverPath = r.URL.Path
				w.WriteHeader(test.status)
				// Ignore write errors: httpGET closes non-200 bodies after maxHTTPErrorBodySize.
				_, _ = io.WriteString(w, test.body)
			}))
			defer coverServer.Close()

			var uploaded bool
			var uploadedPath, uploadedBody string
			var uploadErr error
			uploadServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				uploaded = true
				uploadedPath = r.URL.Path
				var data []byte
				data, uploadErr = io.ReadAll(r.Body)
				uploadedBody = string(data)
			}))
			defer uploadServer.Close()

			mgr := Manager{
				name: "mgr-name",
				cfg:  &Config{CoverUploadPath: uploadServer.URL},
				managercfg: &mgrconfig.Config{
					HTTP:  coverServer.Listener.Addr().String(),
					Cover: true,
				},
			}

			err := mgr.uploadCoverReport(context.Background())
			// Close servers before reading handler-populated fields for happens-before synchronization.
			coverServer.Close()
			uploadServer.Close()

			assert.Equal(t, "/cover", coverPath)
			if test.wantError != "" {
				require.EqualError(t, err, test.wantError)
				assert.False(t, uploaded)
				return
			}
			require.NoError(t, err)
			require.NoError(t, uploadErr)
			assert.True(t, uploaded)
			assert.Equal(t, "/mgr-name.html", uploadedPath)
			assert.Equal(t, test.body, uploadedBody)
		})
	}
}

func TestUploadCoverJSONLToGCS(t *testing.T) {
	tests := []struct {
		name string

		inputStatus     int
		inputJSONL      string
		inputNameSuffix string

		inputCompress bool
		inputPublish  bool

		wantGCSFileName    string
		wantGCSFileContent string
		wantCompressed     bool
		wantPublish        bool
		wantError          string
	}{
		{
			name:               "upload single object",
			inputJSONL:         "{}",
			wantGCSFileName:    "test-bucket/test-namespace/mgr-name.jsonl",
			wantGCSFileContent: "{}\n",
		},
		{
			name:               "upload single object, compress",
			inputJSONL:         "{}",
			inputCompress:      true,
			wantGCSFileName:    "test-bucket/test-namespace/mgr-name.jsonl",
			wantGCSFileContent: "{}\n",
			wantCompressed:     true,
		},
		{
			name:               "upload single object, publish",
			inputJSONL:         "{}",
			inputPublish:       true,
			wantGCSFileName:    "test-bucket/test-namespace/mgr-name.jsonl",
			wantGCSFileContent: "{}\n",
			wantPublish:        true,
		},
		{
			name:               "upload single object, unique name",
			inputJSONL:         "{}",
			inputNameSuffix:    "-suffix",
			wantGCSFileName:    "test-bucket/test-namespace/mgr-name-suffix.jsonl",
			wantGCSFileContent: "{}\n",
		},

		{
			name:            "upload single object, error",
			inputJSONL:      "{",
			wantGCSFileName: "test-bucket/test-namespace/mgr-name.jsonl",
			wantError:       "callback: cover.ProgramCoverage: unexpected EOF",
		},
		{
			name:        "http error",
			inputStatus: http.StatusInternalServerError,
			inputJSONL:  "failed to parse DWARF\n",
			wantError:   "failed to GET /teststream&jsonl=1, httpStatus 500: failed to parse DWARF",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if test.inputStatus != 0 {
					w.WriteHeader(test.inputStatus)
				}
				w.Write([]byte(test.inputJSONL))
			}))
			defer httpServer.Close()

			testSetverAddrPort, _ := strings.CutPrefix(httpServer.URL, "http://")
			mgr := Manager{
				name: "mgr-name",
				managercfg: &mgrconfig.Config{
					HTTP:  testSetverAddrPort,
					Cover: true,
				},
				mgrcfg: &ManagerConfig{
					DashboardClient: "test-namespace",
				},
			}

			gcsMock := gcsmocks.NewClient(t)
			gotBytes := mockWriteCloser{}

			wantClosedTimes := 0
			if test.wantGCSFileName != "" {
				gcsMock.On("FileWriter", test.wantGCSFileName, "", "").
					Return(&gotBytes, nil).Once()
				gcsMock.On("Close").Return(nil).Once()
				wantClosedTimes = 1
			}
			if test.wantPublish {
				gcsMock.On("Publish", test.wantGCSFileName).
					Return(nil).Once()
			}
			err := mgr.uploadCoverJSONLToGCS(context.Background(), gcsMock,
				"/teststream&jsonl=1",
				"gs://test-bucket",
				uploadOptions{
					nameSuffix: test.inputNameSuffix,
					publish:    test.inputPublish,
					compress:   test.inputCompress,
				},
				func(w io.Writer, dec *json.Decoder) error {
					var v any
					if err := dec.Decode(&v); err != nil {
						return fmt.Errorf("cover.ProgramCoverage: %w", err)
					}
					if err := cover.WriteJSLine(w, &v); err != nil {
						return fmt.Errorf("cover.WriteJSLine: %w", err)
					}
					return nil
				})
			if test.wantError != "" {
				require.EqualError(t, err, test.wantError)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, wantClosedTimes, gotBytes.closedTimes)
			if test.wantCompressed {
				gzReader, err := gzip.NewReader(&gotBytes.buf)
				assert.NoError(t, err)
				defer gzReader.Close()
				plainBytes := mockWriteCloser{}
				_, err = io.Copy(&plainBytes, gzReader)
				assert.NoError(t, err)
				gotBytes = plainBytes
			}
			assert.Equal(t, test.wantGCSFileContent, gotBytes.buf.String())
		})
	}
}

type mockWriteCloser struct {
	buf         bytes.Buffer
	closedTimes int
}

func (m *mockWriteCloser) Write(p []byte) (n int, err error) {
	return m.buf.Write(p)
}

func (m *mockWriteCloser) Close() error {
	m.closedTimes++
	return nil
}

func TestGetNamespace(t *testing.T) {
	mockDash := new(dashapiMock)
	mgr := Manager{
		name: "test-manager",
		dash: mockDash,
	}

	mockDash.On("ClientInfo").Return(&dashapi.ClientInfoResp{Namespace: "dash-namespace"}, nil).Once()
	ns, err := mgr.getNamespace()
	assert.NoError(t, err)
	assert.Equal(t, "dash-namespace", ns)

	mockDash.AssertExpectations(t)
}

func TestIsBuildInfraError(t *testing.T) {
	assert.True(t, isBuildInfraError(&build.InfraError{Title: "ptr"}))
	assert.True(t, isBuildInfraError(build.InfraError{Title: "value"}))
	assert.True(t, isBuildInfraError(fmt.Errorf("wrapped: %w", &build.InfraError{Title: "ptr"})))
	assert.False(t, isBuildInfraError(errors.New("plain")))
	assert.False(t, isBuildInfraError(&build.KernelError{Report: []byte("kernel")}))
	assert.False(t, isBuildInfraError(&osutil.VerboseError{Err: errors.New("make failed")}))
}
