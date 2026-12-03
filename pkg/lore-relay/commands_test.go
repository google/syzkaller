// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package lorerelay

import (
	"testing"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/email/lore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// nolint: dupl
func TestMapCommands(t *testing.T) {
	tests := []struct {
		name    string
		polled  *lore.PolledEmail
		want    []*dashapi.SendExternalCommandReq
		wantErr string
	}{
		{
			name: "upstream",
			polled: &lore.PolledEmail{
				RootMessageID: "<root@id>",
				Email: &lore.Email{
					Email: &email.Email{
						MessageID: "<msg@id>",
						Author:    "user@example.com",
						Commands: []*email.SingleCommand{
							{Command: email.CmdUpstream},
						},
					},
				},
			},
			want: []*dashapi.SendExternalCommandReq{
				{
					Source:       dashapi.AIJobSourceLore,
					RootExtID:    "<root@id>",
					MessageExtID: "<msg@id>",
					Author:       "user@example.com",
					Upstream:     &dashapi.UpstreamCommand{},
				},
			},
		},
		{
			name: "reject",
			polled: &lore.PolledEmail{
				RootMessageID: "<root@id>",
				Email: &lore.Email{
					Email: &email.Email{
						MessageID: "<msg@id>",
						Author:    "user@example.com",
						Body:      "some reason",
						Commands: []*email.SingleCommand{
							{Command: email.CmdReject},
						},
					},
				},
			},
			want: []*dashapi.SendExternalCommandReq{
				{
					Source:       dashapi.AIJobSourceLore,
					RootExtID:    "<root@id>",
					MessageExtID: "<msg@id>",
					Author:       "user@example.com",
					Reject:       &dashapi.RejectCommand{Reason: "some reason"},
				},
			},
		},
		{
			name: "unreject",
			polled: &lore.PolledEmail{
				RootMessageID: "<root@id>",
				Email: &lore.Email{
					Email: &email.Email{
						MessageID: "<msg@id>",
						Author:    "user@example.com",
						Commands: []*email.SingleCommand{
							{Command: email.CmdUnreject},
						},
					},
				},
			},
			want: []*dashapi.SendExternalCommandReq{
				{
					Source:       dashapi.AIJobSourceLore,
					RootExtID:    "<root@id>",
					MessageExtID: "<msg@id>",
					Author:       "user@example.com",
					Unreject:     &dashapi.UnrejectCommand{},
				},
			},
		},
		{
			name: "own email with command",
			polled: &lore.PolledEmail{
				RootMessageID: "<root@id>",
				Email: &lore.Email{
					Email: &email.Email{
						MessageID: "<msg@id>",
						Author:    "syzbot@example.com",
						Subject:   "Re: [PATCH] fix",
						Body:      "#syz upstream\n",
						OwnEmail:  true,
						Commands: []*email.SingleCommand{
							{Command: email.CmdUpstream},
						},
					},
				},
			},
			want: []*dashapi.SendExternalCommandReq{
				{
					Source:       dashapi.AIJobSourceLore,
					RootExtID:    "<root@id>",
					MessageExtID: "<msg@id>",
					Author:       "syzbot@example.com",
					OwnEmail:     true,
					Comment: &dashapi.CommentCommand{
						Subject: "Re: [PATCH] fix",
						Body:    "#syz upstream\n",
					},
				},
			},
		},
		{
			name: "hold and unhold",
			polled: &lore.PolledEmail{
				RootMessageID: "<root@id>",
				Email: &lore.Email{
					Email: &email.Email{
						MessageID: "<msg@id>",
						Author:    "user@example.com",
						Commands: []*email.SingleCommand{
							{Command: email.CmdHold},
							{Command: email.CmdUnhold},
						},
					},
				},
			},
			want: []*dashapi.SendExternalCommandReq{
				{
					Source:       dashapi.AIJobSourceLore,
					RootExtID:    "<root@id>",
					MessageExtID: "<msg@id>",
					Author:       "user@example.com",
					Hold:         &dashapi.HoldCommand{},
				},
				{
					Source:       dashapi.AIJobSourceLore,
					RootExtID:    "<root@id>",
					MessageExtID: "<msg@id>",
					Author:       "user@example.com",
					Unhold:       &dashapi.UnholdCommand{},
				},
			},
		},
		{
			name: "unsupported command",
			polled: &lore.PolledEmail{
				RootMessageID: "<root@id>",
				Email: &lore.Email{
					Email: &email.Email{
						MessageID: "<msg@id>",
						Author:    "user@example.com",
						Commands: []*email.SingleCommand{
							{Command: email.CmdFix, Str: "fix"},
						},
					},
				},
			},
			wantErr: "unsupported command: fix",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractCommands(tc.polled, false)
			if tc.wantErr != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				assert.Nil(t, got)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.want, got)
			}
		})
	}
}

func TestHoldWithComment(t *testing.T) {
	tests := []struct {
		name string
		body string
		want *dashapi.CommentCommand
	}{
		{
			name: "only command",
			body: "#syz hold\n",
		},
		{
			name: "quoted text and signature",
			body: `#syz hold

On Mon, 1 Jan 2026, syzbot wrote:
> the patch
>
-- 
John
`,
		},
		{
			name: "review",
			body: `On Mon, 1 Jan 2026, syzbot wrote:
> the patch

#syz hold

The locking is wrong here.
`,
			want: &dashapi.CommentCommand{
				Subject: "Re: [PATCH] fix",
				Body: `On Mon, 1 Jan 2026, syzbot wrote:
> the patch


The locking is wrong here.
`,
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractCommands(&lore.PolledEmail{
				RootMessageID: "<root@id>",
				Email: &lore.Email{
					Email: &email.Email{
						MessageID: "<msg@id>",
						Author:    "user@example.com",
						Subject:   "Re: [PATCH] fix",
						Body:      tc.body,
						Commands:  []*email.SingleCommand{{Command: email.CmdHold}},
					},
				},
			}, false)
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.NotNil(t, got[0].Hold)
			assert.Equal(t, tc.want, got[0].Comment)
		})
	}
}
