// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Package lorerelay relays commands between lore mailing lists and syzkaller dashboard.
package lorerelay

import (
	"fmt"
	"strings"

	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/email/lore"
)

// extractCommands converts parsed email commands into Dashboard API requests.
func extractCommands(polled *lore.PolledEmail, dkimOk bool) ([]*dashapi.SendExternalCommandReq, error) {
	var reqs []*dashapi.SendExternalCommandReq

	if !polled.Email.OwnEmail {
		for _, cmd := range polled.Email.Commands {
			req := &dashapi.SendExternalCommandReq{
				Source:       dashapi.AIJobSourceLore,
				RootExtID:    polled.RootMessageID,
				MessageExtID: polled.Email.MessageID,
				Author:       polled.Email.Author,
				AuthorName:   polled.Email.AuthorName,
				Cc:           polled.Email.Cc,
				DKIM:         dkimOk,
			}

			switch cmd.Command {
			case email.CmdUpstream:
				req.Upstream = &dashapi.UpstreamCommand{}
				reqs = append(reqs, req)
			case email.CmdReject:
				req.Reject = &dashapi.RejectCommand{
					Reason: polled.Email.Body,
				}
				reqs = append(reqs, req)
			case email.CmdUnreject:
				req.Unreject = &dashapi.UnrejectCommand{}
				reqs = append(reqs, req)
			case email.CmdHold:
				req.Hold = &dashapi.HoldCommand{}
				req.Comment = commandComment(polled)
				reqs = append(reqs, req)
			case email.CmdUnhold:
				req.Unhold = &dashapi.UnholdCommand{}
				req.Comment = commandComment(polled)
				reqs = append(reqs, req)
			default:
				return nil, fmt.Errorf("unsupported command: %s", cmd.Str)
			}
		}
	}

	if len(reqs) == 0 && polled.Email.Body != "" {
		reqs = append(reqs, &dashapi.SendExternalCommandReq{
			Source:       dashapi.AIJobSourceLore,
			RootExtID:    polled.RootMessageID,
			MessageExtID: polled.Email.MessageID,
			Author:       polled.Email.Author,
			AuthorName:   polled.Email.AuthorName,
			Cc:           polled.Email.Cc,
			OwnEmail:     polled.Email.OwnEmail,
			DKIM:         dkimOk,
			Comment: &dashapi.CommentCommand{
				Subject: polled.Email.Subject,
				Body:    polled.Email.Body,
			},
		})
	}

	return reqs, nil
}

// commandComment returns the review comment that accompanies a command that is otherwise not related
// to the review (e.g. #syz hold), or nil if the email contains nothing but commands and quoted text.
// The commands are removed from the comment: they are not a feedback that needs to be addressed.
func commandComment(polled *lore.PolledEmail) *dashapi.CommentCommand {
	var body strings.Builder
	hasText, signature := false, false
	for line := range strings.Lines(polled.Email.Body) {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#syz") {
			continue
		}
		if strings.TrimRight(line, "\r\n") == "-- " {
			signature = true
		}
		// Quoted text, the "On ..., X wrote:" line before it, and the signature are not a review.
		if trimmed != "" && !signature && !strings.HasPrefix(trimmed, ">") && !strings.HasSuffix(trimmed, "wrote:") {
			hasText = true
		}
		body.WriteString(line)
	}
	if !hasText {
		return nil
	}
	return &dashapi.CommentCommand{
		Subject: polled.Email.Subject,
		Body:    body.String(),
	}
}
