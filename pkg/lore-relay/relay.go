// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package lorerelay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/google/syzkaller/dashboard/dashapi"
	"github.com/google/syzkaller/pkg/debugtracer"
	"github.com/google/syzkaller/pkg/email"
	"github.com/google/syzkaller/pkg/email/lore"
	"github.com/google/syzkaller/pkg/email/sender"
	"golang.org/x/sync/errgroup"
)

// DashboardClient defines the subset of dashapi.Dashboard required by the relay.
type DashboardClient interface {
	AIReportCommand(req *dashapi.SendExternalCommandReq) (*dashapi.SendExternalCommandResp, error)
	AIPollReport(req *dashapi.PollExternalReportReq) (*dashapi.PollExternalReportResp, error)
	AIConfirmReport(req *dashapi.ConfirmPublishedReq) error
}

// Config holds configuration for the Lore Relay.
type Config struct {
	// DashboardPollInterval is how often to poll the Dashboard for new reports.
	DashboardPollInterval time.Duration `yaml:"dashboard_poll_interval"`
	// LorePollInterval is how often to poll Lore archive.
	LorePollInterval time.Duration `yaml:"lore_poll_interval"`
	// DocsLink is the link to the documentation.
	DocsLink string `yaml:"docs_link"`
	// Tracer is used for debug logging.
	Tracer debugtracer.DebugTracer `yaml:"-"`
	// LoreArchive is an optional mailing list that will be added to Cc on all sent emails.
	LoreArchive string `yaml:"lore_archive"`
	// VerifyDKIM optionally enables checking of incoming emails against their DKIM signatures.
	VerifyDKIM bool `yaml:"verify_dkim"`
}

// Relay orchestrates the flow between Lore and Dashboard.
type Relay struct {
	cfg         *Config
	dash        DashboardClient
	poller      *lore.Poller
	emailSender sender.Sender
	emailChan   chan *lore.PolledEmail
	backoffs    []time.Duration
}

// NewRelay creates a new Relay instance.
func NewRelay(cfg *Config, dash DashboardClient, poller *lore.Poller,
	emailSender sender.Sender) *Relay {
	if cfg.Tracer == nil {
		cfg.Tracer = &debugtracer.NullTracer{}
	}
	if cfg.DashboardPollInterval == 0 {
		cfg.DashboardPollInterval = 30 * time.Second
	}
	if cfg.LorePollInterval == 0 {
		cfg.LorePollInterval = 5 * time.Minute
	}
	emailChan := make(chan *lore.PolledEmail, 16)
	return &Relay{
		cfg:         cfg,
		dash:        dash,
		poller:      poller,
		emailSender: emailSender,
		emailChan:   emailChan,
		backoffs:    []time.Duration{5 * time.Second, 30 * time.Second, 60 * time.Second},
	}
}

func (r *Relay) checkDKIM(raw []byte, author string) error {
	// Extract domain from author email.
	parts := strings.Split(author, "@")
	if len(parts) != 2 {
		return fmt.Errorf("invalid author email: %s", author)
	}
	authorDomain := strings.ToLower(parts[1])

	verifications, err := dkim.Verify(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("dkim check failed to parse: %w", err)
	}
	if len(verifications) == 0 {
		return errors.New("no DKIM signatures found")
	}
	for _, v := range verifications {
		if v.Err == nil && matchDKIMDomain(v.Domain, authorDomain) {
			return nil
		}
	}
	return errors.New("all DKIM signatures failed or mismatched domain")
}

func matchDKIMDomain(dkimDomain, authorDomain string) bool {
	dkimDomain = strings.ToLower(dkimDomain)
	authorDomain = strings.ToLower(authorDomain)
	if dkimDomain == authorDomain {
		return true
	}
	// Google Workspace default DKIM signature: <domain-with-hyphens>.<date>.gappssmtp.com.
	// Any Workspace tenant can get such a signature (and the SMTP relay can be configured
	// to send with any From address), so it only vouches for the domain in its first label.
	// The dots-to-hyphens mapping is lossy, so accept it only for unambiguous domains.
	if strings.Count(authorDomain, ".") != 1 || strings.Contains(authorDomain, "-") {
		return false
	}
	tenant, rest, _ := strings.Cut(dkimDomain, ".")
	date, ok := strings.CutSuffix(rest, ".gappssmtp.com")
	return ok && tenant == strings.ReplaceAll(authorDomain, ".", "-") &&
		date != "" && !strings.Contains(date, ".")
}

// Run starts the relay loop.
func (r *Relay) Run(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		r.cfg.Tracer.Logf("starting lore poller loop")
		return r.poller.Loop(ctx, r.cfg.LorePollInterval, r.emailChan)
	})
	g.Go(func() error {
		r.cfg.Tracer.Logf("starting dashboard poller loop")
		return r.pollDashboard(ctx)
	})
	g.Go(func() error {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case polled := <-r.emailChan:
				if err := r.HandleIncomingEmail(ctx, polled); err != nil {
					log.Printf("failed to handle incoming email: %v", err)
				}
			}
		}
	})

	return g.Wait()
}

func (r *Relay) pollDashboard(ctx context.Context) error {
	ticker := time.NewTicker(r.cfg.DashboardPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := r.PollDashboardOnce(ctx); err != nil {
				log.Printf("failed to poll dashboard: %v", err)
			}
		}
	}
}

// PollDashboardOnce performs a single poll of the dashboard.
// Exported for testing.
func (r *Relay) PollDashboardOnce(ctx context.Context) error {
	r.cfg.Tracer.Logf("polling dashboard for reports")
	resp, err := r.dash.AIPollReport(&dashapi.PollExternalReportReq{Source: dashapi.AIJobSourceLore})
	if err != nil {
		return err
	}
	if resp.Result == nil {
		return nil
	}
	body, err := RenderBody(r.cfg, resp.Result)
	if err != nil {
		return err
	}
	subject := GenerateSubject(resp.Result)
	cc := slices.Clone(resp.Result.Cc)
	to := slices.Clone(resp.Result.To)

	inReplyTo := ""
	if len(resp.Result.Replies) > 0 {
		inReplyTo = resp.Result.Replies[0].ReplyExtID
		// If it's a reply and no patch is attached, GenerateSubject gives an empty subject.
		// We must provide a subject for the email sender.
		if subject == "" {
			subject = "Aggregated Comment Reply"
		}
		var replyAuthors []string
		for _, reply := range resp.Result.Replies {
			if reply.ReplyAuthor != "" {
				replyAuthors = append(replyAuthors, reply.ReplyAuthor)
			}
		}
		to = email.MergeEmailLists(to, replyAuthors)
	}
	if r.cfg.LoreArchive != "" {
		cc = email.MergeEmailLists(cc, []string{r.cfg.LoreArchive})
	}
	cc = email.SubtractEmails(cc, to)
	email := &sender.Email{
		To:        to,
		Cc:        cc,
		Subject:   subject,
		InReplyTo: inReplyTo,
		Body:      []byte(body),
	}
	msgID, err := r.sendEmail(ctx, email)
	if err != nil {
		return err
	}
	return r.dash.AIConfirmReport(&dashapi.ConfirmPublishedReq{
		ReportID:       resp.Result.ID,
		PublishedExtID: msgID,
	})
}

// PollLoreOnce polls the lore archive once and processes all received emails.
func (r *Relay) PollLoreOnce(ctx context.Context) error {
	if err := r.poller.Poll(ctx, r.emailChan); err != nil {
		return err
	}
	for {
		select {
		case polled := <-r.emailChan:
			if err := r.HandleIncomingEmail(ctx, polled); err != nil {
				log.Printf("failed to handle incoming email: %v", err)
			}
		default:
			return nil
		}
	}
}

func (r *Relay) HandleIncomingEmail(ctx context.Context, polled *lore.PolledEmail) error {
	r.cfg.Tracer.Logf("handling incoming email from %s", polled.Email.Author)
	if polled.Email.OwnEmail {
		// Ignore commands in our own emails, while still recording them as comments.
		polled.Email.Commands = nil
	}
	dkimOk := false
	if r.cfg.VerifyDKIM {
		if err := r.checkDKIM(polled.Raw, polled.Email.Author); err != nil {
			r.cfg.Tracer.Logf("DKIM check failed: %v", err)
		} else {
			dkimOk = true
		}
	}
	if r.cfg.VerifyDKIM && !dkimOk && len(polled.Email.Commands) > 0 {
		r.cfg.Tracer.Logf("ignoring commands from %s due to DKIM failure", polled.Email.Author)
		return nil
	}
	reqs, err := extractCommands(polled, dkimOk)
	if err != nil {
		// TODO: for tracked threads we may want to reply with an error (#7199).
		r.cfg.Tracer.Logf("ignoring email %s: %v", polled.Email.MessageID, err)
		return nil
	}
	if len(reqs) == 0 {
		return nil
	}
	if len(reqs) > 1 {
		// TODO: for tracked threads we may want to reply with an error (#7199).
		r.cfg.Tracer.Logf("ignoring email %s: multiple commands in a single message", polled.Email.MessageID)
		return nil
	}
	var resp *dashapi.SendExternalCommandResp
	backoffs := r.backoffs
	for i := 0; ; i++ {
		resp, err = r.dash.AIReportCommand(reqs[0])
		if err == nil {
			break
		}
		if errors.Is(err, dashapi.ErrReportNotFound) {
			return nil // Stay silent.
		}
		if i >= len(backoffs) {
			return fmt.Errorf("API call failed after %d retries: %w", len(backoffs), err)
		}
		r.cfg.Tracer.Logf("API call failed: %v, retrying in %v", err, backoffs[i])
		select {
		case <-time.After(backoffs[i]):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if resp.Error != "" && reqs[0].Comment == nil {
		return r.replyError(ctx, polled, resp.Error)
	}
	return nil
}

func (r *Relay) replyError(ctx context.Context, polled *lore.PolledEmail, errorMsg string) error {
	subj := polled.Email.Subject
	if !strings.HasPrefix(strings.ToLower(subj), "re:") {
		subj = "Re: " + subj
	}
	email := &sender.Email{
		To:        []string{polled.Email.Author},
		Subject:   subj,
		InReplyTo: polled.Email.MessageID,
		Body:      []byte(email.FormReply(polled.Email.Email, fmt.Sprintf("Command failed:\n\n%s\n", errorMsg))),
	}
	_, err := r.sendEmail(ctx, email)
	return err
}

func (r *Relay) sendEmail(ctx context.Context, msg *sender.Email) (string, error) {
	msgID, err := r.emailSender.Send(ctx, msg)
	format := func(list []string) any {
		if len(list) <= 2 {
			return list
		}
		return fmt.Sprintf("[%v, %v, (+%d more)]", list[0], list[1], len(list)-2)
	}
	r.cfg.Tracer.Logf("sent email: Subject: %q, To: %v, Cc: %v, In-Reply-To: %q, Message-ID: %q, err: %v",
		msg.Subject, format(msg.To), format(msg.Cc), msg.InReplyTo, msgID, err)
	if err != nil {
		return "", fmt.Errorf("failed to send email: %w", err)
	}
	return msgID, nil
}
