package milter

import (
	"context"
	"errors"
	"strings"

	"github.com/PhilAnderson1/MilterGuard/internal/attachment"
	"github.com/PhilAnderson1/MilterGuard/internal/message"
	"github.com/PhilAnderson1/MilterGuard/internal/stores"
)

type attachmentPolicyResult struct {
	handled       bool
	cancelled     bool
	ipStrike      bool
	proposed      action
	path          string
	detection     string
	err           error
	rejectMessage string
}

const invalidMIMERejectMessage = "Message rejected because it has an invalid MIME structure and cannot be safely inspected"

func (s *attachmentPolicyService) enabled() bool {
	return s != nil && s.scanner != nil
}

func (ss *session) applyAttachments(ctx context.Context) (bool, bool) {
	result := ss.deps.attachments.evaluate(ctx, ss.message)
	if !result.handled {
		return false, true
	}
	if result.cancelled {
		return true, false
	}
	if result.err != nil && result.proposed == actionAccept {
		ss.deps.log.WarnContext(ctx, "attachment inspection incomplete; continuing with AI analysis",
			"message_id", ss.message.Header("Message-ID"), "error", result.err)
		return false, true
	}
	return true, ss.finishAttachmentDecision(ctx, result.proposed, result.path, result.detection, result.err, result.rejectMessage, result.ipStrike)
}

// evaluate runs the attachment scanner under its concurrency limit and maps
// findings or incomplete inspection to the configured deterministic action.
func (s *attachmentPolicyService) evaluate(ctx context.Context, msg *message.Message) attachmentPolicyResult {
	if !s.enabled() {
		return attachmentPolicyResult{}
	}
	if msg.MIMEHeadersTruncated {
		if !s.cfg.BlockExecutables && !s.cfg.DetectOfficeVBA && !s.cfg.RejectOLEObjects {
			return attachmentPolicyResult{}
		}
		return attachmentPolicyResult{
			handled: true, proposed: invalidMIMEConfiguredAction(s.cfg.InvalidMIMEAction), path: "message",
			detection: "invalid MIME structure", err: errors.New("structural MIME header exceeds the safe parsing limit"),
			rejectMessage: invalidMIMERejectMessage,
		}
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return attachmentPolicyResult{handled: true, cancelled: true, err: ctx.Err()}
	}
	finding, scanErr := s.scanner.ScanContext(
		ctx,
		msg.FirstHeader("Content-Type"),
		msg.FirstHeader("Content-Transfer-Encoding"),
		msg.FirstHeader("Content-Disposition"),
		msg.BodyBytes(),
	)
	if finding != nil {
		return attachmentPolicyResult{handled: true, ipStrike: !finding.TypeMismatch, proposed: actionReject, path: finding.Path, detection: finding.Detection}
	}
	if !s.cfg.BlockExecutables && !s.cfg.DetectOfficeVBA && !s.cfg.RejectOLEObjects {
		return attachmentPolicyResult{}
	}
	if scanErr == nil && msg.BodyTruncated {
		scanErr = errors.New("message body was truncated before attachment inspection completed")
	}
	if scanErr == nil {
		return attachmentPolicyResult{}
	}
	actionName := s.cfg.UnscannableAction
	var typedError *attachment.ScanError
	if errors.As(scanErr, &typedError) {
		if typedError.Malformed {
			return attachmentPolicyResult{
				handled: true, proposed: invalidMIMEConfiguredAction(s.cfg.InvalidMIMEAction), path: attachmentErrorPath(scanErr),
				detection: "invalid MIME structure", err: scanErr,
				rejectMessage: invalidMIMERejectMessage,
			}
		}
		if typedError.Encrypted {
			actionName = s.cfg.EncryptedArchiveAction
		}
	}
	proposed := attachmentConfiguredAction(actionName)
	return attachmentPolicyResult{
		handled: true, proposed: proposed, path: attachmentErrorPath(scanErr),
		detection: "attachment inspection incomplete", err: scanErr,
	}
}

// finishAttachmentDecision applies operating mode, writes any accepted-message
// headers, records deterministic rejections, and sends the Milter response.
func (ss *session) finishAttachmentDecision(ctx context.Context, proposed action, path, detection string, scanErr error, rejectMessage string, ipStrike bool) bool {
	selected := selectActionForMode(proposed, ss.deps.mode)
	if rejectMessage == "" {
		rejectMessage = ss.deps.attachments.cfg.RejectMessage
	}
	response := responseForAction(selected, rejectMessage)
	var err error
	if selected == actionAccept {
		if proposed != actionAccept && ss.deps.filtering.AddEmailHeaders {
			if scanErr != nil {
				err = ss.writeClassificationHeaders("unavailable", nil, acceptModeAction)
			} else {
				err = ss.replaceResultHeaders([][2]string{
					{classificationHeader, "not-scanned"},
					{confidenceHeader, "unavailable"},
					{actionHeader, acceptModeAction},
					{policyHeader, "prohibited-attachment"},
				})
			}
		} else {
			err = ss.writeAcceptedResultHeaders(nil)
		}
	}
	if err == nil {
		if selected == actionAccept {
			err = ss.writePolicyResponse(selected, rejectMessage)
		} else {
			err = writeFrame(ss.conn, response)
		}
	}
	attrs := []any{
		"message_id", ss.message.Header("Message-ID"),
		"mode", ss.deps.mode,
		"attachment_path", path,
		"detection", detection,
		"proposed_action", proposed.String(),
		"actual_action", selected.String(),
		"response_sent", err == nil,
	}
	if scanErr != nil {
		attrs = append(attrs, "inspection_error", scanErr)
	}
	attrs = ss.appendDecisionSubject(attrs)
	if selected == actionReject {
		ss.deps.activity.recordDeterministic(ctx, stores.ActivityEventAttachmentRejection, selected, err)
	}
	if err != nil {
		attrs = append(attrs, "response_error", err)
		ss.deps.log.ErrorContext(ctx, "attachment policy response failed", attrs...)
		return false
	}
	ss.deps.log.InfoContext(ctx, "attachment policy decision", attrs...)
	if selected == actionAccept {
		ss.completeSenderBlocklistRemoval(ctx)
	}
	if selected == actionReject {
		reason := detection
		if path != "" {
			reason += ": " + path
		}
		persistCtx, cancel := postDecisionContext(ctx)
		ss.deps.policy.recordRejection(persistCtx, ss.message, ss.visibleSender, ss.envelopeSender, ss.envelopeRecipients, []string{reason}, "attachment_policy")
		cancel()
		if ipStrike && ss.deps.attachments.cfg.AddIPReputationStrike && !ss.authentication.Authenticated {
			// Resolve the connection identity before updating reputation so the
			// configured reverse-DNS domain exclusions remain effective.
			dnsCtx, cancelDNS := postDecisionContext(ctx)
			dns := ss.awaitConnectionDNS(dnsCtx)
			cancelDNS()
			strikeCtx, cancelStrike := postDecisionContext(ctx)
			ss.deps.policy.ipReputation.add(strikeCtx, ss.peerIP, dns)
			cancelStrike()
		}
	}
	ss.resetMessage(phaseConnection)
	return true
}

func attachmentConfiguredAction(value string) action {
	switch value {
	case "reject":
		return actionReject
	case "tempfail":
		return actionTempfail
	default:
		return actionAccept
	}
}

func invalidMIMEConfiguredAction(value string) action {
	if value == "accept" {
		return actionAccept
	}
	return actionReject
}

func attachmentErrorPath(err error) string {
	var scanErr *attachment.ScanError
	if errors.As(err, &scanErr) && strings.TrimSpace(scanErr.Path) != "" {
		return scanErr.Path
	}
	return "message"
}
