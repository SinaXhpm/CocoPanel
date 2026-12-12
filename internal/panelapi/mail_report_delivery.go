package panelapi

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

var ErrInvalidReportMail = errors.New("invalid mail report or recipient")

func boundedReport(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, ErrInvalidReportMail
	}
	return b, nil
}

// DeliverMailReport takes the account and envelope recipient from the Postfix
// transport. Message headers never determine account ownership.
func DeliverMailReport(ctx context.Context, store *panelauth.Store, account, recipient string, input io.Reader) error {
	local, domain, ok := strings.Cut(strings.ToLower(recipient), "@")
	if !ok || (local != "dmarc" && local != "tlsrpt") {
		return ErrInvalidReportMail
	}
	acct, err := store.GetManagedAccount(ctx, account)
	if err != nil {
		return err
	}
	if !domainBelongsToAccount(acct, domain) {
		return ErrInvalidReportMail
	}
	raw, err := boundedReport(input, 2<<20)
	if err != nil {
		return err
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ErrInvalidReportMail
	}
	var report panelauth.DomainReportRecord
	parts := 0
	var visit func(textproto.MIMEHeader, io.Reader, int) error
	visit = func(h textproto.MIMEHeader, body io.Reader, depth int) error {
		parts++
		if depth > 4 || parts > 32 {
			return ErrInvalidReportMail
		}
		if h.Get("Content-Type") == "" {
			return nil
		}
		kind, params, err := mime.ParseMediaType(h.Get("Content-Type"))
		if err != nil {
			return ErrInvalidReportMail
		}
		if strings.HasPrefix(kind, "multipart/") {
			reader := multipart.NewReader(body, params["boundary"])
			for {
				part, err := reader.NextRawPart()
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return ErrInvalidReportMail
				}
				if err := visit(part.Header, part, depth+1); err != nil {
					return err
				}
			}
		}
		switch kind {
		case "application/xml", "text/xml", "application/json", "application/tlsrpt+json", "application/tlsrpt+gzip", "application/gzip", "application/zip", "application/octet-stream":
		default:
			return nil
		}
		if report.ReportID != "" {
			return ErrInvalidReportMail
		}
		switch strings.ToLower(h.Get("Content-Transfer-Encoding")) {
		case "base64":
			body = base64.NewDecoder(base64.StdEncoding, body)
		case "quoted-printable":
			body = quotedprintable.NewReader(body)
		case "", "7bit", "8bit", "binary":
		default:
			return ErrInvalidReportMail
		}
		data, err := boundedReport(body, 1<<20)
		if err != nil {
			return err
		}
		if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
			r, err := gzip.NewReader(bytes.NewReader(data))
			if err != nil {
				return ErrInvalidReportMail
			}
			defer r.Close()
			data, err = boundedReport(r, 1<<20)
			if err != nil {
				return err
			}
		} else if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
			z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil || len(z.File) != 1 {
				return ErrInvalidReportMail
			}
			r, err := z.File[0].Open()
			if err != nil {
				return ErrInvalidReportMail
			}
			defer r.Close()
			data, err = boundedReport(r, 1<<20)
			if err != nil {
				return err
			}
		}
		var valid bool
		if local == "dmarc" {
			var root struct {
				XMLName xml.Name `xml:"feedback"`
			}
			if xml.Unmarshal(data, &root) != nil {
				return ErrInvalidReportMail
			}
			report, valid = parseDMARCReportSummary(string(data))
		} else {
			report, valid = parseTLSRPTReportSummary(data)
		}
		if !valid || !strings.EqualFold(report.Domain, domain) {
			return ErrInvalidReportMail
		}
		return nil
	}
	if err := visit(textproto.MIMEHeader(msg.Header), msg.Body, 0); err != nil {
		return err
	}
	if report.ReportID == "" {
		return ErrInvalidReportMail
	}
	report.Account, report.Owner = acct.Account, acct.Owner
	return store.SaveDomainReport(ctx, report)
}
