package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getpong/pong-backend-go/internal/config"
)

// contactAnswer is the create/update contact response.
type contactAnswer struct {
	ID                    int64 `json:"id"`
	Verified              bool  `json:"verified"`
	VerificationEmailSent *bool `json:"verification_email_sent"`
}

func decodeContact(t *testing.T, rec *httptest.ResponseRecorder) contactAnswer {
	t.Helper()
	var c contactAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	if c.VerificationEmailSent == nil {
		t.Fatalf("no verification_email_sent in %s", rec.Body.String())
	}
	return c
}

// The API says whether a verification email left: true only when the SMTP
// server accepted it during the request; false when none was needed, when
// SMTP is not configured and when sending failed. Resend answers 200 only
// after the SMTP server accepted the email, 503 without SMTP, 502 when the
// send failed.
func TestVerificationEmailSentIsTruthful(t *testing.T) {
	on := true
	noSMTP := &config.Config{Auth0Domain: "t", Auth0Audience: "a", RequireEmailVerificationOverride: &on, BaseURL: "https://pong.example.com"}
	off := false
	notRequired := verifyCfg()
	notRequired.RequireEmailVerificationOverride = &off

	cases := []struct {
		name         string
		cfg          *config.Config
		smtpFails    bool
		body         string
		wantSent     bool
		wantVerified bool
		resendCode   int // 0: contact is verified, resend not applicable
	}{
		{"required, smtp ok", verifyCfg(), false, `{"type":"email","value":"a@example.com"}`, true, false, http.StatusOK},
		{"required, smtp failing", verifyCfg(), true, `{"type":"email","value":"a@example.com"}`, false, false, http.StatusBadGateway},
		{"required, no smtp", noSMTP, false, `{"type":"email","value":"a@example.com"}`, false, false, http.StatusServiceUnavailable},
		{"not required", notRequired, false, `{"type":"email","value":"a@example.com"}`, false, true, 0},
		{"webhook", verifyCfg(), false, `{"type":"webhook","value":"https://hooks.example.com/x"}`, false, true, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newMemContactStore()
			h, _, mails := newContactHandler(t, c.cfg, s)
			if c.smtpFails {
				h.sendRaw = func(context.Context, *config.Config, string, string, []byte) error {
					return errors.New("454 TLS not available")
				}
			}
			rec := createContact(h, 42, c.body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("create: status %d (%s)", rec.Code, rec.Body.String())
			}
			got := decodeContact(t, rec)
			if *got.VerificationEmailSent != c.wantSent || got.Verified != c.wantVerified {
				t.Fatalf("create: sent %v verified %v; want %v, %v", *got.VerificationEmailSent, got.Verified, c.wantSent, c.wantVerified)
			}
			if c.wantSent {
				expectMail(t, mails)
			}
			expectNoMail(t, mails)

			// Address change: same answer.
			newValue := `{"value":"b@example.com"}`
			if c.name == "webhook" {
				newValue = `{"value":"https://hooks.example.com/y"}`
			}
			rec = updateContact(h, 42, got.ID, newValue)
			if rec.Code != http.StatusOK {
				t.Fatalf("update: status %d (%s)", rec.Code, rec.Body.String())
			}
			if upd := decodeContact(t, rec); *upd.VerificationEmailSent != c.wantSent {
				t.Fatalf("update: sent %v, want %v", *upd.VerificationEmailSent, c.wantSent)
			}
			if c.wantSent {
				expectMail(t, mails)
			}
			// A rename sends nothing.
			rec = updateContact(h, 42, got.ID, `{"name":"renamed"}`)
			if upd := decodeContact(t, rec); rec.Code != http.StatusOK || *upd.VerificationEmailSent {
				t.Fatalf("rename: status %d sent %v", rec.Code, *upd.VerificationEmailSent)
			}
			expectNoMail(t, mails)

			if c.resendCode == 0 {
				return
			}
			rec = resend(h, 42, got.ID)
			var body map[string]string
			json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != c.resendCode {
				t.Fatalf("resend: status %d (%s), want %d", rec.Code, rec.Body.String(), c.resendCode)
			}
			if (rec.Code == http.StatusOK) != (body["status"] == "sent") || (rec.Code != http.StatusOK && body["error"] == "") {
				t.Fatalf("resend body %v with status %d", body, rec.Code)
			}
		})
	}
}
