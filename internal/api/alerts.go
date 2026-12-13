package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/getpong/pong-backend-go/internal/alerter"
	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/netguard"
	"github.com/getpong/pong-backend-go/internal/store"
)

// AlertHandler handles alert contact CRUD endpoints.
type AlertHandler struct {
	store        store.APIStore
	cfg          *config.Config
	verifiedTmpl *template.Template
	// confirmTmpl is the page a verification link opens: a button that
	// POSTs to the same URL, which alone verifies the address.
	confirmTmpl *template.Template
	// verifyCSP is the Content-Security-Policy of the verification pages.
	verifyCSP string
	// sender delivers test webhook/Slack alerts under the same destination
	// policy and tenant DNS resolvers as the alerter (cfg.Guard).
	sender *alerter.HTTPSender

	// Rate limits set by the router; nil means unlimited (tests).
	testLimit   *rateLimiter // test button, per contact and per user
	resendLimit *rateLimiter // resend verification, per contact and per user
	verifyLimit *rateLimiter // verification email for a new address, per user

	// now is the clock for verification token expiry; nil means time.Now.
	now func() time.Time
	// sendRaw sends a composed message; nil means alerter.SendRawMail.
	sendRaw func(ctx context.Context, cfg *config.Config, from, to string, msg []byte) error
}

// maxUnverifiedEmailContacts bounds the unverified email contacts one user
// can hold while verification is required: each was sent a verification
// email to an address of the tenant's choosing.
const maxUnverifiedEmailContacts = 10

// verifyTokenTTL is how long a verification link stays valid.
const verifyTokenTTL = 72 * time.Hour

func (h *AlertHandler) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

func (h *AlertHandler) requireVerification() bool {
	return h.cfg.RequireEmailVerification()
}

// newVerifyToken returns a verification token for the emailed link and the
// value stored in the database. The token is 8 bytes of issue time (Unix
// seconds, big endian) and 16 random bytes, hex encoded (48 characters); the
// database holds only its SHA-256 (64 hex characters), so a leaked database
// does not reveal usable links, and the issue time, covered by the hash,
// cannot be changed to extend a link.
func newVerifyToken(now time.Time) (token, stored string) {
	var b [24]byte
	binary.BigEndian.PutUint64(b[:8], uint64(now.Unix()))
	_, _ = rand.Read(b[8:])
	token = hex.EncodeToString(b[:])
	return token, hashVerifyToken(token)
}

func hashVerifyToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// verifyTokenLookup returns the stored value to look up for a token from a
// verification link, or false if the token is malformed or expired. Older
// token formats (32 hex characters, stored as is) are refused: tokens
// stored before they were bound to an address cannot verify anything (see
// store.VerifyAlertContact), the user presses Resend.
func (h *AlertHandler) verifyTokenLookup(token string) (string, bool) {
	if len(token) != 48 {
		return "", false
	}
	b, err := hex.DecodeString(token)
	if err != nil || hex.EncodeToString(b) != token { // lower case only
		return "", false
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(b[:8])), 0)
	now := h.clock()
	if now.Sub(issued) > verifyTokenTTL || issued.After(now.Add(5*time.Minute)) {
		return "", false
	}
	return hashVerifyToken(token), true
}

// unverifiedEmailCount returns how many unverified email contacts the user
// has, not counting the contact excludeID.
func (h *AlertHandler) unverifiedEmailCount(ctx context.Context, userID, excludeID int64) (int, error) {
	contacts, err := h.store.ListAlertContacts(ctx, userID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range contacts {
		if c.Type == "email" && !c.Verified && c.ID != excludeID {
			n++
		}
	}
	return n, nil
}

// maxContactNameRunes bounds an alert contact's name.
const maxContactNameRunes = 200

// validateContactValue checks the value of a new or changed contact: one
// bare email address whose domain the destination policy allows for email
// contacts, an allowed URL for the others.
func (h *AlertHandler) validateContactValue(contactType, value string) error {
	if contactType == "email" {
		addr, err := alerter.ParseRecipient(value)
		if err != nil {
			return fmt.Errorf("value %v", err)
		}
		if err := alerter.CheckRecipientPolicy(h.cfg.AllowPrivateTargets(), addr); err != nil {
			return fmt.Errorf("value %v", err)
		}
		return nil
	}
	return h.validateContactURL(contactType, value)
}

// NewAlertHandler creates a new AlertHandler.
func NewAlertHandler(s store.APIStore, cfg *config.Config) *AlertHandler {
	sender := alerter.NewHTTPSender(cfg.Guard())
	h := &AlertHandler{store: s, cfg: cfg, sender: sender}
	h.loadVerifyTemplates("templates")
	return h
}

// Verification page templates, in the templates directory.
const (
	verifiedTemplate      = "verified.html"
	verifyConfirmTemplate = "verify_confirm.html"
)

// loadVerifyTemplates parses the verification page templates from dir and
// builds their Content-Security-Policy. It panics on error, like the other
// templates (a missing template is a deployment error).
func (h *AlertHandler) loadVerifyTemplates(dir string) {
	var hashes []string
	parse := func(name string) *template.Template {
		path := filepath.Join(dir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		hashes = append(hashes, inlineStyleHashes(string(raw))...)
		return template.Must(template.New(name).Parse(string(raw)))
	}
	h.verifiedTmpl = parse(verifiedTemplate)
	h.confirmTmpl = parse(verifyConfirmTemplate)
	h.verifyCSP = verifyPageCSP(hashes)
}

var styleElementRE = regexp.MustCompile(`(?s)<style>(.*?)</style>`)

// inlineStyleHashes returns the CSP source expressions ('sha256-...') of the
// <style> elements of a template. The templates put no actions inside
// <style>, so the rendered element content is the template text.
func inlineStyleHashes(tmpl string) []string {
	var out []string
	for _, m := range styleElementRE.FindAllStringSubmatch(tmpl, -1) {
		sum := sha256.Sum256([]byte(m[1]))
		out = append(out, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	return out
}

// verifyPageCSP is the Content-Security-Policy of the verification pages:
// nothing may load or run except the templates' own <style> elements (by
// hash) and the data: favicon, and the confirmation form may only post to
// this origin.
func verifyPageCSP(styleHashes []string) string {
	style := "'none'"
	if len(styleHashes) > 0 {
		style = strings.Join(styleHashes, " ")
	}
	return "default-src 'none'; style-src " + style + "; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
}

// verifyPageHeaders sets the security headers of the verification pages on
// every response of the route, including 404s and rate-limit refusals:
// nothing is cached or sent as a referrer (the token is in the URL).
func (h *AlertHandler) verifyPageHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Cache-Control", "no-store")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Content-Security-Policy", h.verifyCSP)
		next.ServeHTTP(w, r)
	})
}

// validateContactURL checks the value of a slack or webhook contact: an
// absolute http or https URL and, when private targets are not allowed, not a
// literal non-public IP, localhost or another internal-only name. This is
// early feedback only; deliveries are checked at connection time.
func (h *AlertHandler) validateContactURL(contactType, value string) error {
	if contactType != "slack" && contactType != "webhook" {
		return nil
	}
	u, err := parseHTTPURL(value)
	if err != nil {
		return fmt.Errorf("value %v for %s contacts", err, contactType)
	}
	if h.cfg.Guard().CheckHost(u.Hostname()) != nil {
		return fmt.Errorf("%s URL not allowed: %s", contactType, targetNotAllowedMsg)
	}
	return nil
}

type createAlertContactRequest struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Name  string `json:"name"`
}

type updateAlertContactRequest struct {
	Type  *string `json:"type,omitempty"`
	Value *string `json:"value,omitempty"`
	Name  *string `json:"name,omitempty"`
}

var validAlertTypes = map[string]bool{
	"email":   true,
	"slack":   true,
	"webhook": true,
}

// ListContacts returns all alert contacts for the authenticated user.
func (h *AlertHandler) ListContacts(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	contacts, err := h.store.ListAlertContacts(r.Context(), userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list alert contacts")
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{"alert_contacts": contacts})
}

// CreateContact adds a new alert contact for the authenticated user.
func (h *AlertHandler) CreateContact(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	var req createAlertContactRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Type == "" || req.Value == "" {
		respondError(w, http.StatusBadRequest, "type and value are required")
		return
	}
	if !validAlertTypes[req.Type] {
		respondError(w, http.StatusBadRequest, "type must be email, slack, or webhook")
		return
	}
	if err := h.validateContactValue(req.Type, req.Value); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateFreeText("name", req.Name, maxContactNameRunes); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Plan limit check. Early answer here; the insert checks the count again
	// atomically (CreateAlertContactWithinLimit) against concurrent requests.
	var plan string
	var limits config.PlanLimits
	if h.cfg.EnforcePlanLimits {
		p, err := h.store.GetUserPlan(r.Context(), userID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to read plan")
			return
		}
		plan, limits = p, config.GetPlanLimits(p)
		if limits.MaxContacts >= 0 {
			count, err := h.store.CountAlertContacts(r.Context(), userID)
			if err != nil {
				respondError(w, http.StatusInternalServerError, "failed to count alert contacts")
				return
			}
			if count >= limits.MaxContacts {
				respondContactLimit(w, count, limits.MaxContacts, plan)
				return
			}
		}
	}

	contact := &model.AlertContact{
		UserID: userID,
		Type:   req.Type,
		Value:  req.Value,
		Name:   req.Name,
	}

	// Verification: the new address gets a verification email and receives
	// nothing else until the link is clicked.
	var verifyToken, storedToken string
	var budget rateGrant
	if req.Type == "email" && h.requireVerification() {
		var ok bool
		if budget, ok = h.allowNewUnverified(w, r, userID, 0); !ok {
			return
		}
		verifyToken, storedToken = newVerifyToken(h.clock())
	}

	var created *model.AlertContact
	var err error
	if h.cfg.EnforcePlanLimits {
		created, err = h.store.CreateAlertContactWithinLimit(r.Context(), contact, storedToken, maxUnverifiedEmailContacts, limits.MaxContacts)
	} else {
		created, err = h.store.CreateAlertContact(r.Context(), contact, storedToken, maxUnverifiedEmailContacts)
	}
	if err != nil {
		// No contact, so no verification email: give the budget back.
		budget.refund()
	}
	if errors.Is(err, store.ErrPlanLimit) {
		// Lost a race with a concurrent creation.
		count, _ := h.store.CountAlertContacts(r.Context(), userID)
		respondContactLimit(w, count, limits.MaxContacts, plan)
		return
	}
	if errors.Is(err, store.ErrTooManyUnverified) {
		// Lost a race with a concurrent request: the store enforces the cap.
		respondTooManyUnverified(w)
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to create alert contact")
		return
	}
	sent := verifyToken != "" && h.sendVerificationEmail(r.Context(), created.ID, created.Value, verifyToken) == nil

	respondJSON(w, http.StatusCreated, contactResponse{AlertContact: created, VerificationEmailSent: sent})
}

// contactResponse is the answer to creating or updating an alert contact:
// the contact and whether a verification email was sent for it by this
// request (accepted by the SMTP server). It is false when no email was
// needed (not an email contact, address unchanged, verification not
// required) and when one was needed but could not be sent (SMTP not
// configured or failing): then the contact stays unverified ("verified":
// false) and the user can try Resend.
type contactResponse struct {
	*model.AlertContact
	VerificationEmailSent bool `json:"verification_email_sent"`
}

// allowNewUnverified checks, before a contact gets a new unverified email
// address, the cap on unverified email contacts (not counting the contact
// excludeID) and the per-user verification email budget (only charged when
// SMTP is configured, since otherwise no email is sent). It writes the error
// response and returns false when either refuses. The caller refunds the
// returned grant if the contact is then not saved.
func (h *AlertHandler) allowNewUnverified(w http.ResponseWriter, r *http.Request, userID, excludeID int64) (rateGrant, bool) {
	n, err := h.unverifiedEmailCount(r.Context(), userID, excludeID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list alert contacts")
		return rateGrant{}, false
	}
	if n >= maxUnverifiedEmailContacts {
		respondTooManyUnverified(w)
		return rateGrant{}, false
	}
	if !h.cfg.SMTPConfigured() {
		return rateGrant{}, true
	}
	return h.verifyLimit.acquireWith(w, r, rateExtra{user: strconv.FormatInt(userID, 10)})
}

func respondContactLimit(w http.ResponseWriter, count, max int, plan string) {
	respondError(w, http.StatusForbidden, fmt.Sprintf("alert contact limit reached (%d/%d on %s plan)", count, max, plan))
}

func respondTooManyUnverified(w http.ResponseWriter) {
	respondError(w, http.StatusForbidden, fmt.Sprintf("too many unverified email contacts (at most %d): verify or delete some before adding another address", maxUnverifiedEmailContacts))
}

// UpdateContact modifies an existing alert contact for the authenticated user.
func (h *AlertHandler) UpdateContact(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := h.store.GetAlertContact(r.Context(), id, userID)
	if err != nil {
		respondError(w, http.StatusNotFound, "alert contact not found")
		return
	}

	var req updateAlertContactRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	oldValue := existing.Value
	oldType := existing.Type
	oldName := existing.Name

	if req.Type != nil {
		if !validAlertTypes[*req.Type] {
			respondError(w, http.StatusBadRequest, "type must be email, slack, or webhook")
			return
		}
		existing.Type = *req.Type
	}
	if req.Value != nil {
		existing.Value = *req.Value
	}
	if req.Name != nil {
		existing.Name = *req.Name
	}
	// Only validated when changed, so a legacy contact can still be renamed.
	if existing.Type != oldType || existing.Value != oldValue {
		if err := h.validateContactValue(existing.Type, existing.Value); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.Name != nil && *req.Name != oldName {
		if err := validateFreeText("name", existing.Name, maxContactNameRunes); err != nil {
			respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	// Determine verification state.
	verified := 1
	verifyToken, storedToken := "", ""
	var budget rateGrant
	emailChanged := existing.Type == "email" && (existing.Value != oldValue || oldType != "email")
	switch {
	case existing.Type != "email":
		// Slack/webhook are always verified.
		existing.Verified = true
	case !h.requireVerification():
		// As on create: without verification, email contacts are saved as
		// verified (this also repairs a contact left unverified by an
		// earlier configuration, which the alerter would skip).
		existing.Verified = true
	case emailChanged:
		// New address (or type changed to email): it must be verified
		// again, whatever the state of the old one.
		var ok bool
		if budget, ok = h.allowNewUnverified(w, r, userID, existing.ID); !ok {
			return
		}
		verified = 0
		verifyToken, storedToken = newVerifyToken(h.clock())
		existing.Verified = false
	case !existing.Verified:
		verified = 0
	}

	if err := h.store.UpdateAlertContact(r.Context(), existing, verified, storedToken, maxUnverifiedEmailContacts); err != nil {
		budget.refund() // not saved, so no verification email
		if errors.Is(err, store.ErrTooManyUnverified) {
			respondTooManyUnverified(w)
			return
		}
		respondError(w, http.StatusNotFound, "alert contact not found")
		return
	}
	sent := verifyToken != "" && h.sendVerificationEmail(r.Context(), existing.ID, existing.Value, verifyToken) == nil

	respondJSON(w, http.StatusOK, contactResponse{AlertContact: existing, VerificationEmailSent: sent})
}

// DeleteContact removes an alert contact by ID for the authenticated user.
func (h *AlertHandler) DeleteContact(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.store.DeleteAlertContact(r.Context(), id, userID); err != nil {
		respondError(w, http.StatusNotFound, "alert contact not found")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// TestContact sends a test alert to a specific alert contact.
func (h *AlertHandler) TestContact(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	contacts, err := h.store.ListAlertContacts(r.Context(), userID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "failed to list contacts")
		return
	}

	var contact *model.AlertContact
	for _, c := range contacts {
		if c.ID == id {
			contact = &c
			break
		}
	}
	if contact == nil {
		respondError(w, http.StatusNotFound, "alert contact not found")
		return
	}
	if contact.Type == "email" && !contact.Verified && h.requireVerification() {
		respondError(w, http.StatusForbidden, "email contact is not verified: open the link in the verification email (or resend it) before sending a test alert")
		return
	}
	if _, ok := h.testLimit.acquireWith(w, r, rateExtra{
		user:    strconv.FormatInt(userID, 10),
		contact: strconv.FormatInt(contact.ID, 10),
	}); !ok {
		return
	}

	testEvent := model.StateChangeEvent{
		Monitor: model.Monitor{
			Name:   "Test Monitor",
			Target: "https://example.com",
		},
		OldStatus: "up",
		NewStatus: "down",
		Result: model.CheckResult{
			Status:    "down",
			Message:   "This is a test alert from Pong.",
			CheckedAt: time.Now(),
		},
	}

	var sendErr error
	switch contact.Type {
	case "email":
		sendErr = alerter.SendEmail(h.cfg, contact.Value, testEvent)
	case "slack":
		sendErr = h.sender.SendSlack(r.Context(), contact.Value, testEvent)
	case "webhook":
		sendErr = h.sender.SendWebhook(r.Context(), contact.Value, testEvent)
	default:
		respondError(w, http.StatusBadRequest, "unsupported contact type")
		return
	}

	if sendErr != nil {
		msg := sendErr.Error()
		if contact.Type != "email" {
			// No resolved addresses or dial details; a refused destination
			// and (strict policy) a missing or internal-only host name are
			// fixed messages, so the response does not reveal which names
			// exist in the server's DNS.
			msg = netguard.DescribeError(sendErr)
		}
		respondError(w, http.StatusBadGateway, "test alert failed: "+msg)
		return
	}

	respondJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

// VerifyContactPage handles GET /verify-email/{token} (public): the page
// the emailed link opens. It changes nothing and does not look the token up:
// mail security gateways fetch every link in incoming mail, so a GET must not
// verify. For a well-formed, unexpired token (checked from the token alone)
// it shows which service asks and a button that POSTs to the same URL
// (VerifyContact). A token that is unknown or already used is only reported
// by the POST, so the page reveals nothing about the database.
func (h *AlertHandler) VerifyContactPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.verifyTokenLookup(r.PathValue("token")); !ok {
		http.Error(w, "invalid or expired verification link", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.confirmTmpl.Execute(w, map[string]string{
		"Service": "Pong",
		"Host":    baseURLHost(h.cfg.BaseURL),
	})
}

// baseURLHost returns the host of the configured public URL, shown on the
// confirmation page, or "" if it does not parse.
func baseURLHost(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Host
}

// VerifyContact handles POST /verify-email/{token} (public), sent by the
// confirmation page's button: it verifies the contact. No CSRF token is
// needed, the unguessable token in the path is the capability.
func (h *AlertHandler) VerifyContact(w http.ResponseWriter, r *http.Request) {
	// Unknown, malformed, expired and already used tokens get the same
	// answer. Tokens are 128-bit random and looked up by their SHA-256, so
	// the lookup's timing reveals nothing useful; a token is cleared when
	// used (single use), and it verifies only the address it was mailed to.
	stored, ok := h.verifyTokenLookup(r.PathValue("token"))
	if !ok {
		http.Error(w, "invalid or expired verification link", http.StatusNotFound)
		return
	}
	if err := h.store.VerifyAlertContact(r.Context(), stored); err != nil {
		http.Error(w, "invalid or expired verification link", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.verifiedTmpl.Execute(w, map[string]string{
		"Title":   "Email Verified",
		"Message": "Your email address has been verified. You can close this page.",
	})
}

// ResendVerification handles POST /api/v1/alert-contacts/{id}/resend. Authenticated.
func (h *AlertHandler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())

	id, err := parseID(r, "id")
	if err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	contact, err := h.store.GetAlertContact(r.Context(), id, userID)
	if err != nil || contact.Type != "email" || contact.Verified {
		respondError(w, http.StatusNotFound, "contact not found or already verified")
		return
	}
	addr, err := alerter.ParseRecipient(contact.Value)
	if err != nil {
		respondError(w, http.StatusBadRequest, "contact address is not a valid email address: update it first")
		return
	}
	// A contact stored before the domain policy (or under a permissive one)
	// may have an internal-only domain: refuse before any limit or token.
	if err := alerter.CheckRecipientPolicy(h.cfg.AllowPrivateTargets(), addr); err != nil {
		respondError(w, http.StatusBadRequest, err.Error()+"; update the contact's address first")
		return
	}
	if !h.cfg.SMTPConfigured() {
		respondError(w, http.StatusServiceUnavailable, smtpNotConfiguredMsg)
		return
	}
	if _, ok := h.resendLimit.acquireWith(w, r, rateExtra{
		user:    strconv.FormatInt(userID, 10),
		contact: strconv.FormatInt(id, 10),
	}); !ok {
		return
	}

	token, stored := newVerifyToken(h.clock())
	email, err := h.store.ResendVerification(r.Context(), id, userID, stored)
	if err != nil {
		respondError(w, http.StatusNotFound, "contact not found or already verified")
		return
	}

	if err := h.sendVerificationEmail(r.Context(), id, email, token); err != nil {
		// The new link is stored (earlier links no longer verify), but the
		// email did not leave: say so instead of "sent".
		respondError(w, http.StatusBadGateway, verificationSendFailedMsg)
		return
	}

	respondJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

// smtpNotConfiguredMsg is the resend answer when no email can be sent.
const smtpNotConfiguredMsg = "verification emails cannot be sent: email (SMTP) is not configured on this server; contact the operator"

// verificationSendFailedMsg is the resend answer when the SMTP server did not
// accept the verification email (the details are logged on the server).
const verificationSendFailedMsg = "the verification email could not be sent; try again later"

// verificationEmailTimeout bounds sending one verification email; it stays
// below the HTTP server's 60 s write timeout (the SMTP conversation itself is
// bounded by the alerter's 15 s SMTP send timeout).
const verificationEmailTimeout = 30 * time.Second

// sendVerificationEmail sends the verification link for token to to (the
// address of contact contactID, which is what the logs name) and returns nil
// once the SMTP server accepted it. It runs in the request but
// is not cut short if the client goes away (the token is already stored).
// Errors are logged here; nothing is sent when SMTP is not configured or the
// recipient is refused by the destination policy.
func (h *AlertHandler) sendVerificationEmail(reqCtx context.Context, contactID int64, to, token string) error {
	cfg := h.cfg
	if !cfg.SMTPConfigured() {
		slog.Warn("SMTP not configured, verification email not sent", "contact_id", contactID)
		return errors.New("SMTP not configured")
	}
	// Defence in depth: the handlers check the policy before calling this.
	if err := alerter.CheckRecipientPolicy(cfg.AllowPrivateTargets(), to); err != nil {
		slog.Error("verification email recipient not allowed, not sent", "contact_id", contactID, "error", err)
		return err
	}

	from := cfg.SMTPFromNoreply
	if from == "" {
		from = cfg.SMTPFrom
	}

	verifyURL := fmt.Sprintf("%s/verify-email/%s", h.cfg.BaseURL, token)
	subject := "[Pong] Verify your email address"
	// No tenant-chosen text (such as the contact name) goes into this email:
	// it is sent to an address that has not opted in.
	body := fmt.Sprintf(
		"Someone added this address as an alert contact on Pong. To receive its alerts, open the link below and confirm the address on the page it shows (the link is valid for %d hours):\n\n%s\n\nIf you did not expect this email, ignore it: you will not receive alerts.\n",
		int(verifyTokenTTL/time.Hour), verifyURL,
	)

	envFrom, msg, err := alerter.ComposeMail(from, to, subject, body)
	if err != nil {
		slog.Error("failed to compose verification email", "contact_id", contactID, "error", alerter.RedactRecipient(err.Error(), to))
		return err
	}

	// The SMTP conversation is bounded by the alerter's SMTP send timeout; this
	// outer deadline is only a backstop.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), verificationEmailTimeout)
	defer cancel()

	send := h.sendRaw
	if send == nil {
		send = alerter.SendRawMail
	}
	if err := send(ctx, cfg, envFrom, to, msg); err != nil {
		slog.Error("failed to send verification email", "contact_id", contactID, "error", alerter.RedactRecipient(err.Error(), to))
		return err
	}
	return nil
}
