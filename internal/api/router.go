package api

import (
	"net/http"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/store"
)

// NewRouter sets up all HTTP routes and returns the top-level handler.
func NewRouter(s store.APIStore, cfg *config.Config) http.Handler {
	h, _ := newRouter(s, cfg, time.Now)
	return h
}

// newRouter is NewRouter with an injectable clock for the rate limiters. It
// also returns the limiters so tests can inspect them.
func newRouter(s store.APIStore, cfg *config.Config, now func() time.Time) (http.Handler, *publicLimits) {
	mux := http.NewServeMux()
	limits := newPublicLimits(cfg, now)

	monitors := NewMonitorHandler(s, cfg)
	alerts := NewAlertHandler(s, cfg)
	// Limits on email (and test alerts) the server sends on a tenant's
	// behalf, applied by the handlers after the contact lookup.
	alerts.testLimit = limits.contactTest
	alerts.resendLimit = limits.verifyResend
	alerts.verifyLimit = limits.verifyNew
	heartbeat := NewHeartbeatHandler(s)
	// The per-token and secret limits run inside the handler, after the
	// monitor lookup.
	heartbeat.pingLimit = limits.heartbeatToken
	heartbeat.secretLimit = limits.heartbeatSecret
	statusPages := NewStatusPageHandler(s)
	// The login limits run inside PublicView, after the page lookup.
	statusPages.login = limits.statusLogin
	statusPages.httpsBaseURL = isHTTPSURL(cfg.BaseURL)
	// A history reset must not leave old figures on public pages.
	monitors.onHistoryReset = statusPages.figures.forget
	apiKeys := NewAPIKeyHandler(s)
	admin := NewAdminHandler(s)
	admin.enforcePlanLimits = cfg.EnforcePlanLimits

	var authMW func(http.Handler) http.Handler
	if cfg.Auth0Enabled() {
		authMW = Auth0Middleware(cfg.Auth0Domain, cfg.Auth0Audience, s, s)
	} else {
		authMW = APIKeyOnlyMiddleware(s)
	}
	// Per-user rate and concurrency limits, after authentication, on every
	// authenticated route.
	userLim := newUserLimits(cfg.UserRateLimit, cfg.UserRateBurst, cfg.UserMaxConcurrent, now)
	limits.user = userLim
	authOnly := authMW
	authMW = func(next http.Handler) http.Handler { return authOnly(userLim.wrap(next)) }
	adminMW := AdminMiddleware(s)

	// Health check
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		respondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Current user (protected)
	mux.Handle("GET /api/v1/me", authMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := UserIDFromContext(r.Context())
		user, err := s.GetUserByID(r.Context(), userID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "failed to get user")
			return
		}
		respondJSON(w, http.StatusOK, user)
	})))

	// Monitor routes (protected)
	mux.Handle("GET /api/v1/monitors", authMW(http.HandlerFunc(monitors.List)))
	mux.Handle("POST /api/v1/monitors", authMW(http.HandlerFunc(monitors.Create)))
	mux.Handle("GET /api/v1/monitors/{id}", authMW(http.HandlerFunc(monitors.Get)))
	mux.Handle("PUT /api/v1/monitors/{id}", authMW(http.HandlerFunc(monitors.Update)))
	mux.Handle("DELETE /api/v1/monitors/{id}", authMW(http.HandlerFunc(monitors.Delete)))
	mux.Handle("POST /api/v1/monitors/{id}/pause", authMW(http.HandlerFunc(monitors.Pause)))
	mux.Handle("POST /api/v1/monitors/{id}/resume", authMW(http.HandlerFunc(monitors.Resume)))
	mux.Handle("GET /api/v1/monitors/{id}/results", authMW(http.HandlerFunc(monitors.Results)))
	mux.Handle("GET /api/v1/monitors/{id}/uptime", authMW(http.HandlerFunc(monitors.Uptime)))
	mux.Handle("GET /api/v1/monitors/{id}/uptime/daily", authMW(http.HandlerFunc(monitors.DailyUptime)))
	mux.Handle("POST /api/v1/monitors/{id}/check", authMW(http.HandlerFunc(monitors.CheckNow)))
	mux.Handle("POST /api/v1/monitors/{id}/reset", authMW(http.HandlerFunc(monitors.ResetHistory)))
	// Daily uptime of several monitors at once (dashboard). Outside
	// /api/v1/monitors/ so it can never be read as a monitor id.
	mux.Handle("GET /api/v1/uptime/daily", authMW(userLim.wrapHeavy(http.HandlerFunc(monitors.DailyUptimeBatch))))

	// Alert contact routes (protected)
	mux.Handle("GET /api/v1/alert-contacts", authMW(http.HandlerFunc(alerts.ListContacts)))
	mux.Handle("POST /api/v1/alert-contacts", authMW(http.HandlerFunc(alerts.CreateContact)))
	mux.Handle("PUT /api/v1/alert-contacts/{id}", authMW(http.HandlerFunc(alerts.UpdateContact)))
	mux.Handle("DELETE /api/v1/alert-contacts/{id}", authMW(http.HandlerFunc(alerts.DeleteContact)))
	mux.Handle("POST /api/v1/alert-contacts/{id}/test", authMW(http.HandlerFunc(alerts.TestContact)))
	mux.Handle("POST /api/v1/alert-contacts/{id}/resend", authMW(http.HandlerFunc(alerts.ResendVerification)))
	// Email verification link (public): GET shows a confirmation page and
	// changes nothing (mail scanners fetch links); only the page's POST
	// verifies. Both share the per-IP limit; the security headers are set
	// outside the limiter so refusals carry them too.
	mux.Handle("GET /verify-email/{token}", alerts.verifyPageHeaders(limits.verifyEmail.wrap(http.HandlerFunc(alerts.VerifyContactPage))))
	mux.Handle("POST /verify-email/{token}", alerts.verifyPageHeaders(limits.verifyEmail.wrap(http.HandlerFunc(alerts.VerifyContact))))

	// Status page routes (protected)
	mux.Handle("GET /api/v1/status-pages", authMW(http.HandlerFunc(statusPages.List)))
	mux.Handle("POST /api/v1/status-pages", authMW(http.HandlerFunc(statusPages.Create)))
	mux.Handle("GET /api/v1/status-pages/{id}", authMW(http.HandlerFunc(statusPages.Get)))
	mux.Handle("PUT /api/v1/status-pages/{id}", authMW(http.HandlerFunc(statusPages.Update)))
	mux.Handle("DELETE /api/v1/status-pages/{id}", authMW(http.HandlerFunc(statusPages.Delete)))

	// API key routes (protected)
	mux.Handle("GET /api/v1/api-keys", authMW(http.HandlerFunc(apiKeys.List)))
	mux.Handle("POST /api/v1/api-keys", authMW(http.HandlerFunc(apiKeys.Create)))
	mux.Handle("DELETE /api/v1/api-keys/{id}", authMW(http.HandlerFunc(apiKeys.Delete)))

	// Admin routes (auth + admin check)
	mux.Handle("GET /api/v1/admin/stats", authMW(adminMW(http.HandlerFunc(admin.Stats))))
	mux.Handle("GET /api/v1/admin/users", authMW(adminMW(http.HandlerFunc(admin.ListUsers))))
	mux.Handle("PUT /api/v1/admin/users/{id}/plan", authMW(adminMW(http.HandlerFunc(admin.SetPlan))))
	mux.Handle("GET /api/v1/admin/waitlist", authMW(adminMW(http.HandlerFunc(admin.Waitlist))))

	// Waitlist (public)
	waitlist := NewWaitlistHandler(s)
	mux.Handle("POST /api/v1/waitlist", limits.waitlist.wrap(http.HandlerFunc(waitlist.Join)))

	// Heartbeat ping (public). The per-IP limit runs here, before the token
	// lookup. The per-token and secret limits are applied by the handler once
	// the token is known to exist, so made-up tokens create no entries there.
	mux.Handle("GET /api/v1/heartbeat/{token}", limits.heartbeat.wrap(http.HandlerFunc(heartbeat.PingGet)))
	mux.Handle("POST /api/v1/heartbeat/{token}", limits.heartbeat.wrap(http.HandlerFunc(heartbeat.Ping)))

	// Public status page (public). GET and POST (the password form) share the
	// per-IP view limit, which also covers the cheap page lookup. The login
	// limits are applied by PublicView itself, only for an existing
	// password-protected page and right before the form is parsed and bcrypt
	// runs, so unknown tokens never consume login budget or create entries.
	statusView := http.HandlerFunc(statusPages.PublicView)
	mux.Handle("GET /status/{token}", limits.statusView.wrap(statusView))
	mux.Handle("POST /status/{token}", limits.statusView.wrap(statusView))

	// Apply global middleware: logging -> CORS -> body limit -> routes
	var handler http.Handler = mux
	handler = BodyLimitMiddleware(maxRequestBodyBytes)(handler)
	handler = NewCORSMiddleware(cfg.CORSAllowedOrigins)(handler)
	handler = LoggingMiddleware(handler)

	return handler, limits
}

// Rate limits for public, unauthenticated endpoints, and for the
// authenticated alert contact actions that make the server send email or
// requests to tenant-chosen destinations (test button, verification emails).
// Other authenticated API routes are not rate limited here.
const (
	// Bound on tracked keys per limiter. One entry costs about 140 bytes,
	// so a full limiter holds under 3 MB (about 20 MB for all of them).
	maxIPKeys    = 20000
	maxTokenKeys = 20000
)

type publicLimits struct {
	waitlist  *rateLimiter
	heartbeat *rateLimiter // per IP, in the router
	// Applied by HeartbeatHandler after the lookup.
	heartbeatToken  *rateLimiter
	heartbeatSecret *rateLimiter
	statusView      *rateLimiter
	statusLogin     *rateLimiter
	verifyEmail     *rateLimiter
	// Authenticated, applied by AlertHandler after the contact lookup.
	contactTest  *rateLimiter // test button: per contact and per user
	verifyResend *rateLimiter // resend verification: per contact and per user
	verifyNew    *rateLimiter // new or changed email address: per user
	// Per-user limits on every authenticated route (nil: disabled).
	user *userLimits
}

func newPublicLimits(cfg *config.Config, now func() time.Time) *publicLimits {
	ip := NewClientIPResolver(cfg.TrustedProxyHeader, cfg.TrustedProxyHops)
	logger := newLimitLogger(time.Minute, now)
	route := func(deny denyFunc, rules ...rateRule) *rateLimiter {
		return &rateLimiter{clientIP: ip, rules: rules, deny: deny, log: logger}
	}

	// Status page password attempts, applied by PublicView only for a real
	// page with a password, so every key here names an existing page.
	// Cheapest and broadest rule first.
	login := route(denyText,
		// Global ceiling on bcrypt work, whatever the source. Never refunded,
		// so correct logins count against it too.
		rateRule{name: "status_login_global", limiter: NewLimiter(50, 100*time.Millisecond, 1, now), key: keyGlobal},
		// All protected pages of one account together: burst 30, then 1 per
		// second, twice the per-page rate, so an outsider attacking one page
		// at its cap (1 per 2s) cannot starve the owner's other pages;
		// draining the owner budget needs at least three of its pages
		// attacked at once. Creating many pages still does not buy a larger
		// share of the global budget (10/s): draining it takes 10 accounts.
		// Not refunded.
		rateRule{name: "status_login_owner", limiter: NewLimiter(30, time.Second, maxTokenKeys, now), extraKey: keyByOwner},
		// Distributed guessing against one page. Not refunded either.
		rateRule{name: "status_login_token", limiter: NewLimiter(30, 2*time.Second, maxTokenKeys, now), key: keyByToken},
		// Online password guessing from one client against one page. A
		// successful login gives this token back, so a user's earlier typos
		// cost nothing beyond the attempts themselves.
		rateRule{name: "status_login_ip_token", limiter: NewLimiter(5, 12*time.Second, maxIPKeys, now), key: keyByIPAndToken, refundOnSuccess: true},
	)

	// Verification emails go to addresses the tenant typed, which have not
	// opted in yet: one tenant must not be able to mail-bomb a third party or
	// burn the operator's SMTP reputation. The per-user budget is shared by
	// new email contacts, address changes and resends: burst 5, then 5 per
	// hour (1 per 12 minutes). It also bounds how many unverified email
	// contacts a user can create per hour (AlertHandler caps how many it can
	// hold).
	verifyUser := rateRule{name: "verify_email_user", limiter: NewLimiter(5, 12*time.Minute, maxTokenKeys, now), extraKey: keyByUser}

	return &publicLimits{
		// Test button (email, webhook or Slack): a few per minute per
		// contact (burst 3, then 1 per 20s), enough to retry after fixing a
		// webhook, and burst 10 then 10 per hour (1 per 6 minutes) per user.
		contactTest: route(denyJSON,
			rateRule{name: "contact_test_contact", limiter: NewLimiter(3, 20*time.Second, maxTokenKeys, now), extraKey: keyByContact},
			rateRule{name: "contact_test_user", limiter: NewLimiter(10, 6*time.Minute, maxTokenKeys, now), extraKey: keyByUser},
		),
		// Resend: one per minute per contact (a user who did not get the
		// first email can retry), within the per-user budget.
		verifyResend: route(denyJSON,
			rateRule{name: "verify_resend_contact", limiter: NewLimiter(1, time.Minute, maxTokenKeys, now), extraKey: keyByContact},
			verifyUser,
		),
		// A new email contact, or an address change, sends one email.
		verifyNew: route(denyJSON, verifyUser),
		// Each signup inserts a row: burst 5, then 2 per minute per client.
		waitlist: route(denyJSON,
			rateRule{name: "waitlist_ip", limiter: NewLimiter(5, 30*time.Second, maxIPKeys, now), key: keyByIP},
		),
		// Each ping writes a check result. Per client (router, before the
		// lookup): loose, because many hosts behind one NAT may run jobs that
		// all fire on the same cron minute: burst 600, 5/s sustained.
		heartbeat: route(denyJSON,
			rateRule{name: "heartbeat_ip", limiter: NewLimiter(600, 200*time.Millisecond, maxIPKeys, now), key: keyByIP},
		),
		// Per token (handler, after the lookup and the secret check): 1/s
		// sustained with a burst of 10 (a job pings at its own interval).
		// Only pings that would be recorded are charged, so someone who
		// knows the token but not the secret cannot use up the job's budget.
		heartbeatToken: route(denyJSON,
			rateRule{name: "heartbeat_token", limiter: NewLimiter(10, time.Second, maxTokenKeys, now), key: keyByToken},
		),
		// Secret guessing from one client against one monitor (handler,
		// after the lookup, before the secret is compared, only for monitors
		// with a secret): burst 10, then 1 per minute. A correct secret gives
		// the token back, so a job with the right secret is never limited
		// by it.
		heartbeatSecret: route(denyJSON,
			rateRule{name: "heartbeat_secret_ip_token", limiter: NewLimiter(10, time.Minute, maxIPKeys, now), key: keyByIPAndToken, refundOnSuccess: true},
		),
		// Page views: 60/min per client with a burst of 60. The figures they
		// show are cached per monitor (statusFiguresCache).
		statusView:  route(denyText, rateRule{name: "status_view_ip", limiter: NewLimiter(60, time.Second, maxIPKeys, now), key: keyByIP}),
		statusLogin: login,
		// Verification links are clicked once; tokens are unguessable.
		verifyEmail: route(denyText,
			rateRule{name: "verify_email_ip", limiter: NewLimiter(20, 3*time.Second, maxIPKeys, now), key: keyByIP},
		),
	}
}
