// Command api is the DeusWatch API server.
//
// It serves health checks (liveness/readiness) and the Phase 1 data-read endpoints
// (events, alerts, stats) from PostgreSQL+TimescaleDB for the Web UI.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"deuswatch/internal/agentinstall"
	"deuswatch/internal/auth"
	"deuswatch/internal/bus"
	"deuswatch/internal/compliance"
	"deuswatch/internal/decoders"
	"deuswatch/internal/enroll"
	"deuswatch/internal/ingest"
	"deuswatch/internal/ingesthook"
	"deuswatch/internal/integrations"
	"deuswatch/internal/llm"
	"deuswatch/internal/migrate"
	"deuswatch/internal/mtls"
	"deuswatch/internal/notify"
	"deuswatch/internal/playbooks"
	"deuswatch/internal/report"
	"deuswatch/internal/respond"
	"deuswatch/internal/rules"
	"deuswatch/internal/secret"
	"deuswatch/internal/signing"
	"deuswatch/internal/store"
	"deuswatch/internal/tickets"
	"deuswatch/migrations"
)

const version = "2.14.6"

// buildVersion is the short git commit baked in at build time (-ldflags -X). "dev" when
// built without it. Used by the update-check endpoint to compare against GitHub.
var buildVersion = "dev"

const githubRepo = "FirdausYudha/DeusWatch"

func main() {
	addr := getenv("HTTP_ADDR", ":8080")

	// Reverse proxies whose X-Forwarded-For we trust (the bundled web/nginx
	// container in compose). Without this the login rate limiter and audit log
	// would see every UI request as the proxy's IP.
	if tp := os.Getenv("TRUSTED_PROXIES"); tp != "" {
		if err := auth.SetTrustedProxies(tp); err != nil {
			log.Printf("api: %v", err)
		}
	}
	// Password policy floor for NEW passwords (existing hashes are untouched).
	if v := os.Getenv("PASSWORD_MIN_LEN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			auth.SetMinPasswordLen(n)
		}
	}

	// The store connection is optional: if the DB is not ready, /api/* endpoints reply
	// 503, but liveness stays up.
	var st *store.Store
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		if s := connectStoreWithRetry(dsn); s == nil {
			log.Printf("api: store unavailable after retries (continuing without DB)")
		} else {
			st = s
			defer s.Close()
			log.Printf("api: store connected")
			// Automatic migration runner (idempotent), unless RUN_MIGRATIONS=0.
			if run, _ := strconv.ParseBool(getenv("RUN_MIGRATIONS", "1")); run {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				if n, merr := migrate.Apply(ctx, s.Pool(), migrations.FS); merr != nil {
					log.Printf("api: migration failed: %v", merr)
				} else if n > 0 {
					log.Printf("api: %d migrations applied", n)
				} else {
					log.Printf("api: database schema up to date")
				}
				cancel()
			}
			// Fail-closed boot gate for tenant isolation. The API connects as the table owner, for
			// whom RLS is ignored unless FORCEd, so if migration 000050 is missing or half-applied,
			// every scoped read would silently return unfiltered, cross-tenant rows. Refuse to start
			// rather than run with isolation off. (Set DEUSWATCH_SKIP_RLS_CHECK=1 only for a
			// deliberate pre-000050 rollback.)
			if skip, _ := strconv.ParseBool(getenv("DEUSWATCH_SKIP_RLS_CHECK", "0")); !skip {
				actx, acancel := context.WithTimeout(context.Background(), 10*time.Second)
				if aerr := st.AssertRLSEnforced(actx); aerr != nil {
					acancel()
					log.Fatalf("api: %v", aerr)
				}
				acancel()
				log.Printf("api: tenant isolation (RLS) verified on all scoped tables")
			}
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", rootHandler)
	mux.HandleFunc("/healthz", healthzHandler)
	mux.HandleFunc("/readyz", readyzHandler)

	// Public one-line agent installer: scripts + cross-compiled binaries (no auth;
	// the enrollment token is the credential). Binaries come from AGENT_BIN_DIR.
	agentBinDir := getenv("AGENT_BIN_DIR", "/agents")
	// Say at startup whether the binaries this manager serves can be accepted by a host that
	// requires signed updates. Discovering that later, from each endpoint's own log after every
	// agent refused to update, is the failure this line prevents.
	signing.ReportArtifactSignatures(agentBinDir)
	ai := agentinstall.New(agentBinDir, getenv("PUBLIC_API_PORT", "8080"), getenv("PUBLIC_GATEWAY_PORT", "8443"))
	mux.HandleFunc("GET /api/agent/install.sh", ai.InstallSh)
	mux.HandleFunc("GET /api/agent/install.ps1", ai.InstallPs1)
	mux.HandleFunc("GET /api/agent/install-macos.sh", ai.InstallMacOS)
	mux.HandleFunc("GET /api/agent/install-info", ai.InstallInfo)
	mux.HandleFunc("GET /api/agent/binary/{os}/{arch}", ai.Binary)

	if st != nil {
		authStore := auth.NewStore(st.Pool())
		seedAdmin(authStore)

		// Detection rules: seed the bundled rules into the DB on first start, then serve CRUD.
		ruleStore := rules.NewStore(st.Pool())
		sctx, scancel := context.WithTimeout(context.Background(), 20*time.Second)
		rulesDir := getenv("RULES_DIR", "/rules/sigma")
		if n, serr := ruleStore.SeedFromDir(sctx, rulesDir); serr != nil {
			log.Printf("api: rule seed: %v", serr)
		} else if n > 0 {
			log.Printf("api: seeded %d builtin detection rules", n)
		}
		// On upgrades, add any newly-bundled builtin rules the DB doesn't have yet.
		if n, serr := ruleStore.SyncBuiltinsFromDir(sctx, rulesDir); serr != nil {
			log.Printf("api: rule sync: %v", serr)
		} else if n > 0 {
			log.Printf("api: added %d new builtin detection rules", n)
		}
		scancel()

		// Custom decoders (data-driven log-source support): seed/sync the bundled examples,
		// then manage from the UI; the gateway loads the enabled set and live-reloads.
		decoderStore := decoders.NewStore(st.Pool())
		dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Second)
		if n, derr := decoderStore.SyncBuiltinsFromDir(dctx, getenv("DECODERS_DIR", "/decoders")); derr != nil {
			log.Printf("api: decoder sync: %v", derr)
		} else if n > 0 {
			log.Printf("api: added %d builtin decoder(s)", n)
		}
		dcancel()

		// Activate the enabled decoder set in THIS process too (+ live-reload), so raw lines
		// ingested via the webhook are normalized with the operator's custom decoders - the
		// gateway has its own copy for agent traffic; the API needs one for the webhook.
		if set, derr := decoderStore.EnabledSet(context.Background()); derr == nil {
			ingest.SetDecoders(set)
		}
		go reloadAPIDecoders(context.Background(), decoderStore)

		// Remediation playbooks (design doc section 9): seed/sync the bundled catalog
		// (rules/playbooks/), then manage from the UI; the worker live-reloads the
		// enabled set and stamps the matching playbook onto every fired alert.
		playbookStore := playbooks.NewStore(st.Pool())
		pbctx, pbcancel := context.WithTimeout(context.Background(), 20*time.Second)
		if n, perr := playbookStore.SyncBuiltinsFromDir(pbctx, getenv("PLAYBOOKS_DIR", "/rules/playbooks")); perr != nil {
			log.Printf("api: playbook sync: %v", perr)
		} else if n > 0 {
			log.Printf("api: added %d builtin playbook(s)", n)
		}
		pbcancel()

		// Public (no token).
		mux.HandleFunc("/api/login", authStore.LoginHandler())

		// Self-registration (optional, DISABLED by default): admins create users in the UI.
		// Set REGISTRATION_ENABLED=1 to allow new viewer-role accounts from the login page.
		registrationEnabled, _ := strconv.ParseBool(getenv("REGISTRATION_ENABLED", "0"))
		mux.HandleFunc("/api/auth/config", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]bool{"registration_enabled": registrationEnabled})
		})
		if registrationEnabled {
			mux.HandleFunc("/api/register", authStore.RegisterHandler())
			log.Printf("api: self-registration ENABLED (set REGISTRATION_ENABLED=0 to disable)")
		} else {
			log.Printf("api: self-registration disabled (set REGISTRATION_ENABLED=1 to enable)")
		}

		// Short-TTL cache for the assembled dashboard payload (see dashboardCache). Shared across all
		// dashboard requests, keyed by tenant scope + window so the 5s UI poll on a heavy 30-day view
		// doesn't re-run ~15 aggregations every tick.
		dashCache := newDashboardCache(30 * time.Second)

		// withScope opens the request's tenant scope: it resolves the user's accessible tenants
		// (union across their workspaces, optionally narrowed by the X-Workspace-ID header) and runs
		// the handler inside a store transaction carrying that scope, so Postgres RLS (enabled in a
		// later migration) filters every query. A platform super-admin (manage_tenants) gets the
		// bypass. Until RLS is forced this is a no-op on behaviour beyond wrapping each request in a
		// transaction. Only tenant-data handlers need it; auth-only routes below skip it.
		withScope := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				u, ok := auth.UserFrom(r.Context())
				if !ok {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				tenantIDs, err := st.ResolveUserScope(r.Context(), u.ID, r.Header.Get("X-Workspace-ID"))
				if err != nil {
					// The error was previously discarded, so a starved connection pool surfaced as
					// a bare "scope resolution failed" with the cause nowhere. Log it and say 503:
					// this is a database query, and when it cannot run the server is unavailable,
					// not confused about the request.
					log.Printf("api: scope resolution failed for user %s: %v", u.ID, err)
					http.Error(w, "the database is not reachable right now", http.StatusServiceUnavailable)
					return
				}
				// ran distinguishes the two ways this can fail, and they need opposite handling.
				// WithTenantScope errors either because it could not BEGIN, in which case the
				// handler never ran and nothing has been written, or because the COMMIT failed
				// after the handler already wrote a full response. Answering in the second case
				// would be a second WriteHeader on the same response: Go logs "superfluous" and
				// the client gets a body with an error glued to the end of its payload.
				// Scope key for caches that must stay tenant-isolated (e.g. the dashboard cache). A
				// platform super-admin spans all tenants, so they share one "super" bucket; everyone
				// else keys on their sorted tenant set, so two users with the same tenants share a
				// cache entry and users with different tenants never can.
				super := u.Can(auth.PermManageTenants)
				scopeKey := "super"
				if !super {
					sorted := append([]string(nil), tenantIDs...)
					sort.Strings(sorted)
					scopeKey = strings.Join(sorted, ",")
				}
				ran := false
				if serr := st.WithTenantScope(r.Context(), tenantIDs, super,
					func(sctx context.Context) error {
						ran = true
						next.ServeHTTP(w, r.WithContext(withScopeKey(sctx, scopeKey)))
						return nil
					}); serr != nil {
					log.Printf("api: request scope transaction failed (handler ran=%v): %v", ran, serr)
					// Before this, a BEGIN failure wrote nothing at all, so net/http sent a bare
					// 200 with an empty body and the UI rendered an inexplicably empty page.
					// Under pool starvation that is the common failure, and it has to look like
					// one to the client.
					if !ran {
						http.Error(w, "the database is not reachable right now", http.StatusServiceUnavailable)
					}
				}
			})
		}

		// Protected: requires a valid session + permission, then runs inside the tenant scope.
		protect := func(p auth.Permission, h http.HandlerFunc) http.Handler {
			return authStore.Middleware(auth.RequirePermission(p, withScope(h)))
		}

		// resolveScope is like withScope but opens NO transaction: it resolves the caller's tenant
		// scope and stashes it in ctx (ScopeInfo + the cache scope key), leaving the handler to do its
		// own scoping. For read-only handlers that fan their queries out into their own parallel scoped
		// transactions (the dashboard) - holding an outer transaction while they do would pin a
		// connection and risk starving the pool against the ones they open.
		resolveScope := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				u, ok := auth.UserFrom(r.Context())
				if !ok {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				tenantIDs, err := st.ResolveUserScope(r.Context(), u.ID, r.Header.Get("X-Workspace-ID"))
				if err != nil {
					log.Printf("api: scope resolution failed for user %s: %v", u.ID, err)
					http.Error(w, "the database is not reachable right now", http.StatusServiceUnavailable)
					return
				}
				super := u.Can(auth.PermManageTenants)
				scopeKey := "super"
				if !super {
					sorted := append([]string(nil), tenantIDs...)
					sort.Strings(sorted)
					scopeKey = strings.Join(sorted, ",")
				}
				ctx := store.WithScopeInfo(r.Context(), tenantIDs, super)
				ctx = withScopeKey(ctx, scopeKey)
				next.ServeHTTP(w, r.WithContext(ctx))
			})
		}
		// protectRead is protect for read-only handlers that do their own parallel scoping via
		// resolveScope (no outer transaction held).
		protectRead := func(p auth.Permission, h http.HandlerFunc) http.Handler {
			return authStore.Middleware(auth.RequirePermission(p, resolveScope(h)))
		}
		// sys wraps a non-session system endpoint (token-authed integration feeds, the ML bridge and
		// subscription pull) in a super-admin scope so its store reads/writes bypass RLS. These feeds
		// legitimately span all tenants today; per-credential tenant scoping is future work. Without
		// this they would hit the unscoped fail-closed path and return zero rows once RLS is forced.
		// selfAuthScoped wraps a handler that AUTHENTICATES ITSELF and needs a system-scoped
		// transaction to do its work.
		//
		// It is named this way because the old name, `sys`, read like "system" and so like a
		// privilege check. It is not one. It performs NO authentication and NO authorization: it
		// opens a transaction with SUPERADMIN tenant scope, meaning the handler inside sees every
		// workspace's data, and then calls the handler. A route added here without its own
		// credential check would be open to the internet, across all tenants, and nothing in the
		// type system or the review diff would say so.
		//
		// Every current user carries its own credential, and that is the condition for being
		// here:
		//   /api/enroll            a single-use enrollment token in the body
		//   /api/ml/*              ML_API_TOKEN, constant-time, 404 when unset
		//   /api/subscribe/*       a subscriber token, see docs/subscription-api.md
		//   /api/sensors/ingest    a per-sensor ingest key
		//
		// Do not add a route here until you can add its line to that list.
		selfAuthScoped := func(h http.HandlerFunc) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if serr := st.WithTenantScope(r.Context(), nil, true, func(sctx context.Context) error {
					h(w, r.WithContext(sctx))
					return nil
				}); serr != nil {
					log.Printf("api: system scope transaction failed: %v", serr)
				}
			}
		}
		mux.Handle("/api/me", authStore.Middleware(authStore.MeHandler()))
		mux.Handle("/api/me/password", authStore.Middleware(authStore.ChangePasswordHandler()))
		mux.Handle("/api/logout", authStore.Middleware(authStore.LogoutHandler()))
		mux.Handle("/api/users", protect(auth.PermManageUsers, authStore.UsersHandler()))
		mux.Handle("PUT /api/users/{id}", protect(auth.PermManageUsers, authStore.UpdateUserHandler()))
		mux.Handle("DELETE /api/users/{id}", protect(auth.PermManageUsers, authStore.DeleteUserHandler()))
		mux.Handle("/api/permissions", protect(auth.PermManageUsers, authStore.PermissionsHandler()))

		// 2FA self-service (own account; authenticated is enough).
		mux.Handle("/api/2fa/setup", authStore.Middleware(authStore.Setup2FAHandler()))
		mux.Handle("/api/2fa/enable", authStore.Middleware(authStore.Enable2FAHandler()))
		mux.Handle("/api/2fa/disable", authStore.Middleware(authStore.Disable2FAHandler()))

		// Agent enrollment (needs the CA to issue a per-agent unique certificate).
		if ca, err := mtls.LoadCA(getenv("CERT_DIR", "deploy/certs")); err != nil {
			log.Printf("api: CA not loaded, enrollment disabled: %v", err)
		} else {
			enrollStore := enroll.NewStore(st.Pool(), ca)
			// PUBLIC (the enrollment token is the credential). It writes agents + claims a token, both
			// now RLS-forced, so it runs inside a super-admin scope, the enrolling agent's tenant comes
			// from the token, and the row is stamped with it regardless of any caller scope.
			mux.HandleFunc("/api/enroll", selfAuthScoped(enrollStore.EnrollHandler()))
			mux.Handle("/api/agents/tokens", protect(auth.PermManageAgents, enrollStore.TokenHandler()))
			mux.Handle("/api/agents", protect(auth.PermViewDashboard, enrollStore.AgentsHandler()))
			mux.Handle("POST /api/agents/{id}/revoke", protect(auth.PermManageAgents, enrollStore.RevokeHandler()))
			// Action subpath (not `DELETE /api/agents/{id}`): a bare {id} at that position collides
			// with the literal `/api/agents/tokens` under Go's ServeMux conflict rules. Matches the
			// existing revoke/config/update convention.
			mux.Handle("POST /api/agents/{id}/delete", protect(auth.PermManageAgents, enrollStore.DeleteHandler()))
			mux.Handle("PUT /api/agents/{id}/config", protect(auth.PermManageAgents, enrollStore.SetConfigHandler()))
			mux.Handle("DELETE /api/agents/{id}/config", protect(auth.PermManageAgents, enrollStore.ClearConfigHandler()))
			mux.Handle("PUT /api/agents/{id}/group", protect(auth.PermManageAgents, enrollStore.SetAgentGroupHandler()))
			mux.Handle("GET /api/agent-groups", protect(auth.PermManageAgents, enrollStore.GroupsHandler()))
			mux.Handle("POST /api/agent-groups", protect(auth.PermManageAgents, enrollStore.GroupsHandler()))
			mux.Handle("PUT /api/agent-groups/{id}/config", protect(auth.PermManageAgents, enrollStore.SetGroupConfigHandler()))
			mux.Handle("DELETE /api/agent-groups/{id}", protect(auth.PermManageAgents, enrollStore.DeleteGroupHandler()))
			// v2.12.0: queue an in-place self-update for the named agent; picked up on next
			// heartbeat, agent atomically replaces its own binary + exits, systemd restarts it.
			mux.Handle("POST /api/agents/{name}/update", protect(auth.PermManageAgents, enrollStore.RequestUpdateHandler()))
		}

		// Process-level malware detection (Phase 6): WIP, the handlers in
		// cmd/api/process_threats_handlers.go reference symbols (tenancy.TenantIDFromContext,
		// store.GetAgents) that don't exist in this codebase, so that file carries the
		// `//go:build wip_process_threats` tag and its routes stay disabled here until the API
		// layer is completed against the request-scoped tenancy model.
		// mux.Handle("POST /api/agents/{id}/process-snapshots", protect(auth.PermViewDashboard, ingestProcessSnapshotHandler(st)))
		// mux.Handle("GET /api/threats", protect(auth.PermViewDashboard, getProcessThreatsHandler(st)))
		// mux.Handle("GET /api/agents/{id}/threats", protect(auth.PermViewDashboard, getAgentThreatsHandler(st)))
		// mux.Handle("POST /api/threats/{id}/resolve", protect(auth.PermManageTickets, resolveThreatHandler(st)))
		// Response store, declared early so the events/alerts/search handlers can read the internal
		// whitelist for the INBOUND/OUTBOUND/LATERAL direction tag. Its engine is built later.
		respStore := respond.NewStore(st.Pool())
		mux.Handle("/api/events", protect(auth.PermViewDashboard, eventsHandler(st, respStore)))
		mux.Handle("GET /api/events/search", protect(auth.PermViewDashboard, searchEventsHandler(st, respStore)))
		mux.Handle("POST /api/export/events", protect(auth.PermViewDashboard, exportEventsHandler(st)))
		mux.Handle("POST /api/export/report", protect(auth.PermViewDashboard, exportReportHandler(st)))
		mux.Handle("/api/alerts", protect(auth.PermViewDashboard, alertsHandler(st, respStore)))
		mux.Handle("/api/stats", protect(auth.PermViewDashboard, statsHandler(st)))
		mux.Handle("/api/report", protect(auth.PermViewDashboard, reportHandler(st)))
		mux.Handle("GET /api/report/summary", protect(auth.PermViewDashboard, reportSummaryGetHandler(st)))
		mux.Handle("POST /api/report/summary", protect(auth.PermViewDashboard, reportSummaryGenerateHandler(st)))
		mux.Handle("GET /api/report/ai-config", protect(auth.PermViewDashboard, reportAIConfigGetHandler(st)))
		mux.Handle("PUT /api/report/ai-config", protect(auth.PermManageSettings, reportAIConfigSetHandler(st)))

		// Conversational assistant (ADR 0003, phase 1): read-only, no tools, opt-in via an LLM
		// integration whose purpose is "assistant". view_dashboard is the right gate because it
		// can answer nothing the caller could not already read on the Dashboard.
		assistantBudget := newAssistantBudget()
		mux.Handle("GET /api/assistant/status", protect(auth.PermViewDashboard, assistantStatusHandler(st)))
		mux.Handle("POST /api/assistant/chat", protect(auth.PermViewDashboard, assistantChatHandler(st, assistantBudget)))
		// The persona is readable by anyone who can use the assistant (it is what they are talking
		// to) but writable only with manage_settings: it steers every answer the platform gives.
		// The transcript is the caller's own, so view_dashboard is the right gate: it is exactly the
		// permission needed to have had the conversation in the first place.
		mux.Handle("/api/assistant/history", protect(auth.PermViewDashboard, assistantHistoryHandler(st)))
		mux.Handle("DELETE /api/assistant/history/{id}", protect(auth.PermViewDashboard, assistantMessageHandler(st)))
		// Durable facts, as opposed to the transcript above: these are injected into every prompt,
		// so the operator must be able to see and withdraw them.
		mux.Handle("/api/assistant/memory", protect(auth.PermViewDashboard, assistantMemoryHandler(st)))
		mux.Handle("DELETE /api/assistant/memory/{id}", protect(auth.PermViewDashboard, assistantMemoryItemHandler(st)))
		mux.Handle("GET /api/assistant/config", protect(auth.PermViewDashboard, assistantConfigGetHandler(st)))
		mux.Handle("PUT /api/assistant/config", protect(auth.PermManageSettings, assistantConfigSetHandler(st)))

		// Threat-scoring weights (composite score + suspicious-IP watchlist), UI-tunable.
		mux.Handle("GET /api/score-config", protect(auth.PermViewDashboard, scoreConfigGetHandler(st)))
		mux.Handle("PUT /api/score-config", protect(auth.PermManageSettings, scoreConfigSetHandler(st)))

		// ML bridge: a token-authed API for an external anomaly-detection batch (e.g. an Isolation
		// Forest) to pull per-IP features and write anomaly_score back. Token-based (like the
		// ingest webhook) so a cron/Python job can call it without a UI session. Off (404) unless
		// ML_API_TOKEN is set.
		mux.HandleFunc("GET /api/ml/ip-features", selfAuthScoped(mlFeaturesHandler(st)))
		mux.HandleFunc("POST /api/ml/anomaly", selfAuthScoped(mlAnomalyHandler(st)))

		// Subscription API (the sellable rich-log product): external subscribers PULL enriched
		// events / threat indicators with a per-subscriber API key (no UI session). Admins manage
		// the keys under manage_integrations. See internal/store/subscriptions.go + docs.
		mux.HandleFunc("GET /api/subscribe/events", selfAuthScoped(subscribeEventsHandler(st)))
		mux.HandleFunc("GET /api/subscribe/indicators", selfAuthScoped(subscribeIndicatorsHandler(st)))
		mux.Handle("GET /api/subscriptions", protect(auth.PermManageIntegrations, subscriptionsListHandler(st)))
		mux.Handle("POST /api/subscriptions", protect(auth.PermManageIntegrations, subscriptionCreateHandler(st)))
		mux.Handle("POST /api/subscriptions/{id}/toggle", protect(auth.PermManageIntegrations, subscriptionToggleHandler(st)))
		mux.Handle("DELETE /api/subscriptions/{id}", protect(auth.PermManageIntegrations, subscriptionDeleteHandler(st)))

		// Multi-tenancy admin (Phase 4). Listing tenants + one's own workspaces is view-level so the
		// workspace switcher and the enrollment tenant picker work for every operator; mutations are
		// gated by manage_tenants / manage_workspaces.
		mux.Handle("GET /api/tenants", protect(auth.PermViewDashboard, tenantsListHandler(st)))
		mux.Handle("POST /api/tenants", protect(auth.PermManageTenants, tenantCreateHandler(st)))
		mux.Handle("DELETE /api/tenants/{id}", protect(auth.PermManageTenants, tenantDeleteHandler(st)))
		mux.Handle("GET /api/workspaces", protect(auth.PermViewDashboard, myWorkspacesHandler(st)))
		mux.Handle("GET /api/admin/workspaces", protect(auth.PermManageWorkspaces, workspacesAdminListHandler(st)))
		mux.Handle("POST /api/admin/workspaces", protect(auth.PermManageWorkspaces, workspaceCreateHandler(st)))
		mux.Handle("DELETE /api/admin/workspaces/{id}", protect(auth.PermManageWorkspaces, workspaceDeleteHandler(st)))
		mux.Handle("GET /api/admin/workspaces/{id}/tenants", protect(auth.PermManageWorkspaces, workspaceTenantsHandler(st)))
		mux.Handle("PUT /api/admin/workspaces/{id}/tenants", protect(auth.PermManageWorkspaces, workspaceTenantsHandler(st)))
		mux.Handle("GET /api/admin/workspaces/{id}/members", protect(auth.PermManageWorkspaces, workspaceMembersHandler(st)))
		mux.Handle("PUT /api/admin/workspaces/{id}/members", protect(auth.PermManageWorkspaces, workspaceMembersHandler(st)))

		// Versioned FIM snapshots (ADR 0002): browse the dated version timeline of watched files.
		// Software inventory (Vulnerability Assessment, phase 1): the fleet's OS/package summary,
		// and one agent's package list. Read-only, dashboard-level.
		mux.Handle("GET /api/metrics/hosts", protect(auth.PermViewDashboard, metricsHostsHandler(st)))
		mux.Handle("GET /api/metrics/latest", protect(auth.PermViewDashboard, metricsLatestHandler(st)))
		mux.Handle("GET /api/fim/alert-counts", protect(auth.PermViewDashboard, fimAlertCountsHandler(st)))
		mux.Handle("GET /api/metrics", protect(auth.PermViewDashboard, metricsHandler(st)))
		mux.Handle("GET /api/inventory", protect(auth.PermViewDashboard, inventorySummaryHandler(st)))
		mux.Handle("GET /api/inventory/packages", protect(auth.PermViewDashboard, inventoryPackagesHandler(st)))
		// The asset register's operator-owned half: writing it needs manage_settings, exporting it
		// only needs the permission that already shows the same rows on screen.
		mux.Handle("PUT /api/inventory/asset", protect(auth.PermManageSettings, assetDetailsHandler(st)))
		mux.Handle("GET /api/inventory/export.csv", protect(auth.PermViewDashboard, assetExportHandler(st)))
		// Who was signed in to a shared workstation, and when (gap 5).
		mux.Handle("GET /api/sessions", protect(auth.PermViewDashboard, workSessionsHandler(st)))
		// ISO 27001 control evidence (gap 10). manage_settings: it aggregates the account
		// roster, the audit log and the response history into one document.
		mux.Handle("GET /api/compliance/iso27001", protect(auth.PermManageSettings, complianceHandler(st)))
		// Environmental sensors (gap 6). The board is readable with view_dashboard and the handler
		// itself gates writes on manage_settings, since the ingest key goes out only to a writer.
		mux.Handle("/api/sensors", protect(auth.PermViewDashboard, envSensorsHandler(st)))
		// The push intake authenticates with the sensor's own key, so it takes no session at all.
		mux.HandleFunc("POST /api/sensors/ingest", selfAuthScoped(envIngestHandler(st)))
		// Vendor access windows (RV-01, S5). List is view_dashboard; the handler gates writes on
		// manage_settings, because a window is an access control.
		mux.Handle("/api/vendor-accounts", protect(auth.PermViewDashboard, vendorAccountsHandler(st)))
		mux.Handle("DELETE /api/vendor-accounts/{id}", protect(auth.PermManageSettings, vendorAccountDeleteHandler(st)))
		// Performance scorecard (Kartu Kinerja, M3). Read is view_dashboard; importing the test log
		// and manual figures are manage_settings; flagging a false positive is ack_alert. Writes are
		// audited inside the handlers.
		mux.Handle("GET /api/scorecard", protect(auth.PermViewDashboard, scorecardHandler(st)))
		mux.Handle("POST /api/scorecard/import", protect(auth.PermManageSettings, scorecardImportHandler(st, authStore)))
		mux.Handle("POST /api/scorecard/inputs", protect(auth.PermManageSettings, scorecardInputHandler(st, authStore)))
		mux.Handle("POST /api/alert-reviews", protect(auth.PermAckAlert, alertReviewHandler(st, authStore)))
		mux.Handle("GET /api/vulnerabilities", protect(auth.PermViewDashboard, vulnSummaryHandler(st)))
		mux.Handle("GET /api/vulnerabilities/agent", protect(auth.PermViewDashboard, vulnAgentHandler(st)))
		mux.Handle("POST /api/vulnerabilities/rematch", protect(auth.PermManageSettings, vulnRematchHandler(st)))
		// Software Composition Analysis (Agent Health): per-agent language-dependency vulns from Trivy.
		mux.Handle("GET /api/sca", protect(auth.PermViewDashboard, scaSummaryHandler(st)))
		mux.Handle("GET /api/sca/agent", protect(auth.PermViewDashboard, scaAgentHandler(st)))
		mux.Handle("GET /api/benchmarks", protect(auth.PermViewDashboard, benchmarkSummaryHandler(st)))
		mux.Handle("GET /api/benchmarks/checks", protect(auth.PermViewDashboard, benchmarkChecksHandler(st)))
		mux.Handle("GET /api/sca-policies", protect(auth.PermViewDashboard, scaPoliciesHandler(st)))
		mux.Handle("POST /api/sca-policies", protect(auth.PermManageSettings, scaPoliciesHandler(st)))
		mux.Handle("PUT /api/sca-policies/{id}/enabled", protect(auth.PermManageSettings, scaPolicyEnableHandler(st)))
		mux.Handle("DELETE /api/sca-policies/{id}", protect(auth.PermManageSettings, scaPolicyDeleteHandler(st)))

		mux.Handle("GET /api/fim/snapshots/paths", protect(auth.PermViewDashboard, fimSnapshotPathsHandler(st)))
		mux.Handle("GET /api/fim/snapshots", protect(auth.PermViewDashboard, fimSnapshotsHandler(st)))
		mux.Handle("GET /api/fim/actions", protect(auth.PermViewDashboard, fimActionsHandler(st)))
		mux.Handle("POST /api/fim/snapshot-now", protect(auth.PermManageAgents, fimSnapshotNowHandler(st)))
		mux.Handle("POST /api/fim/quarantine", protect(auth.PermApproveRemediation, fimQuarantineHandler(st)))
		mux.Handle("POST /api/fim/restore-version", protect(auth.PermApproveRemediation, fimRestoreVersionHandler(st)))
		mux.Handle("POST /api/fim/bulk-restore", protect(auth.PermApproveRemediation, fimBulkRestoreHandler(st)))

		// Ransomware kill-switch: viewing proposals is a dashboard right, but authorizing a
		// process termination requires approve-remediation - the same bar as other destructive
		// response actions.
		mux.Handle("GET /api/kill-requests", protect(auth.PermViewDashboard, killListHandler(st)))
		mux.Handle("POST /api/kill-requests/approve", protect(auth.PermApproveRemediation, killDecisionHandler(st, true)))
		mux.Handle("POST /api/kill-requests/dismiss", protect(auth.PermApproveRemediation, killDecisionHandler(st, false)))

		// Backend component liveness. /healthz only proves THIS process is up; this reports the
		// worker, whose absence silently stops the whole detection pipeline.
		mux.Handle("GET /api/system/services", protect(auth.PermViewDashboard, serviceHealthHandler(st)))

		// Log storage health (size, retention/compression, replication) for the dashboard.
		mux.Handle("GET /api/storage/status", protect(auth.PermViewDashboard, storageStatusHandler(st)))
		mux.Handle("PUT /api/storage/retention", protect(auth.PermManageSettings, storageRetentionHandler(st)))

		// Software update check (read-only; never executes an update).
		mux.Handle("GET /api/update-check", protect(auth.PermViewDashboard, updateCheckHandler()))
		// v2.12.0: lightweight local-only "what version is this manager running?" for the UI
		// to gate the per-agent Update button. Distinct from /api/update-check which reaches
		// out to GitHub, that one is slow and unnecessary just to fill a table cell.
		mux.Handle("GET /api/manager-version", protect(auth.PermViewDashboard, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"version": appVersion()})
		})))

		// CTI enrichment: dedup cache TTL (UI-managed).

		// Notifications: alert severity threshold + scheduled report delivery to channels.
		mux.Handle("GET /api/notify-config", protect(auth.PermViewDashboard, notifyConfigGetHandler(st)))
		mux.Handle("PUT /api/notify-config", protect(auth.PermManageSettings, notifyConfigSetHandler(st)))

		// Config profile: export/import all settings to clone one server's setup onto another.
		mux.Handle("GET /api/config/export", protect(auth.PermManageSettings, configExportHandler(st)))
		mux.Handle("POST /api/config/import", protect(auth.PermManageSettings, configImportHandler(st)))

		// Customizable dashboard: aggregated series + per-user widget layout.
		mux.Handle("GET /api/dashboard", protectRead(auth.PermViewDashboard, dashboardDataHandler(st, dashCache)))
		mux.Handle("GET /api/dashboard/attacks/geo", protect(auth.PermViewDashboard, attackGeoHandler(st, respStore)))
		mux.Handle("GET /api/dashboard/timeline-by-tenant", protect(auth.PermManageTenants, dashboardTenantTimelineHandler(st)))
		mux.Handle("GET /api/dashboard/layout", protect(auth.PermViewDashboard, getLayoutHandler(st)))
		mux.Handle("PUT /api/dashboard/layout", protect(auth.PermViewDashboard, saveLayoutHandler(st)))
		mux.Handle("DELETE /api/dashboard/layout", protect(auth.PermViewDashboard, deleteLayoutHandler(st)))

		// Response engine: the block approval workflow (executed via the same responder
		// as the worker, RESPONDER/RESPONSE_LIVE). See internal/respond. respStore was created
		// earlier (needed by the events handlers for direction tagging).
		respEngine := respond.NewEngine(respStore, respond.ResponderFromEnv(), respond.DefaultBanPolicy(), false)
		// Blocklist feed (pull model): a token-gated, unauthenticated URL that serves the active
		// banned IPs as a plaintext/JSON list, so any external firewall that fetches a dynamic
		// block list (Palo Alto EDL, OPNsense URL-table alias, pfSense pfBlockerNG, MikroTik
		// fetch) can mirror our bans. The token is UI-managed (Response page); an existing
		// BLOCKLIST_FEED_TOKEN env is seeded into the DB once so it keeps working.
		if sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second); true {
			if err := respStore.SeedFeedTokenFromEnv(sctx, os.Getenv("BLOCKLIST_FEED_TOKEN")); err != nil {
				log.Printf("api: seed feed token: %v", err)
			}
			cancel()
		}
		// Raw-log ingest webhook (e.g. a Wazuh manager pushing alerts). Token-authed like the
		// blocklist feed; publishes normalized events to NATS so they flow through the normal
		// pipeline. The token is UI-managed (Integrations page) and read per request, so
		// enable/regenerate/disable take effect immediately; an existing INGEST_WEBHOOK_TOKEN
		// env is seeded into the DB once so it keeps working. Route needs a reachable NATS.
		if sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second); true {
			if err := st.SeedWebhookTokenFromEnv(sctx, os.Getenv("INGEST_WEBHOOK_TOKEN")); err != nil {
				log.Printf("api: seed webhook token: %v", err)
			}
			cancel()
		}
		if natsURL := os.Getenv("NATS_URL"); natsURL != "" {
			if b, berr := bus.Connect(context.Background(), natsURL); berr != nil {
				log.Printf("api: ingest webhook disabled, NATS unavailable: %v", berr)
			} else {
				hook := ingesthook.New(b, st.WebhookToken).WithTenant(st.WebhookDefaultTenantID)
				mux.Handle("POST /api/ingest/webhook", hook)
				// Config endpoints for the Integrations-page panel (admin-managed inbound secret).
				mux.Handle("GET /api/ingest-config", protect(auth.PermManageIntegrations, ingestConfigHandler(st)))
				mux.Handle("POST /api/ingest-config/regenerate", protect(auth.PermManageIntegrations, ingestRegenerateHandler(st)))
				mux.Handle("POST /api/ingest-config/disable", protect(auth.PermManageIntegrations, ingestDisableHandler(st)))
				mux.Handle("PUT /api/ingest-config/default-tenant", protect(auth.PermManageIntegrations, ingestDefaultTenantHandler(st)))
				if hook.Enabled() {
					log.Printf("api: raw-log ingest webhook active (POST /api/ingest/webhook?token=...)")
				} else {
					log.Printf("api: ingest webhook route registered but OFF (enable it on the Integrations page)")
				}
			}
		}

		mux.HandleFunc("GET /api/blocklist", blocklistFeedHandler(respStore, respStore.FeedToken))
		mux.Handle("GET /api/blocklist-config", protect(auth.PermManageSettings, blocklistConfigHandler(respStore)))
		mux.Handle("POST /api/blocklist-config/regenerate", protect(auth.PermManageSettings, blocklistRegenerateHandler(respStore)))
		mux.Handle("GET /api/response/enforcement", protect(auth.PermViewDashboard, enforcementHandler(st, respStore.FeedToken)))
		mux.Handle("GET /api/response/decision-table", protect(auth.PermViewDashboard, decisionTableHandler()))
		mux.Handle("/api/responses", protect(auth.PermViewDashboard, responsesHandler(respStore)))
		mux.Handle("GET /api/responses/offenders", protect(auth.PermViewDashboard, offendersHandler(respStore)))
		mux.Handle("POST /api/responses/dismiss-ip", protect(auth.PermApproveRemediation, dismissIPHandler(respStore)))
		mux.Handle("POST /api/responses/ban", protect(auth.PermExecuteBlock, banIPHandler(respEngine, respStore)))
		mux.Handle("POST /api/responses/{id}/approve", protect(auth.PermApproveRemediation, approveResponseHandler(respEngine)))
		mux.Handle("POST /api/responses/{id}/dismiss", protect(auth.PermApproveRemediation, dismissResponseHandler(respEngine)))
		mux.Handle("POST /api/responses/{id}/unban", protect(auth.PermApproveRemediation, unbanResponseHandler(respEngine)))

		// Progressive-ban policy (escalation ladder). View for anyone with the dashboard;
		// edit requires manage_settings. The worker live-reloads it.
		mux.Handle("GET /api/ban-policy", protect(auth.PermViewDashboard, banPolicyGetHandler(respStore)))
		mux.Handle("PUT /api/ban-policy", protect(auth.PermManageSettings, banPolicySetHandler(respStore)))
		mux.Handle("GET /api/kill-policy", protect(auth.PermViewDashboard, killPolicyGetHandler(respStore)))
		mux.Handle("PUT /api/kill-policy", protect(auth.PermManageSettings, killPolicySetHandler(respStore)))

		// IP whitelist: trusted IPs/CIDRs the response engine never bans.
		mux.Handle("GET /api/whitelist", protect(auth.PermViewDashboard, whitelistListHandler(respStore)))
		mux.Handle("POST /api/whitelist", protect(auth.PermManageSettings, whitelistAddHandler(respStore)))
		mux.Handle("DELETE /api/whitelist/{id}", protect(auth.PermManageSettings, whitelistDeleteHandler(respStore)))

		// Network containment (host isolation): analyst list + approve/dismiss/release. The
		// edge-block half of a release executes via the same responder as the worker.
		containEngine := respond.NewContainmentEngine(respStore, respond.ResponderFromEnv(), false)
		mux.Handle("GET /api/containments", protect(auth.PermViewDashboard, containmentsHandler(respStore)))
		mux.Handle("POST /api/containments/{id}/approve", protect(auth.PermApproveRemediation, approveContainmentHandler(containEngine)))
		mux.Handle("POST /api/containments/{id}/dismiss", protect(auth.PermApproveRemediation, dismissContainmentHandler(containEngine)))
		mux.Handle("POST /api/containments/{id}/release", protect(auth.PermApproveRemediation, releaseContainmentHandler(containEngine)))

		// Integrations registry (firewalls, bouncers, CTI providers). Secret config
		// fields are encrypted at rest with the secrets cipher.
		// Also kept for the service-health checks below, whose request credentials are sealed with
		// it at the API boundary.
		var secretCipher *secret.Cipher
		if cipher, dev, cerr := secret.FromEnv(); cerr != nil {
			log.Printf("api: secrets cipher unavailable, integrations disabled: %v", cerr)
		} else {
			if dev {
				log.Printf("api: SECRETS_KEY not set, using a DEV key (set SECRETS_KEY for production!)")
			}
			secretCipher = cipher
			intStore := integrations.NewStore(st.Pool(), cipher)
			mux.Handle("/api/integrations/types", protect(auth.PermManageIntegrations, intStore.TypesHandler()))
			mux.Handle("/api/integrations", protect(auth.PermManageIntegrations, intStore.CollectionHandler()))
			mux.Handle("/api/integrations/{id}", protect(auth.PermManageIntegrations, intStore.ItemHandler()))
		}

		// Service/API health checks: the endpoints the hospital's own workflows depend on. Reading
		// the board is a dashboard right; editing what gets probed (and with which credentials) is
		// a settings right.
		mux.Handle("GET /api/service-checks", protect(auth.PermViewDashboard, serviceChecksListHandler(st)))
		mux.Handle("GET /api/service-checks/{id}/history", protect(auth.PermViewDashboard, serviceCheckHistoryHandler(st)))
		mux.Handle("POST /api/service-checks", protect(auth.PermManageSettings, serviceCheckCreateHandler(st, secretCipher)))
		mux.Handle("PUT /api/service-checks/{id}", protect(auth.PermManageSettings, serviceCheckUpdateHandler(st, secretCipher)))
		mux.Handle("DELETE /api/service-checks/{id}", protect(auth.PermManageSettings, serviceCheckDeleteHandler(st)))
		mux.Handle("DELETE /api/service-checks/{id}/headers", protect(auth.PermManageSettings, serviceCheckClearHeadersHandler(st)))

		// SNMP devices: switches, access points and routers. Reading the board is a dashboard
		// right; changing what is polled (and with which credentials) is a settings right.
		mux.Handle("GET /api/snmp/devices", protect(auth.PermViewDashboard, snmpDevicesListHandler(st)))
		mux.Handle("GET /api/snmp/devices/{id}/interfaces", protect(auth.PermViewDashboard, snmpDeviceIfacesHandler(st)))
		mux.Handle("GET /api/snmp/devices/{id}/series", protect(auth.PermViewDashboard, snmpDeviceSeriesHandler(st)))
		mux.Handle("GET /api/snmp/sensors/{id}/history", protect(auth.PermViewDashboard, snmpSensorHistoryHandler(st)))
		mux.Handle("POST /api/snmp/devices", protect(auth.PermManageSettings, snmpDeviceCreateHandler(st, secretCipher)))
		mux.Handle("PUT /api/snmp/devices/{id}", protect(auth.PermManageSettings, snmpDeviceUpdateHandler(st, secretCipher)))
		mux.Handle("DELETE /api/snmp/devices/{id}", protect(auth.PermManageSettings, snmpDeviceDeleteHandler(st)))

		// Detection rules CRUD (Wazuh-style management).
		mux.Handle("/api/rules", protect(auth.PermManageRules, ruleStore.CollectionHandler()))
		mux.Handle("GET /api/rules/packs", protect(auth.PermManageRules, ruleStore.PacksHandler()))
		mux.Handle("POST /api/rules/packs/{id}/toggle", protect(auth.PermManageRules, ruleStore.PackToggleHandler()))
		mux.Handle("POST /api/rules/packs/{id}/install", protect(auth.PermManageRules, ruleStore.PackInstallHandler()))
		mux.Handle("POST /api/rules/packs/{id}/uninstall", protect(auth.PermManageRules, ruleStore.PackUninstallHandler()))
		mux.Handle("/api/rules/{id}", protect(auth.PermManageRules, ruleStore.ItemHandler()))
		mux.Handle("/api/decoders", protect(auth.PermManageRules, decoderStore.CollectionHandler()))
		mux.Handle("GET /api/decoders/samples", protect(auth.PermManageRules, decoderStore.SamplesHandler()))
		mux.Handle("POST /api/decoders/test", protect(auth.PermManageRules, decoderStore.TestHandler()))
		mux.Handle("/api/decoders/{id}", protect(auth.PermManageRules, decoderStore.ItemHandler()))
		mux.Handle("/api/playbooks", protect(auth.PermManageRules, playbookStore.CollectionHandler()))
		mux.Handle("/api/playbooks/{id}", protect(auth.PermManageRules, playbookStore.ItemHandler()))
		mux.Handle("POST /api/fim/restore", protect(auth.PermExecuteBlock, fimRestoreHandler(st)))

		// Tier-2 DFIR ticketing (case management).
		ticketStore := tickets.NewStore(st.Pool())
		// Ticket events reach the chat channels, because the field problem is that people answer
		// chat and ignore the queue. Resolution happens here in the API, so the API needs its own
		// dispatcher; without one configured, ticket notifications are simply off.
		if d, ok := notify.DispatcherFromEnv(); ok {
			ticketStore.SetNotifier(d.SendText)
		}
		mux.Handle("GET /api/tickets", protect(auth.PermViewTickets, ticketStore.ListHandler()))
		mux.Handle("POST /api/tickets", protect(auth.PermManageTickets, ticketStore.CreateHandler()))
		mux.Handle("GET /api/tickets/{id}", protect(auth.PermViewTickets, ticketStore.GetHandler()))
		mux.Handle("PUT /api/tickets/{id}", protect(auth.PermManageTickets, ticketStore.UpdateHandler()))
		mux.Handle("POST /api/tickets/{id}/comments", protect(auth.PermManageTickets, ticketStore.CommentHandler()))
		// The scorecard: how fast tickets are picked up and finished. Reading it is a ticket
		// right; changing what the automation does is a settings right.
		mux.Handle("GET /api/tickets/sla", protect(auth.PermViewTickets, ticketStore.SLAHandler()))
		mux.Handle("GET /api/tickets/automation", protect(auth.PermManageSettings, ticketStore.AutomationGetHandler()))
		mux.Handle("PUT /api/tickets/automation", protect(auth.PermManageSettings, ticketStore.AutomationSetHandler()))
	} else {
		// Without a DB: endpoints reply 503.
		mux.HandleFunc("/api/events", eventsHandler(nil, nil))
		mux.HandleFunc("/api/alerts", alertsHandler(nil, nil))
		mux.HandleFunc("/api/stats", statsHandler(nil))
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("DeusWatch API %s listening on %s", appVersion(), addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// reloadAPIDecoders keeps this process's decoder set in sync with UI edits (every 30s),
// so webhook-ingested raw lines are normalized with the operator's latest custom decoders.
func reloadAPIDecoders(ctx context.Context, ds *decoders.Store) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			rc, cancel := context.WithTimeout(ctx, 10*time.Second)
			if set, err := ds.EnabledSet(rc); err == nil {
				ingest.SetDecoders(set)
			}
			cancel()
		}
	}
}

// connectStoreWithRetry dials the store, retrying with backoff so the API survives
// starting before Postgres is ready, e.g. after a host/Docker Desktop reboot, where
// compose `depends_on` ordering is NOT honored and the API can win the race against
// the DB. Without this, a one-shot connect failure leaves every DB-backed route
// (including /api/login) unregistered → 404 until a manual restart. Returns nil only
// if the DB never becomes reachable within the window.
func connectStoreWithRetry(dsn string) *store.Store {
	const maxWait = 90 * time.Second
	deadline := time.Now().Add(maxWait)
	delay := time.Second
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s, err := store.Connect(ctx, dsn)
		cancel()
		if err == nil {
			return s
		}
		if time.Now().After(deadline) {
			log.Printf("api: store connect gave up after %s: %v", maxWait, err)
			return nil
		}
		log.Printf("api: store not ready (attempt %d): %v, retrying in %s", attempt, err, delay)
		time.Sleep(delay)
		if delay < 8*time.Second {
			delay *= 2
		}
	}
}

// seedAdmin creates the initial admin user if there are no users yet.
//
// With no ADMIN_PASSWORD it generates one and prints it once, rather than falling back to a
// constant. The constant it used to fall back to was published in the README of a public
// repository, which made "admin" on any deployment that never set the variable an account with a
// known username AND a known password. The product's own password policy already refused that
// string, so the seed was planting a credential a user would not have been allowed to choose.
//
// Printed once, at creation, and never stored anywhere else: the operator reads it out of the
// first-start logs, signs in, and changes it.
func seedAdmin(authStore *auth.Store) {
	user := getenv("ADMIN_USERNAME", "admin")
	pass := os.Getenv("ADMIN_PASSWORD")
	generated := false
	if pass == "" {
		b := make([]byte, 18)
		if _, err := rand.Read(b); err != nil {
			log.Printf("api: cannot generate an initial admin password: %v", err)
			return
		}
		pass = base64.RawURLEncoding.EncodeToString(b)
		generated = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	created, err := authStore.EnsureAdmin(ctx, user, pass)
	if err != nil {
		log.Printf("api: seed admin failed: %v", err)
		return
	}
	if !created {
		return
	}
	log.Printf("api: initial admin user %q created", user)
	if generated {
		log.Printf("api: ============================================================")
		log.Printf("api: ADMIN_PASSWORD was not set, so one was generated for %q:", user)
		log.Printf("api:     %s", pass)
		log.Printf("api: This is shown once. Sign in, create your own named admin,")
		log.Printf("api: then delete %q: a default account is the first one attacked.", user)
		log.Printf("api: ============================================================")
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func rootHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"name":    "DeusWatch API",
		"version": appVersion(),
		"status":  "ok",
	})
}

// healthzHandler = liveness.
func healthzHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "alive"})
}

// readyzHandler = readiness (Postgres & NATS reachable). Foundation stage: TCP dial.
func readyzHandler(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	targets := map[string]string{
		"postgres": getenv("POSTGRES_ADDR", "db:5432"),
		"nats":     getenv("NATS_ADDR", "nats:4222"),
	}
	deps := make(map[string]string, len(targets))
	allReady := true
	for name, target := range targets {
		if err := dialTCP(ctx, target); err != nil {
			deps[name] = "unreachable: " + err.Error()
			allReady = false
			continue
		}
		deps[name] = "reachable"
	}
	status, overall := http.StatusOK, "ready"
	if !allReady {
		status, overall = http.StatusServiceUnavailable, "not_ready"
	}
	writeJSON(w, status, map[string]any{"status": overall, "dependencies": deps})
}

// attachDirection labels each row with INBOUND/OUTBOUND/LATERAL using the internal-tagged whitelist
// (see internal/store/direction.go). Kept as a helper so the three event-returning handlers stay
// consistent; a whitelist read failure is non-fatal and just leaves the tag empty.
func attachDirection(ctx context.Context, rows []store.EventRow, rs *respond.Store) {
	if len(rows) == 0 || rs == nil {
		return
	}
	nets, err := rs.WhitelistInternalNets(ctx)
	if err != nil {
		return
	}
	store.AttachDirection(rows, nets)
}

func eventsHandler(st *store.Store, rs *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		rows, err := st.RecentEvents(r.Context(), queryLimit(r, 50, 500))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		attachDirection(r.Context(), rows, rs)
		writeJSON(w, http.StatusOK, rows)
	}
}

// searchEventsHandler powers the dashboard's filterable Events/Alerts table.
// Query params: q, ip, rule, technique, category, severity (min 0..4), alerts (bool),
// from/to (RFC3339), limit. All optional.
// parseEventFilter builds an EventFilter from the request query params (shared by the
// search and webhook-export endpoints).
func parseEventFilter(r *http.Request) store.EventFilter {
	q := r.URL.Query()
	f := store.EventFilter{
		Text:        q.Get("q"),
		SourceIP:    q.Get("ip"),
		Agent:       q.Get("agent"),
		RuleID:      q.Get("rule"),
		TechniqueID: q.Get("technique"),
		Category:    q.Get("category"),
		MinSeverity: -1,
		Limit:       queryLimit(r, 50, 500),
	}
	if sev, err := strconv.Atoi(q.Get("severity")); err == nil && sev >= 0 {
		f.MinSeverity = sev
	}
	if b, _ := strconv.ParseBool(q.Get("alerts")); b {
		f.AlertsOnly = true
	}
	if t, ok := parseTime(q.Get("from")); ok {
		f.From = t
	}
	if t, ok := parseTime(q.Get("to")); ok {
		f.To = t
	}
	return f
}

func searchEventsHandler(st *store.Store, rs *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		rows, err := st.SearchEvents(r.Context(), parseEventFilter(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		st.AttachScores(r.Context(), rows)
		attachDirection(r.Context(), rows, rs)
		writeJSON(w, http.StatusOK, rows)
	}
}

// apiResolveWebhook returns the configured export-webhook URL (webhook_export integration
// or the WEBHOOK_EXPORT_URL env), or "" if none.
func apiResolveWebhook(ctx context.Context, st *store.Store) string {
	if cipher, _, err := secret.FromEnv(); err == nil {
		intStore := integrations.NewStore(st.Pool(), cipher)
		if rows, rerr := intStore.Resolve(ctx, "webhook_export"); rerr == nil && len(rows) > 0 {
			if u := rows[0].Config["url"]; u != "" {
				return u
			}
		}
	}
	return os.Getenv("WEBHOOK_EXPORT_URL")
}

// postJSON sends payload as a JSON POST to url.
func postJSON(ctx context.Context, url string, payload any) error {
	body, _ := json.Marshal(payload)
	// #nosec G704 -- an administrator configured this webhook endpoint under manage_settings, and
	// posting to the URL they chose is what the feature does.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := &http.Client{Timeout: 10 * time.Second}
	// #nosec G704 -- same admin-configured webhook as above; gosec flags both lines.
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// exportEventsHandler POSTs the filtered events to the configured export webhook as JSON.
func exportEventsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		url := apiResolveWebhook(r.Context(), st)
		if url == "" {
			http.Error(w, "no export webhook configured, add a 'Webhook export' integration", http.StatusBadRequest)
			return
		}
		rows, err := st.SearchEvents(r.Context(), parseEventFilter(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		payload := map[string]any{"source": "deuswatch", "type": "events", "generated_at": time.Now(), "count": len(rows), "events": rows}
		if err := postJSON(r.Context(), url, payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sent": len(rows)})
	}
}

// exportReportHandler POSTs the report to the configured export webhook as JSON.
func exportReportHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		url := apiResolveWebhook(r.Context(), st)
		if url == "" {
			http.Error(w, "no export webhook configured, add a 'Webhook export' integration", http.StatusBadRequest)
			return
		}
		hours, err := strconv.Atoi(r.URL.Query().Get("hours"))
		if err != nil || hours <= 0 {
			hours = 24
		}
		rep, err := st.BuildReport(r.Context(), hours)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		payload := map[string]any{"source": "deuswatch", "type": "report", "generated_at": time.Now(), "report": rep}
		if err := postJSON(r.Context(), url, payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sent": 1})
	}
}

// fimRestoreHandler (POST /api/fim/restore {agent, path}) requests that an agent restore a
// file to its known-good snapshot (undo a defacement). Needs the execute_block permission.
func fimRestoreHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Agent string `json:"agent"`
			Path  string `json:"path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Agent == "" || req.Path == "" {
			http.Error(w, "agent and path are required", http.StatusBadRequest)
			return
		}
		by := ""
		if u, ok := auth.UserFrom(r.Context()); ok {
			by = u.Username
		}
		if err := st.RequestRestore(r.Context(), req.Agent, req.Path, by); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "restore requested", "path": req.Path})
	}
}

func alertsHandler(st *store.Store, rs *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		rows, err := st.RecentAlerts(r.Context(), queryLimit(r, 50, 500))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		st.AttachScores(r.Context(), rows)
		attachDirection(r.Context(), rows, rs)
		writeJSON(w, http.StatusOK, rows)
	}
}

func statsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if st == nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		s, err := st.Stats(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, s)
	}
}

func reportHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var (
			rep report.Report
			err error
		)
		// An explicit from–to range (used by the PDF/Markdown export) wins over ?hours=, which
		// is the rolling "last N hours" the page shows by default.
		if from, to, ok := parseReportRange(r); ok {
			rep, err = st.BuildReportRange(r.Context(), from, to)
		} else {
			hours, herr := strconv.Atoi(r.URL.Query().Get("hours"))
			if herr != nil || hours <= 0 {
				hours = 24
			}
			rep, err = st.BuildReport(r.Context(), hours)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if r.URL.Query().Get("format") == "md" {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			_, _ = w.Write([]byte(report.RenderMarkdown(rep)))
			return
		}
		writeJSON(w, http.StatusOK, rep)
	}
}

// parseReportRange reads an explicit ?from=&to= window. Both are accepted as an RFC3339
// timestamp or a plain YYYY-MM-DD date; a bare date means the whole day, so `to=2026-07-17`
// includes that day rather than stopping at midnight. ok=false means no range was requested.
func parseReportRange(r *http.Request) (from, to time.Time, ok bool) {
	parse := func(v string, endOfDay bool) (time.Time, bool) {
		v = strings.TrimSpace(v)
		if v == "" {
			return time.Time{}, false
		}
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t, true
		}
		if d, err := time.ParseInLocation("2006-01-02", v, time.Local); err == nil {
			if endOfDay {
				return d.AddDate(0, 0, 1), true // exclusive end = start of the next day
			}
			return d, true
		}
		return time.Time{}, false
	}
	f, fok := parse(r.URL.Query().Get("from"), false)
	if !fok {
		return time.Time{}, time.Time{}, false
	}
	t, tok := parse(r.URL.Query().Get("to"), true)
	if !tok {
		t = time.Now() // from given without to: run up to now
	}
	if t.Before(f) {
		f, t = t, f // tolerate a swapped range rather than returning an empty report
	}
	return f, t, true
}

// apiResolveAnalyzer builds an LLM analyzer for on-demand report summaries, preferring an
// enabled "llm" integration over env (mirrors the worker's resolveAnalyzer).
func apiResolveAnalyzer(ctx context.Context, st *store.Store) (llm.Analyzer, bool) {
	if cipher, _, err := secret.FromEnv(); err == nil {
		intStore := integrations.NewStore(st.Pool(), cipher)
		if rows, rerr := intStore.Resolve(ctx, "llm"); rerr == nil {
			// On-demand summary is a report task: prefer a model set to report/both.
			for _, row := range rows {
				c := row.Config
				if !integrations.LLMPurposeMatches(c["purpose"], "report") {
					continue
				}
				if a, aerr := llm.NewAnalyzer(c["provider"], c["base_url"], c["api_key"], c["model"]); aerr == nil {
					return a, true
				}
			}
		}
	}
	return llm.AnalyzerFromEnv()
}

// reportSummaryGetHandler returns the latest stored AI report summary (no LLM call).
func reportSummaryGetHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rs, ok, err := st.LatestReportSummary(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			writeJSON(w, http.StatusOK, map[string]any{"summary": "", "generated_at": nil})
			return
		}
		writeJSON(w, http.StatusOK, rs)
	}
}

// reportSummaryGenerateHandler generates a fresh AI summary on demand (one LLM call).
func reportSummaryGenerateHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		analyzer, ok := apiResolveAnalyzer(r.Context(), st)
		if !ok {
			http.Error(w, "no LLM configured, add an LLM integration (Ollama/Claude) or set LLM_BASE_URL / ANTHROPIC_API_KEY", http.StatusBadRequest)
			return
		}
		// Summarize the SAME window the page shows: an explicit from–to range wins over ?hours=,
		// so a summary generated with the date range picker actually covers those dates.
		var (
			rep   report.Report
			err   error
			hours int
		)
		if from, to, hasRange := parseReportRange(r); hasRange {
			rep, err = st.BuildReportRange(r.Context(), from, to)
			hours = int(to.Sub(from).Hours() + 0.5)
		} else {
			hours, _ = strconv.Atoi(r.URL.Query().Get("hours"))
			if hours <= 0 {
				hours = 24
			}
			rep, err = st.BuildReport(r.Context(), hours)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		defer cancel()
		cfg, _ := st.LoadReportAIConfig(r.Context()) // custom prompt template ("" = default)
		summary, err := analyzer.Summarize(ctx, cfg.SummaryPrompt, report.SummaryPrompt(rep))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if err := st.SaveReportSummary(r.Context(), hours, summary, analyzer.Name()); err != nil {
			log.Printf("api: save report summary: %v", err)
		}
		writeJSON(w, http.StatusOK, store.ReportSummary{Summary: summary, Model: analyzer.Name(), PeriodHours: hours, GeneratedAt: time.Now()})
	}
}

// mlAuthorized checks the ML_API_TOKEN (query ?token= or Authorization: Bearer) in constant time.
// Returns false, and writes the response, when the token is unset (feature off) or wrong.
func mlAuthorized(w http.ResponseWriter, r *http.Request) bool {
	want := strings.TrimSpace(os.Getenv("ML_API_TOKEN"))
	if want == "" {
		http.Error(w, "ML API disabled (set ML_API_TOKEN)", http.StatusNotFound)
		return false
	}
	got := r.URL.Query().Get("token")
	if got == "" {
		got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

// mlFeaturesHandler (GET /api/ml/ip-features?token=&window=24h&limit=1000) serves the per-IP
// feature vectors for the external ML batch (Isolation Forest low-and-slow detection).
func mlFeaturesHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !mlAuthorized(w, r) {
			return
		}
		window := 24 * time.Hour
		if v := r.URL.Query().Get("window"); v != "" {
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				window = d
			}
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		feats, err := st.IPFeatures(r.Context(), window, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, feats)
	}
}

// mlAnomalyHandler (POST /api/ml/anomaly?token=) accepts the anomaly_score writeback. Body: a
// JSON array [{"ip":"1.2.3.4","anomaly":85}, …] (or a single object). The composite scorer folds
// the score in on its next run, subject to the UI-tunable anomaly weight.
func mlAnomalyHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !mlAuthorized(w, r) {
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			http.Error(w, "request too large", http.StatusBadRequest)
			return
		}
		trimmed := bytesTrimLeadingSpace(body)
		var entries []store.IPAnomaly
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var one store.IPAnomaly
			if err := json.Unmarshal(body, &one); err != nil {
				http.Error(w, "invalid body", http.StatusBadRequest)
				return
			}
			entries = []store.IPAnomaly{one}
		} else if err := json.Unmarshal(body, &entries); err != nil {
			http.Error(w, "invalid body (expected a JSON array of {ip, anomaly})", http.StatusBadRequest)
			return
		}
		n, err := st.SetIPAnomalies(r.Context(), entries)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"updated": n})
	}
}

func bytesTrimLeadingSpace(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	return b[i:]
}

func scoreConfigGetHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := st.LoadScoreConfig(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Include the built-in defaults so the UI can offer "reset to defaults".
		writeJSON(w, http.StatusOK, map[string]any{"config": c, "defaults": store.DefaultScoreConfig()})
	}
}

func scoreConfigSetHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var c store.ScoreConfig
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if err := st.SaveScoreConfig(r.Context(), c); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Return the sanitized/stored value so the UI reflects any clamping.
		saved, _ := st.LoadScoreConfig(r.Context())
		writeJSON(w, http.StatusOK, saved)
	}
}

func reportAIConfigGetHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := st.LoadReportAIConfig(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Return the built-in default too so the UI can show it / offer "reset to default".
		// server_time tells the UI which clock at_hour refers to (the server's, not the
		// browser's), without it "run at 08:00" is ambiguous on a UTC container.
		now := time.Now()
		zone, _ := now.Zone()
		writeJSON(w, http.StatusOK, map[string]any{
			"interval_hours": c.IntervalHours,
			"period_hours":   c.PeriodHours,
			"summary_prompt": c.SummaryPrompt,
			"at_hour":        c.AtHour,
			"default_prompt": llm.DefaultReportSystemPrompt,
			"server_time":    now.Format("15:04"),
			"server_tz":      zone,
		})
	}
}

func reportAIConfigSetHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Default AtHour to -1 BEFORE decoding: an omitted at_hour must mean "no fixed hour",
		// not midnight (the zero value would silently pin the summary to 00:00).
		c := store.ReportAIConfig{AtHour: -1}
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if c.IntervalHours < 0 || c.PeriodHours < 0 {
			http.Error(w, "hours must be >= 0", http.StatusBadRequest)
			return
		}
		if err := st.SaveReportAIConfig(r.Context(), c); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, c)
	}
}

// configExportHandler returns a portable JSON profile of this server's configuration,
// detection rules, ban policy, IP whitelist, the AI-report schedule, and integrations
// (secret values masked out), so it can be imported on another DeusWatch server.
// storageBudgetBytes reads the configured log-storage soft cap (STORAGE_BUDGET_GB).
func storageBudgetBytes() int64 {
	if v := os.Getenv("STORAGE_BUDGET_GB"); v != "" {
		if gb, err := strconv.ParseFloat(v, 64); err == nil && gb > 0 {
			return int64(gb * 1024 * 1024 * 1024)
		}
	}
	return 0
}

// serviceDownLog throttles the "component is down" line to one per service per minute, and also
// records the recovery, an operator reading the log after the fact needs the window, not just
// that it happened once.
var serviceDownLog = struct {
	mu   sync.Mutex
	last map[string]time.Time
	down map[string]bool
}{last: map[string]time.Time{}, down: map[string]bool{}}

func logServiceDown(s store.ServiceHealth) {
	serviceDownLog.mu.Lock()
	fresh := time.Since(serviceDownLog.last[s.Service]) >= time.Minute
	if fresh {
		serviceDownLog.last[s.Service] = time.Now()
	}
	serviceDownLog.down[s.Service] = true
	serviceDownLog.mu.Unlock()
	if !fresh {
		return
	}
	if !s.EverSeen {
		log.Printf("api: %s reported DOWN to the UI, no heartbeat has EVER been recorded, so the "+
			"container has most likely never started. Check `docker compose ps -a`.", s.Service)
		return
	}
	log.Printf("api: %s reported DOWN to the UI, last heartbeat %.0fs ago (stale after %.0fs), "+
		"build %q. It writes one every 30s, so this means the process is stopped, wedged, or "+
		"cannot reach the database.", s.Service, s.Age, store.WorkerStaleAfter.Seconds(), s.Version)
}

// logServiceRecovered prints the other end of the window, once, so the log shows how long the
// outage lasted rather than only that one started.
func logServiceRecovered(s store.ServiceHealth) {
	serviceDownLog.mu.Lock()
	wasDown := serviceDownLog.down[s.Service]
	if wasDown {
		serviceDownLog.down[s.Service] = false
	}
	serviceDownLog.mu.Unlock()
	if wasDown {
		log.Printf("api: %s is reporting again (heartbeat %.0fs old, build %q)", s.Service, s.Age, s.Version)
	}
}

// serviceHealthHandler reports whether each backend component is still beating. Today that is the
// worker, which is the only consumer of logs.normalized and the only writer of events, when it
// stops, the UI keeps rendering happily over a database that has quietly stopped growing.
//
// A lookup failure is returned as 503 rather than as "the worker is down": telling an operator to
// go restart a healthy worker because the api could not reach Postgres would send them to the
// wrong component entirely.
func serviceHealthHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		worker, err := st.ServiceHealthFor(r.Context(), store.ServiceWorker, store.WorkerStaleAfter)
		if err != nil {
			log.Printf("api: service health lookup: %v", err)
			http.Error(w, "cannot read service health", http.StatusServiceUnavailable)
			return
		}
		// Leave a server-side trail whenever we tell the UI a component is down. Without this the
		// banner is the only record it ever happened, so anyone investigating after the fact has
		// nothing to read: the same blind spot this whole feature exists to remove. Throttled to
		// one line a minute because every open browser tab polls this every 30s.
		if !worker.Alive {
			logServiceDown(worker)
		} else {
			logServiceRecovered(worker)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"services":         []store.ServiceHealth{worker},
			"stale_after_secs": store.WorkerStaleAfter.Seconds(),
		})
	}
}

func storageStatusHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, st.StorageStatus(r.Context(), storageBudgetBytes()))
	}
}

func storageRetentionHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			RetentionDays   int `json:"retention_days"`
			CompressionDays int `json:"compression_days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if body.RetentionDays < 1 || body.RetentionDays > 3650 {
			http.Error(w, "retention_days must be 1..3650", http.StatusBadRequest)
			return
		}
		if body.CompressionDays < 0 || body.CompressionDays >= body.RetentionDays {
			http.Error(w, "compression_days must be >= 0 and less than retention_days", http.StatusBadRequest)
			return
		}
		if err := st.SetLifecycle(r.Context(), body.RetentionDays, body.CompressionDays); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, st.StorageStatus(r.Context(), storageBudgetBytes()))
	}
}

// updateCheckHandler compares the running build against the latest commit on GitHub's main
// branch (read-only). It never executes an update. That stays a host operation
// (./scripts/update.sh) so the web container needs no Docker/host access.
// parseSemver extracts the major/minor/patch from a tag like "v1.2.3" (any pre-release or
// "-N-gsha" build suffix after the patch is ignored). ok=false when it doesn't parse.
func parseSemver(s string) ([3]int, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexAny(s, "-+ "); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// semverLess reports whether version a is strictly older than b. Non-parseable => false.
func semverLess(a, b string) bool {
	pa, oka := parseSemver(a)
	pb, okb := parseSemver(b)
	if !oka || !okb {
		return false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

// appVersion returns the human-friendly version: the baked semver from git tags
// (e.g. "v1.1.1", or "v1.1.1-3-gabc" between releases), falling back to the const.
func appVersion() string {
	if buildVersion != "" && buildVersion != "dev" {
		return buildVersion
	}
	return version
}

// updateRepo is where the update check looks for releases. UPDATE_REPO overrides the default, so
// a private mirror or a fork is pointed at without a rebuild.
func updateRepo() string {
	if r := strings.TrimSpace(os.Getenv("UPDATE_REPO")); r != "" {
		return r
	}
	return githubRepo
}

// updateToken is the GitHub token the update check authenticates with, needed only when the
// release repository is PRIVATE. Empty means anonymous, which is correct for a public repo.
func updateToken() string {
	if t := strings.TrimSpace(os.Getenv("UPDATE_TOKEN")); t != "" {
		return t
	}
	return strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
}

func updateCheckHandler() http.HandlerFunc {
	type result struct {
		Current         string `json:"current"`
		Latest          string `json:"latest"`
		LatestDate      string `json:"latest_date"`
		UpdateAvailable bool   `json:"update_available"`
		RepoURL         string `json:"repo_url"`
		UpdateCommand   string `json:"update_command"`
		// Note carries the reason a check could not compare versions, so the UI explains itself
		// instead of showing "up to date" for a repository it cannot see.
		Note string `json:"note,omitempty"`
	}
	hc := &http.Client{Timeout: 8 * time.Second}
	return func(w http.ResponseWriter, r *http.Request) {
		repo := updateRepo()
		token := updateToken()
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet,
			"https://api.github.com/repos/"+repo+"/releases/latest", nil)
		req.Header.Set("Accept", "application/vnd.github+json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		cur := appVersion()
		resp, err := hc.Do(req)
		if err != nil {
			http.Error(w, "could not reach GitHub: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			// 404 is ambiguous and the difference matters. For a public repository it means there
			// are no published releases yet. For a PRIVATE one GitHub also answers 404 rather than
			// admitting the repository exists, so without a token this is indistinguishable from
			// "nothing released". Reporting "up to date" either way would tell an operator their
			// deployment is current when the check never looked.
			note := ""
			if token == "" {
				note = "No releases found. If the repository is private, set UPDATE_TOKEN to a " +
					"token with read access; GitHub answers 404 for a private repository too."
			}
			writeJSON(w, http.StatusOK, result{Current: cur, UpdateAvailable: false,
				RepoURL: "https://github.com/" + repo, UpdateCommand: "./scripts/update.sh",
				Note: note})
			return
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			// Named separately because the fix is specific and the generic message hid it: a
			// rejected or expired token reads as a GitHub outage otherwise.
			http.Error(w, fmt.Sprintf("GitHub rejected the update check (HTTP %d). "+
				"UPDATE_TOKEN is missing, expired, or lacks read access to %s.", resp.StatusCode, repo),
				http.StatusBadGateway)
			return
		}
		if resp.StatusCode != http.StatusOK {
			http.Error(w, fmt.Sprintf("GitHub returned HTTP %d", resp.StatusCode), http.StatusBadGateway)
			return
		}
		var gh struct {
			TagName     string `json:"tag_name"`
			PublishedAt string `json:"published_at"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&gh); err != nil {
			http.Error(w, "bad response from GitHub", http.StatusBadGateway)
			return
		}
		latest := gh.TagName
		// Available only when the latest release is a strictly newer semver than our version
		// (a dev build ahead of the latest release is "up to date", not behind).
		available := latest != "" && cur != "dev" && semverLess(cur, latest)
		writeJSON(w, http.StatusOK, result{
			Current: cur, Latest: latest, LatestDate: gh.PublishedAt,
			UpdateAvailable: available,
			RepoURL:         "https://github.com/" + repo + "/releases",
			UpdateCommand:   "./scripts/update.sh",
		})
	}
}

func notifyConfigGetHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := st.LoadNotifyConfig(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, c)
	}
}

func notifyConfigSetHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var c store.NotifyConfig
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if c.MinSeverity < 0 || c.MinSeverity > 4 || c.ReportIntervalHours < 0 || c.ReportPeriodHours < 0 {
			http.Error(w, "min_severity must be 0..4 and hours >= 0", http.StatusBadRequest)
			return
		}
		if err := st.SaveNotifyConfig(r.Context(), c); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, c)
	}
}

func configExportHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		rs := respond.NewStore(st.Pool())
		rl := rules.NewStore(st.Pool())
		bundle := map[string]any{"version": 1, "exported_at": time.Now()}

		if p, err := rs.LoadPolicy(ctx); err == nil {
			bundle["ban_policy"] = banPolicyJSON(p)
		}
		if wl, err := rs.ListWhitelist(ctx); err == nil {
			items := make([]map[string]string, 0, len(wl))
			for _, e := range wl {
				items = append(items, map[string]string{"cidr": e.CIDR, "note": e.Note})
			}
			bundle["ip_whitelist"] = items
		}
		if c, err := st.LoadReportAIConfig(ctx); err == nil {
			bundle["report_ai_config"] = c
		}
		if c, err := st.LoadNotifyConfig(ctx); err == nil {
			bundle["notify_config"] = c
		}
		if rr, err := rl.List(ctx); err == nil {
			items := make([]map[string]any, 0, len(rr))
			for _, ru := range rr {
				items = append(items, map[string]any{"name": ru.Name, "kind": ru.Kind, "yaml": ru.YAML, "enabled": ru.Enabled, "builtin": ru.Builtin})
			}
			bundle["rules"] = items
		}
		if cipher, _, err := secret.FromEnv(); err == nil {
			if list, err := integrations.NewStore(st.Pool(), cipher).List(ctx); err == nil {
				items := make([]map[string]any, 0, len(list))
				for _, it := range list {
					items = append(items, map[string]any{"type": it.Type, "name": it.Name, "enabled": it.Enabled, "config": it.Config, "secrets_set": it.SecretsSet})
				}
				bundle["integrations"] = items
			}
		}
		w.Header().Set("Content-Disposition", `attachment; filename="deuswatch-config.json"`)
		writeJSON(w, http.StatusOK, bundle)
	}
}

// configImportHandler applies a config profile (from configExportHandler) onto this server.
// Secret values are NOT part of the profile, re-enter them after import. Rules and
// integrations are upserted by name; ban policy / whitelist / schedule are replaced/merged.
func configImportHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			BanPolicy *struct {
				Durations   []int `json:"durations"`
				Permanent   bool  `json:"permanent"`
				WindowSecs  int   `json:"window_secs"`
				AutoApprove bool  `json:"auto_approve"`
			} `json:"ban_policy"`
			Whitelist []struct{ CIDR, Note, Kind string } `json:"ip_whitelist"`
			ReportAI  *store.ReportAIConfig               `json:"report_ai_config"`
			Notify    *store.NotifyConfig                 `json:"notify_config"`
			Rules     []struct {
				Name, Kind, YAML string
				Enabled          bool
			} `json:"rules"`
			Integrations []struct {
				Type, Name string
				Enabled    bool
				Config     map[string]string
			} `json:"integrations"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&b); err != nil {
			http.Error(w, "invalid config profile", http.StatusBadRequest)
			return
		}
		ctx := r.Context()
		pool := st.Pool()
		rs := respond.NewStore(pool)
		applied := map[string]int{}

		if b.BanPolicy != nil {
			durs := make([]time.Duration, 0, len(b.BanPolicy.Durations))
			for _, s := range b.BanPolicy.Durations {
				if s > 0 {
					durs = append(durs, time.Duration(s)*time.Second)
				}
			}
			if len(durs) > 0 {
				_ = rs.SavePolicy(ctx, respond.BanPolicy{Durations: durs, Permanent: b.BanPolicy.Permanent,
					Window: time.Duration(b.BanPolicy.WindowSecs) * time.Second, AutoApprove: b.BanPolicy.AutoApprove})
				applied["ban_policy"] = 1
			}
		}
		for _, e := range b.Whitelist {
			if _, err := rs.AddWhitelist(ctx, e.CIDR, e.Note, e.Kind); err == nil {
				applied["ip_whitelist"]++
			}
		}
		if b.ReportAI != nil {
			_ = st.SaveReportAIConfig(ctx, *b.ReportAI)
			applied["report_ai_config"] = 1
		}
		if b.Notify != nil {
			_ = st.SaveNotifyConfig(ctx, *b.Notify)
			applied["notify_config"] = 1
		}
		for _, ru := range b.Rules {
			if ru.Name == "" || ru.YAML == "" {
				continue
			}
			var id string
			if err := pool.QueryRow(ctx, `SELECT id FROM rules WHERE name=$1`, ru.Name).Scan(&id); err == nil {
				_, _ = pool.Exec(ctx, `UPDATE rules SET yaml=$1, enabled=$2, updated_at=now() WHERE id=$3`, ru.YAML, ru.Enabled, id)
			} else {
				kind := ru.Kind
				if kind == "" {
					kind = "single"
				}
				_, _ = pool.Exec(ctx, `INSERT INTO rules (name,kind,yaml,enabled,builtin) VALUES ($1,$2,$3,$4,false)`, ru.Name, kind, ru.YAML, ru.Enabled)
			}
			applied["rules"]++
		}
		for _, it := range b.Integrations {
			if it.Type == "" || it.Name == "" {
				continue
			}
			cfg, _ := json.Marshal(it.Config)
			var id string
			if err := pool.QueryRow(ctx, `SELECT id FROM integrations WHERE type=$1 AND name=$2`, it.Type, it.Name).Scan(&id); err == nil {
				_, _ = pool.Exec(ctx, `UPDATE integrations SET enabled=$1, config=$2, updated_at=now() WHERE id=$3`, it.Enabled, cfg, id)
			} else {
				_, _ = pool.Exec(ctx, `INSERT INTO integrations (type,name,enabled,config) VALUES ($1,$2,$3,$4)`, it.Type, it.Name, it.Enabled, cfg)
			}
			applied["integrations"]++
		}
		writeJSON(w, http.StatusOK, map[string]any{"applied": applied, "note": "re-enter integration secrets (API keys/passwords) after import"})
	}
}

// scopeKeyCtx carries a string that uniquely identifies the request's tenant scope, set by
// withScope. The dashboard cache keys on it so one tenant's payload can never be served to another.
type scopeKeyCtx struct{}

func withScopeKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, scopeKeyCtx{}, key)
}
func scopeKeyFrom(ctx context.Context) string {
	s, _ := ctx.Value(scopeKeyCtx{}).(string)
	return s
}

// dashboardCache memoises the assembled dashboard payload for a short TTL, keyed by tenant scope +
// window + bucket. The 30-day view runs ~15 aggregations over compressed chunks; without this the
// 5s UI poll re-ran all of them every tick and slow pulls piled up on the DB. Cached bytes (not the
// struct) so there is nothing shared-mutable to race on.
type dashboardCache struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[string]dashCacheEntry
}
type dashCacheEntry struct {
	body []byte
	exp  time.Time
}

func newDashboardCache(ttl time.Duration) *dashboardCache {
	return &dashboardCache{ttl: ttl, m: map[string]dashCacheEntry{}}
}
func (c *dashboardCache) get(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || time.Now().After(e.exp) {
		return nil, false
	}
	return e.body, true
}
func (c *dashboardCache) put(key string, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) > 256 { // opportunistic prune so the map can't grow unbounded
		now := time.Now()
		for k, e := range c.m {
			if now.After(e.exp) {
				delete(c.m, k)
			}
		}
	}
	c.m[key] = dashCacheEntry{body: body, exp: time.Now().Add(c.ttl)}
}

func dashboardDataHandler(st *store.Store, cache *dashboardCache) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		since, until := dashboardWindow(r)
		bucket := strings.TrimSpace(r.URL.Query().Get("bucket"))
		// Only cache the wide, expensive windows. Short ranges (1h/6h/24h) are cheap to assemble and
		// the UI polls them every 5s expecting a near-live view, so a 30s cache there would just make
		// them feel stale. 24h+ is where the aggregations get heavy and the client already slows its
		// poll, so caching pays off without a visible staleness cost.
		cacheable := until.Sub(since) >= 24*time.Hour
		var key string
		if cacheable {
			// Round the window to the TTL so repeated polls within one TTL share a key and hit the
			// cache (otherwise `until = now()` makes every request unique). A sub-TTL shift of the
			// window is invisible on a multi-day range.
			since = since.Truncate(cache.ttl)
			until = until.Truncate(cache.ttl)
			key = fmt.Sprintf("%s|%d|%d|%s", scopeKeyFrom(r.Context()), since.Unix(), until.Unix(), bucket)
			if body, ok := cache.get(key); ok {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
				return
			}
		}
		d, err := st.Dashboard(r.Context(), since, until, bucket)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !cacheable {
			writeJSON(w, http.StatusOK, d)
			return
		}
		body, err := json.Marshal(d)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cache.put(key, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

// dashboardTenantTimelineHandler serves the per-tenant event trend (v2.10.0). Gated by
// manage_tenants because the whole point is a superadmin's cross-tenant view, a regular
// tenant-scoped user would see one series that duplicates the plain timeline.
func dashboardTenantTimelineHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		since, until := dashboardWindow(r)
		bucket := strings.TrimSpace(r.URL.Query().Get("bucket"))
		series, err := st.TenantTimelines(r.Context(), since, until, bucket)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"series": series})
	}
}

// attackGeoHandler serves aggregated attack origins for the animated geo map (docs/geo-map.md).
// One row per external source IP in the window; the frontend looks up lat/lon from a bundled ISO
// centroid table and draws a bezier arc from there to the manager location. `blocked` is enriched
// from the response engine's ActiveBlocks so an operator can see at-a-glance which sources are
// still knocking vs already stopped.
func attackGeoHandler(st *store.Store, rs *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		since, until := dashboardWindow(r)
		origins, err := st.AttackOrigins(r.Context(), since, until, 200)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Best-effort blocked-flag enrichment: a response-engine hiccup mustn't hide the map.
		if rs != nil {
			if blocked, berr := rs.ActiveBlocks(r.Context()); berr == nil {
				store.AttachBlockedFlag(origins, blocked)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"origins": origins})
	}
}

// dashboardWindow resolves the time window from the request: an explicit
// from/to (RFC3339) range takes precedence, otherwise a relative ?hours= window
// (default 24h). The span is clamped to at most 90 days.
func dashboardWindow(r *http.Request) (since, until time.Time) {
	q := r.URL.Query()
	from, fOK := parseTime(q.Get("from"))
	to, tOK := parseTime(q.Get("to"))
	if fOK || tOK {
		if !tOK {
			to = time.Now()
		}
		if !fOK {
			from = to.Add(-24 * time.Hour)
		}
		if from.After(to) {
			from, to = to, from
		}
		if to.Sub(from) > 90*24*time.Hour {
			from = to.Add(-90 * 24 * time.Hour)
		}
		return from, to
	}
	hours, err := strconv.Atoi(q.Get("hours"))
	if err != nil || hours <= 0 || hours > 24*90 {
		hours = 24
	}
	now := time.Now()
	return now.Add(-time.Duration(hours) * time.Hour), now
}

// parseTime accepts an RFC3339 timestamp (with or without a numeric offset).
func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// getLayoutHandler returns the EFFECTIVE dashboard layout: the user's personal override when they
// have one, otherwise their active workspace's shared default, otherwise null (coded PANELS). A
// `scope` field is injected so the UI can tell whether it is showing a personal or a shared layout.
func getLayoutHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		if u == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, err := st.GetDashboardLayout(r.Context(), u.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		scope := "user"
		if raw == nil {
			wsID, werr := st.ActiveWorkspaceID(r.Context(), u.ID, r.Header.Get("X-Workspace-ID"))
			if werr != nil {
				http.Error(w, werr.Error(), http.StatusInternalServerError)
				return
			}
			if wsID != "" {
				if raw, err = st.GetWorkspaceDashboardLayout(r.Context(), wsID); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				scope = "workspace"
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if raw == nil {
			_, _ = w.Write([]byte("null"))
			return
		}
		// Tag the layout with where it came from so the UI can label "shared workspace default" vs a
		// personal layout. Best-effort: if it somehow isn't an object, return it untouched.
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil {
			obj["scope"] = scope
			if tagged, merr := json.Marshal(obj); merr == nil {
				raw = tagged
			}
		}
		_, _ = w.Write(raw)
	}
}

// saveLayoutHandler upserts a dashboard layout. Default target is the caller's personal override.
// With ?scope=workspace it writes the active workspace's shared default instead, which requires
// manage_settings (the "edit system" permission) because it changes every member's default view.
func saveLayoutHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		if u == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		if !json.Valid(body) {
			http.Error(w, "invalid JSON layout", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("scope") == "workspace" {
			if !u.Can(auth.PermManageSettings) {
				http.Error(w, "forbidden: manage_settings required to edit the workspace default", http.StatusForbidden)
				return
			}
			wsID, werr := st.ActiveWorkspaceID(r.Context(), u.ID, r.Header.Get("X-Workspace-ID"))
			if werr != nil {
				http.Error(w, werr.Error(), http.StatusInternalServerError)
				return
			}
			if wsID == "" {
				http.Error(w, "no active workspace", http.StatusBadRequest)
				return
			}
			if err := st.SaveWorkspaceDashboardLayout(r.Context(), wsID, body); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "saved", "scope": "workspace"})
			return
		}
		if err := st.SaveDashboardLayout(r.Context(), u.ID, body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
	}
}

// deleteLayoutHandler removes a saved dashboard layout so the dashboard falls back to the next level
// down. ?scope=workspace deletes the shared default (manage_settings); otherwise it resets the
// caller's personal override. Behaves like a reset button; idempotent.
func deleteLayoutHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		if u == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("scope") == "workspace" {
			if !u.Can(auth.PermManageSettings) {
				http.Error(w, "forbidden: manage_settings required to edit the workspace default", http.StatusForbidden)
				return
			}
			wsID, werr := st.ActiveWorkspaceID(r.Context(), u.ID, r.Header.Get("X-Workspace-ID"))
			if werr != nil {
				http.Error(w, werr.Error(), http.StatusInternalServerError)
				return
			}
			if wsID == "" {
				http.Error(w, "no active workspace", http.StatusBadRequest)
				return
			}
			if err := st.DeleteWorkspaceDashboardLayout(r.Context(), wsID); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := st.DeleteDashboardLayout(r.Context(), u.ID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func banPolicyJSON(p respond.BanPolicy) map[string]any {
	secs := make([]int, len(p.Durations))
	for i, d := range p.Durations {
		secs[i] = int(d.Seconds())
	}
	return map[string]any{
		"durations":    secs,
		"permanent":    p.Permanent,
		"window_secs":  int(p.Window.Seconds()),
		"auto_approve": p.AutoApprove,
	}
}

func banPolicyGetHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.LoadPolicy(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, banPolicyJSON(p))
	}
}

func banPolicySetHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Durations   []int `json:"durations"`
			Permanent   bool  `json:"permanent"`
			WindowSecs  int   `json:"window_secs"`
			AutoApprove bool  `json:"auto_approve"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if len(req.Durations) == 0 {
			http.Error(w, "at least one ban duration is required", http.StatusBadRequest)
			return
		}
		durs := make([]time.Duration, 0, len(req.Durations))
		for _, secs := range req.Durations {
			if secs <= 0 {
				http.Error(w, "ban durations must be positive (seconds)", http.StatusBadRequest)
				return
			}
			durs = append(durs, time.Duration(secs)*time.Second)
		}
		if req.WindowSecs < 0 {
			http.Error(w, "window must be >= 0", http.StatusBadRequest)
			return
		}
		p := respond.BanPolicy{Durations: durs, Permanent: req.Permanent, Window: time.Duration(req.WindowSecs) * time.Second, AutoApprove: req.AutoApprove}
		if err := s.SavePolicy(r.Context(), p); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, banPolicyJSON(p))
	}
}

// killPolicyGetHandler serves the current kill-switch auto-approval policy (docs/auto-kill.md).
// Read is view_dashboard so the Response page can show the current state to any operator.
func killPolicyGetHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.LoadKillPolicy(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, p)
	}
}

// killPolicySetHandler replaces the kill policy. The store validates (non-empty whitelist,
// rate-limit range) so we surface a friendly 400 rather than a Postgres constraint error.
// manage_settings-gated because turning auto-approve on is a significant privilege change.
func killPolicySetHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req respond.KillPolicy
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if err := s.SaveKillPolicy(r.Context(), req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Return the saved+normalised form so the UI can pick up the tidied whitelist immediately.
		out, err := s.LoadKillPolicy(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func whitelistListHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListWhitelist(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, list)
	}
}

func whitelistAddHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			CIDR string `json:"cidr"`
			Note string `json:"note"`
			Kind string `json:"kind"` // "internal" (default) or "external"
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if _, err := respond.NormalizeCIDR(req.CIDR); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		e, err := s.AddWhitelist(r.Context(), req.CIDR, req.Note, req.Kind)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, e)
	}
}

func whitelistDeleteHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.DeleteWhitelist(r.Context(), r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

// blockLister is the subset of the response store the blocklist feed needs (stubbable in tests).
type blockLister interface {
	ActiveBlocks(ctx context.Context) ([]string, error)
}

// blocklistFeedConfig is the store the UI config handlers need.
type blocklistFeedConfig interface {
	FeedToken(ctx context.Context) (string, error)
	SetFeedToken(ctx context.Context, token string) error
}

// blocklistConfigHandler (GET /api/blocklist-config) returns the current feed token + whether the
// feed is enabled, for the Response page's feed panel (admin only).
func blocklistConfigHandler(s blocklistFeedConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, err := s.FeedToken(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"token": tok, "enabled": tok != ""})
	}
}

// blocklistRegenerateHandler (POST /api/blocklist-config/regenerate) mints a new random feed
// token (rotating it, which invalidates the old URL) and returns it.
func blocklistRegenerateHandler(s blocklistFeedConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err != nil {
			http.Error(w, "token generation failed", http.StatusInternalServerError)
			return
		}
		tok := hex.EncodeToString(buf)
		if err := s.SetFeedToken(r.Context(), tok); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"token": tok, "enabled": true})
	}
}

// enforcementHandler (GET /api/response/enforcement) reports whether a ban can ACTUALLY reach a
// firewall. Without it the Response page would badge an IP "blocked" even when nothing is wired
// up to enforce it, DeusWatch would be claiming an action it never performed. The UI uses this
// to relabel such rows as "Dangerous IP" instead.
//
// A ban reaches a firewall when either:
//   - a push responder is live: RESPONSE_LIVE=1 AND a MikroTik/CrowdSec/nftables connector is
//     enabled (Integrations) or selected via the RESPONDER env; or
//   - the pull blocklist feed is enabled: an external firewall fetches the list itself.
func enforcementHandler(st *store.Store, feedToken func(context.Context) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		live, _ := strconv.ParseBool(os.Getenv("RESPONSE_LIVE"))
		backends := []string{}
		for _, t := range []string{"mikrotik", "crowdsec", "nftables_agent"} {
			if ok, err := integrations.HasEnabled(r.Context(), st.Pool(), t); err == nil && ok {
				backends = append(backends, t)
			}
		}
		switch strings.ToLower(strings.TrimSpace(os.Getenv("RESPONDER"))) {
		case "nftables", "crowdsec", "mikrotik":
			backends = append(backends, os.Getenv("RESPONDER")+" (env)")
		}
		feed := false
		if tok, err := feedToken(r.Context()); err == nil && tok != "" {
			feed = true
		}
		pushLive := live && len(backends) > 0
		writeJSON(w, http.StatusOK, map[string]any{
			"enforcing":      pushLive || feed, // a ban actually reaches something
			"push_live":      pushLive,
			"response_live":  live,
			"backends":       backends,
			"blocklist_feed": feed,
		})
	}
}

// fimSnapshotPathsHandler (GET /api/fim/snapshots/paths?agent=) lists the watched files that have
// dated snapshots for an agent (ADR 0002).
func fimSnapshotPathsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agent := strings.TrimSpace(r.URL.Query().Get("agent"))
		if agent == "" {
			http.Error(w, "agent required", http.StatusBadRequest)
			return
		}
		paths, err := st.ListSnapshotPaths(r.Context(), agent)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"paths": paths})
	}
}

// fimSnapshotsHandler (GET /api/fim/snapshots?agent=&path=&limit=) returns the dated version
// timeline of one watched file, newest first (ADR 0002).
func fimSnapshotsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		agent, path := strings.TrimSpace(q.Get("agent")), strings.TrimSpace(q.Get("path"))
		if agent == "" || path == "" {
			http.Error(w, "agent and path required", http.StatusBadRequest)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		snaps, err := st.ListSnapshots(r.Context(), agent, path, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
	}
}

// fimActionsHandler (GET /api/fim/actions?agent=&path=) returns recent on-demand file actions
// (snapshot_now / quarantine) and their outcomes for one watched file (ADR 0002 Phase 3).
func fimActionsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		agent, path := strings.TrimSpace(q.Get("agent")), strings.TrimSpace(q.Get("path"))
		if agent == "" || path == "" {
			http.Error(w, "agent and path required", http.StatusBadRequest)
			return
		}
		acts, err := st.ListFileActions(r.Context(), agent, path, 25)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"actions": acts})
	}
}

// ── Ransomware kill-switch (feature 3) ────────────────────────────────────────
//
// Killing a process is the most destructive action DeusWatch can take, so detections land as
// inert RECOMMENDATIONS and a human with approve-remediation must promote them. Approval is the
// manager-side gate only; the agent independently re-verifies process identity and protection
// before it kills anything, and its refusal is final (internal/agent/killproc.go).

// killListHandler (GET /api/kill-requests?pending=1&limit=) lists proposed/executed kills.
func killListHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pending := r.URL.Query().Get("pending") == "1"
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		reqs, err := st.ListKillRequests(r.Context(), pending, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"requests": reqs})
	}
}

// killDecisionHandler (POST /api/kill-requests/{action}) approves or dismisses a recommendation.
// Both are one-shot: they only affect a row still awaiting a decision, so a double-click or a
// stale tab cannot re-fire a kill or overturn a recorded outcome.
func killDecisionHandler(st *store.Store, approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID int64 `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID <= 0 {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		var err error
		if approve {
			err = st.ApproveKill(r.Context(), req.ID, currentUsername(r))
		} else {
			err = st.DismissKill(r.Context(), req.ID, currentUsername(r))
		}
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "no pending kill recommendation with that id (already decided?)", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// vulnSummaryHandler (GET /api/vulnerabilities) returns per-agent severity counts + the loaded
// advisory stats, so the UI can show both the findings and whether the feed is populated.
func vulnSummaryHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sums, err := st.ListVulnSummaries(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		total, byRelease, err := st.AdvisoryStats(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		statuses, _ := st.ScanStatuses(r.Context()) // best-effort; nil is fine for the UI
		writeJSON(w, http.StatusOK, map[string]any{
			"agents":              sums,
			"advisory_total":      total,
			"advisory_by_release": byRelease,
			"scan_status":         statuses,
		})
	}
}

// vulnAgentHandler (GET /api/vulnerabilities/agent?agent=) returns one agent's CVE findings.
func vulnAgentHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentName := strings.TrimSpace(r.URL.Query().Get("agent"))
		if agentName == "" {
			http.Error(w, "agent required", http.StatusBadRequest)
			return
		}
		vulns, err := st.AgentVulnerabilities(r.Context(), agentName)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"vulnerabilities": vulns})
	}
}

// scaSummaryHandler (GET /api/sca) returns per-agent SCA severity counts (language-dependency vulns).
func scaSummaryHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sums, err := st.ListSCASummaries(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		statuses, _ := st.ScanStatuses(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"agents": sums, "scan_status": statuses})
	}
}

// scaAgentHandler (GET /api/sca/agent?agent=) returns one agent's SCA findings.
func scaAgentHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentName := strings.TrimSpace(r.URL.Query().Get("agent"))
		if agentName == "" {
			http.Error(w, "agent required", http.StatusBadRequest)
			return
		}
		findings, err := st.AgentSCAFindings(r.Context(), agentName)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
	}
}

// metricsLatestHandler (GET /api/metrics/latest) returns each agent's most recent CPU/mem/disk
// snapshot, for the fleet overview dashboard.
func metricsLatestHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		latest, err := st.HostMetricsLatest(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"latest": latest})
	}
}

// fimAlertCountsHandler (GET /api/fim/alert-counts?hours=24) returns per-agent FIM alert counts over
// the window, for the fleet overview. Default and max 7 days.
func fimAlertCountsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hours := 24
		if n, err := strconv.Atoi(r.URL.Query().Get("hours")); err == nil && n >= 1 && n <= 24*7 {
			hours = n
		}
		counts, err := st.FIMAlertCounts(r.Context(), time.Now().Add(-time.Duration(hours)*time.Hour))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"counts": counts})
	}
}

// metricsHostsHandler (GET /api/metrics/hosts) lists agents that have reported performance metrics.
func metricsHostsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hosts, err := st.HostsWithMetrics(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts})
	}
}

// parseSeriesRange reads a charting window from the request: either minutes= (a preset, default 6h)
// or from=&to= (RFC3339, a custom range). It returns the window bounds and a bucket sized so the
// window draws as ~300 points, floored at a second so a one-minute view keeps raw resolution.
func parseSeriesRange(r *http.Request) (since, until time.Time, bucket time.Duration) {
	q := r.URL.Query()
	now := time.Now()
	from, ferr := time.Parse(time.RFC3339, q.Get("from"))
	to, terr := time.Parse(time.RFC3339, q.Get("to"))
	if ferr == nil && terr == nil && to.After(from) {
		since, until = from, to
	} else {
		mins := 360
		if m, err := strconv.Atoi(q.Get("minutes")); err == nil && m >= 1 && m <= 60*24*30 {
			mins = m
		}
		since, until = now.Add(-time.Duration(mins)*time.Minute), now
	}
	bucket = until.Sub(since) / 300
	if bucket < time.Second {
		bucket = time.Second
	}
	return since, until, bucket
}

// metricsHandler (GET /api/metrics?agent=&minutes= | &from=&to=) returns one host's CPU / memory /
// disk / network series over the window, downsampled so the window always draws as a few hundred points.
func metricsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentName := strings.TrimSpace(r.URL.Query().Get("agent"))
		if agentName == "" {
			http.Error(w, "agent required", http.StatusBadRequest)
			return
		}
		since, until, bucket := parseSeriesRange(r)
		series, err := st.HostMetricSeries(r.Context(), agentName, since, until, bucket)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"series": series})
	}
}

// vulnRematchHandler (POST /api/vulnerabilities/rematch) forces a re-match of every agent's
// inventory against the currently-cached advisories. One-shot recovery when the periodic rematch
// missed severities (e.g. a shared-context timeout starved the call after enrichment landed).
func vulnRematchHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		// Cross-tenant admin action, same as the worker, run under superadmin so the write to
		// agent_vulnerabilities isn't filtered by the caller's workspace scope.
		var n int
		if err := st.WithTenantScope(ctx, nil, true, func(sctx context.Context) error {
			m, err := st.RematchAll(sctx)
			n = m
			return err
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents_matched": n})
	}
}

// inventorySummaryHandler (GET /api/inventory) returns every agent's OS/package headline.
func inventorySummaryHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListInventorySummaries(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents": rows})
	}
}

// envSensorsHandler (GET/POST/DELETE /api/sensors) manages environmental sensors (gap 6).
//
// The board is readable with view_dashboard; writing needs manage_settings. The ingest key is
// returned ONLY to the writer: it is the credential a device presents, and a read-only board that
// carried it would hand every viewer the ability to post readings.
func envSensorsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		canWrite := u != nil && u.Can(auth.PermManageSettings)

		switch r.Method {
		case http.MethodGet:
			rows, err := st.ListEnvSensors(r.Context(), canWrite)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"sensors": rows})
		case http.MethodPost:
			if !canWrite {
				http.Error(w, "manage_settings required", http.StatusForbidden)
				return
			}
			var e store.EnvSensor
			if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&e); err != nil {
				http.Error(w, "invalid body", http.StatusBadRequest)
				return
			}
			saved, err := st.SaveEnvSensor(r.Context(), e)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			writeJSON(w, http.StatusOK, saved)
		case http.MethodDelete:
			if !canWrite {
				http.Error(w, "manage_settings required", http.StatusForbidden)
				return
			}
			if err := st.DeleteEnvSensor(r.Context(), strings.TrimSpace(r.URL.Query().Get("id"))); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

// envIngestHandler (POST /api/sensors/ingest) takes one pushed reading.
//
// Authenticated by the sensor's OWN key rather than by a session or a global token: whatever posts
// this is a script on a ward PC or a vendor webhook, not a person, and a per-sensor key means a
// compromised script can write readings for the one sensor it was given and nothing else.
//
// Body: {"key":"...","value":22.5} or {"key":"...","text":"door open"}. The key may also ride in
// the Authorization header, because some vendor webhook forms have nowhere to put a body field.
// Alerting is NOT done here. A transition is latched on the row and the worker announces it, which
// keeps every notification path in one process instead of splitting them between two, and the
// worker has to sweep these sensors anyway to catch the ones that have gone silent.
func envIngestHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Key   string   `json:"key"`
			Value *float64 `json:"value"`
			Text  string   `json:"text"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		key := strings.TrimSpace(body.Key)
		if key == "" {
			key = strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		}
		if body.Value == nil && strings.TrimSpace(body.Text) == "" {
			http.Error(w, "a value or text is required", http.StatusBadRequest)
			return
		}

		if _, err := st.RecordEnvReading(r.Context(), key, body.Value, strings.TrimSpace(body.Text)); err != nil {
			// Deliberately vague and always the same status: a caller holding a wrong key must not
			// be able to tell "no such sensor" from "that sensor is disabled" by the reply.
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// complianceHandler (GET /api/compliance/iso27001?days=90&format=) produces the control evidence
// report (gap 10).
//
// Behind manage_settings rather than view_dashboard. It aggregates the account roster, the audit
// log and the response history into one document, and that combination is a reconnaissance summary
// of the deployment even though every part of it is readable elsewhere by someone with the right
// permission.
func complianceHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		days := 90
		if n, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && n > 0 && n <= 366 {
			days = n
		}
		to := time.Now()
		from := to.AddDate(0, 0, -days)

		rep, err := st.ISO27001Evidence(r.Context(), from, to)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if r.URL.Query().Get("format") != "csv" {
			writeJSON(w, http.StatusOK, rep)
			return
		}

		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="iso27001-evidence-%s.csv"`, to.Format("2006-01-02")))
		cw := csv.NewWriter(w)
		// The disclaimer rides in the file, not only on the screen that produced it. A CSV reaches
		// an auditor detached from whatever page it was downloaded from, and a row of counts with
		// no caveat attached is exactly how an evidence report gets read as a compliance claim.
		_ = cw.Write([]string{"ISO/IEC 27001:2022 Annex A evidence", rep.From.Format("2006-01-02"), rep.To.Format("2006-01-02")})
		_ = cw.Write([]string{compliance.Disclaimer})
		_ = cw.Write([]string{})
		_ = cw.Write([]string{"control", "title", "status", "what DeusWatch evidences", "finding", "samples"})
		for _, c := range rep.Controls {
			status := "evidence present"
			if c.Gap {
				status = "GAP"
			}
			finding := c.Summary
			if c.Gap && c.Why != "" {
				finding = c.Summary + " " + c.Why
			}
			_ = cw.Write([]string{c.ID, c.Title, status, c.Covers, finding, strings.Join(c.Samples, " | ")})
		}
		_ = cw.Write([]string{})
		_ = cw.Write([]string{"NOT COVERED BY THIS REPORT"})
		for _, n := range rep.NotCovered {
			_ = cw.Write([]string{"", n})
		}
		cw.Flush()
	}
}

// workSessionsHandler (GET /api/sessions?agent=&user=&hours=&at=) answers who was signed in to a
// shared workstation, and when.
//
// Gap 5: a nurse station is used by a different person every shift, so "PC-WARD3 did X" is not an
// audit trail until it becomes "dr.sari, on PC-WARD3, did X". Read-only and behind view_dashboard,
// the same permission that already shows the underlying logon events.
func workSessionsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		agentName := strings.TrimSpace(q.Get("agent"))
		user := strings.TrimSpace(q.Get("user"))
		if agentName == "" && user == "" {
			http.Error(w, "agent or user required", http.StatusBadRequest)
			return
		}
		hours := 24
		if n, err := strconv.Atoi(q.Get("hours")); err == nil && n > 0 && n <= 24*90 {
			hours = n
		}
		to := time.Now()
		from := to.Add(-time.Duration(hours) * time.Hour)

		// "at" asks the audit question directly: who was here when this happened.
		if s := strings.TrimSpace(q.Get("at")); s != "" {
			at, err := time.Parse(time.RFC3339, s)
			if err != nil {
				http.Error(w, "at must be RFC3339", http.StatusBadRequest)
				return
			}
			rows, err := st.WhoWasOn(r.Context(), agentName, at, time.Duration(hours)*time.Hour)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"sessions": rows, "at": at, "lookback_hours": hours})
			return
		}

		// "activity" is the audit question one step further on: not just who was here, but what
		// happened while they were, which is where an application log read through a decoder
		// (docs/simrs.md) lands.
		if q.Get("activity") != "" {
			rows, err := st.AttributeEvents(r.Context(), agentName, strings.TrimSpace(q.Get("dataset")), from, to, 200)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"activity": rows, "hours": hours})
			return
		}

		var rows []store.WorkSession
		var err error
		if agentName != "" {
			rows, err = st.WorkSessions(r.Context(), agentName, from, to)
		} else {
			rows, err = st.UserMachines(r.Context(), user, from, to)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": rows, "hours": hours})
	}
}

// assetDetailsHandler (PUT /api/inventory/asset?agent=) records the operator-owned half of an
// asset row: where the machine physically is, the organisation's own tag, and a note.
//
// Behind manage_settings rather than view_dashboard: this is the only writable part of the
// register, and a wrong location sends somebody to the wrong ward.
func assetDetailsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentName := strings.TrimSpace(r.URL.Query().Get("agent"))
		if agentName == "" {
			http.Error(w, "agent required", http.StatusBadRequest)
			return
		}
		var e store.AssetEdit
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&e); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if err := st.SetAssetDetails(r.Context(), agentName, e, currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// assetExportHandler (GET /api/inventory/export.csv) hands the whole register over as CSV.
//
// Export exists because this register is not the system of record. The team keeps assets in GLPI
// under an ITIL frame, and a tool that can see every endpoint but cannot hand the list to the tool
// they actually use is asking them to retype it. CSV rather than a GLPI asset push: their register
// has fields DeusWatch knows nothing about (owner, cost centre, purchase date), so a merge belongs
// to the person who understands both sides.
func assetExportHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListInventorySummaries(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="deuswatch-assets.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{
			"agent", "hostname", "location", "asset_tag", "manufacturer", "model", "serial_number",
			"cpu_cores", "memory_mb", "primary_ip", "primary_mac", "os", "os_version",
			"last_seen", "asset_updated_by", "asset_updated_at", "notes",
		})
		for _, a := range rows {
			assetAt := ""
			if a.AssetUpdatedAt != nil {
				assetAt = a.AssetUpdatedAt.UTC().Format(time.RFC3339)
			}
			_ = cw.Write([]string{
				a.AgentName, a.Hostname, a.Location, a.AssetTag, a.Manufacturer, a.Model,
				a.SerialNumber, strconv.Itoa(a.CPUCores), strconv.FormatInt(a.MemoryMB, 10),
				a.PrimaryIP, a.PrimaryMAC, a.OSID, a.OSVersion,
				a.UpdatedAt.UTC().Format(time.RFC3339), a.AssetUpdatedBy, assetAt, a.AssetNotes,
			})
		}
		cw.Flush()
	}
}

// inventoryPackagesHandler (GET /api/inventory/packages?agent=&q=) returns one agent's installed
// packages, optionally filtered by a package/source substring.
func inventoryPackagesHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentName := strings.TrimSpace(r.URL.Query().Get("agent"))
		if agentName == "" {
			http.Error(w, "agent required", http.StatusBadRequest)
			return
		}
		pkgs, err := st.GetAgentPackages(r.Context(), agentName, strings.TrimSpace(r.URL.Query().Get("q")))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"packages": pkgs})
	}
}

// fimActionReq is the body for the on-demand file-action endpoints.
type fimActionReq struct {
	Agent string `json:"agent"`
	Path  string `json:"path"`
}

func (req fimActionReq) valid() bool {
	return strings.TrimSpace(req.Agent) != "" && strings.TrimSpace(req.Path) != ""
}

// fimSnapshotNowHandler (POST /api/fim/snapshot-now) queues an immediate version capture.
func fimSnapshotNowHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req fimActionReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.valid() {
			http.Error(w, "agent and path required", http.StatusBadRequest)
			return
		}
		if err := st.RequestFileAction(r.Context(), req.Agent, req.Path, "snapshot_now", currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// fimQuarantineHandler (POST /api/fim/quarantine) queues moving the current file into quarantine
// for blue-team analysis.
func fimQuarantineHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req fimActionReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.valid() {
			http.Error(w, "agent and path required", http.StatusBadRequest)
			return
		}
		if err := st.RequestFileAction(r.Context(), req.Agent, req.Path, "quarantine", currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// isHex64 reports whether s is exactly 64 hexadecimal digits, which is what a SHA-256 looks like
// and what a value destined for a path segment must be. A length check alone is not this.
func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// fimRestoreVersionHandler (POST /api/fim/restore-version {agent, path, sha256}) queues restoring
// a watched file to a specific captured version (ADR 0002 restore-by-date).
func fimRestoreVersionHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Agent  string `json:"agent"`
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		}
		// isHex64, not len == 64. The sha travels from here into a path segment on the agent, and
		// "../" with padding is also 64 characters. Rejected at the boundary so a bad request gets
		// a 400 rather than being queued; the agent refuses it again before touching the disk.
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil ||
			strings.TrimSpace(req.Agent) == "" || strings.TrimSpace(req.Path) == "" || !isHex64(strings.TrimSpace(req.SHA256)) {
			http.Error(w, "agent, path and a 64-hex-character sha256 required", http.StatusBadRequest)
			return
		}
		if err := st.RequestRestoreVersion(r.Context(), req.Agent, req.Path, strings.TrimSpace(req.SHA256), currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// fimBulkRestoreHandler (POST /api/fim/bulk-restore {agent, path, as_of}) queues a point-in-time
// revert of every watched file (optionally under `path`) to its version as of `as_of`, the
// ransomware "roll everything back to before the attack" action (ADR 0002).
func fimBulkRestoreHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Agent string `json:"agent"`
			Path  string `json:"path"`  // optional directory subtree ("" = all watched files)
			AsOf  string `json:"as_of"` // RFC3339
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Agent) == "" {
			http.Error(w, "agent and as_of required", http.StatusBadRequest)
			return
		}
		asOf, err := time.Parse(time.RFC3339, strings.TrimSpace(req.AsOf))
		if err != nil {
			http.Error(w, "as_of must be RFC3339", http.StatusBadRequest)
			return
		}
		n, err := st.BulkRestoreVersions(r.Context(), req.Agent, req.Path, asOf, currentUsername(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"queued": n})
	}
}

// decisionTableHandler (GET /api/response/decision-table) returns the explicit entity_type →
// response policy mapping (external_ip → block, host → network_containment, user/hash →
// alert-only). It is the same table the worker routes alerts by, so the UI and an LLM analyst
// can read exactly what DeusWatch does with each kind of entity, and see which actions are
// automatically enforced today versus surfaced for review.
func decisionTableHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"decisions": respond.DefaultDecisionTable()})
	}
}

// ── Subscription API (sellable rich-log product) ─────────────────────────────
// External subscribers PULL enriched events / indicators with a per-subscriber API key. The
// subscriber endpoints authenticate by key (no UI session); the /api/subscriptions endpoints are
// admin-only (manage_integrations) key management. See internal/store/subscriptions.go.

// subscriptionKeyFromRequest pulls the presented API key from Authorization: Bearer, the
// X-API-Key header, or the ?key= query param (in that order).
func subscriptionKeyFromRequest(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	if h := strings.TrimSpace(r.Header.Get("X-API-Key")); h != "" {
		return h
	}
	return strings.TrimSpace(r.URL.Query().Get("key"))
}

// authSubscriber resolves the subscriber from its API key and checks the required scope, writing
// the 401/403 response and returning nil on failure. A successful call bumps the usage counters.
func authSubscriber(w http.ResponseWriter, r *http.Request, st *store.Store, scope string) *store.Subscription {
	sub, err := st.AuthenticateSubscription(r.Context(), subscriptionKeyFromRequest(r))
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil
	}
	if !sub.HasScope(scope) {
		http.Error(w, "forbidden: subscription lacks scope "+scope, http.StatusForbidden)
		return nil
	}
	return sub
}

// subscribeSettleLag is how long an event must age before it is served to subscribers, so CTI and
// score enrichment have settled first (SUBSCRIPTION_SETTLE_LAG, default 30s).
func subscribeSettleLag() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("SUBSCRIPTION_SETTLE_LAG")); err == nil && d >= 0 {
		return d
	}
	return 30 * time.Second
}

// subscribeEventsHandler (GET /api/subscribe/events?cursor=&limit=&from=&min_severity=) serves a
// forward-only, cursor-paginated page of enriched events for a subscriber.
func subscribeEventsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub := authSubscriber(w, r, st, "events")
		if sub == nil {
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		// The subscription's own min_severity is the floor; a caller may raise it, never lower it.
		minSev := sub.MinSeverity
		if v, err := strconv.Atoi(q.Get("min_severity")); err == nil && v > minSev {
			minSev = v
		}
		var from time.Time
		if v := q.Get("from"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				from = t
			}
		}
		page, err := st.SubscriptionEvents(r.Context(), q.Get("cursor"), minSev, subscribeSettleLag(), from, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, page)
	}
}

// subscribeIndicatorsHandler (GET /api/subscribe/indicators?min_score=&limit=) serves curated
// scored source IPs, highest score first.
func subscribeIndicatorsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub := authSubscriber(w, r, st, "indicators")
		if sub == nil {
			return
		}
		q := r.URL.Query()
		minScore, _ := strconv.Atoi(q.Get("min_score"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		inds, err := st.SubscriptionIndicators(r.Context(), minScore, limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"indicators": inds})
	}
}

// subscriptionsListHandler (GET /api/subscriptions) lists subscribers (no secrets).
func subscriptionsListHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		subs, err := st.ListSubscriptions(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"subscriptions": subs})
	}
}

// subscriptionCreateHandler (POST /api/subscriptions) creates a subscriber and returns the ONE-
// TIME plaintext API key (never retrievable again).
func subscriptionCreateHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name        string   `json:"name"`
			Scopes      []string `json:"scopes"`
			MinSeverity int      `json:"min_severity"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		sub, key, err := st.CreateSubscription(r.Context(), req.Name, req.Scopes, req.MinSeverity)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"subscription": sub, "api_key": key})
	}
}

// subscriptionToggleHandler (POST /api/subscriptions/{id}/toggle) enables/disables a subscriber.
func subscriptionToggleHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := st.SetSubscriptionEnabled(r.Context(), r.PathValue("id"), req.Enabled); err != nil {
			http.Error(w, err.Error(), notFoundOr500(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// subscriptionDeleteHandler (DELETE /api/subscriptions/{id}) removes a subscriber permanently.
func subscriptionDeleteHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := st.DeleteSubscription(r.Context(), r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), notFoundOr500(err))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func notFoundOr500(err error) int {
	if errors.Is(err, store.ErrNotFound) {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

// ingestWebhookConfig is the store subset the webhook config handlers need.
type ingestWebhookConfig interface {
	WebhookToken(ctx context.Context) (string, error)
	SetWebhookToken(ctx context.Context, token string) error
	WebhookDefaultTenantID(ctx context.Context) (string, error)
	SetWebhookDefaultTenantID(ctx context.Context, tenantID string) error
}

// ingestConfigHandler (GET /api/ingest-config) returns the current inbound-webhook token and
// whether it is enabled, for the Integrations-page panel (manage_integrations only).
func ingestConfigHandler(s ingestWebhookConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, err := s.WebhookToken(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		tid, _ := s.WebhookDefaultTenantID(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"token": tok, "enabled": tok != "", "default_tenant_id": tid})
	}
}

// ingestDefaultTenantHandler (PUT /api/ingest-config/default-tenant) binds inbound webhook events
// to a workspace ("" clears the binding). Body: {"tenant_id": "<uuid or empty>"}.
func ingestDefaultTenantHandler(s ingestWebhookConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TenantID string `json:"tenant_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if err := s.SetWebhookDefaultTenantID(r.Context(), strings.TrimSpace(body.TenantID)); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"default_tenant_id": body.TenantID})
	}
}

// ingestRegenerateHandler (POST /api/ingest-config/regenerate) mints a new random webhook token
// (rotating it, which invalidates the old one) and returns it.
func ingestRegenerateHandler(s ingestWebhookConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err != nil {
			http.Error(w, "token generation failed", http.StatusInternalServerError)
			return
		}
		tok := hex.EncodeToString(buf)
		if err := s.SetWebhookToken(r.Context(), tok); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"token": tok, "enabled": true})
	}
}

// ingestDisableHandler (POST /api/ingest-config/disable) clears the token, turning the webhook
// off (subsequent POSTs 404). Reversible by regenerating.
func ingestDisableHandler(s ingestWebhookConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.SetWebhookToken(r.Context(), ""); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"token": "", "enabled": false})
	}
}

// blocklistFeedHandler serves the currently-banned IPs as a firewall-consumable dynamic block
// list. It is token-gated (the UI-managed feed token) and unauthenticated so a firewall appliance
// can poll it on a schedule. The default body is one IP per line (what Palo Alto EDL / OPNsense
// URL tables / pfSense pfBlockerNG / MikroTik fetch expect); ?format=json returns JSON. The token
// is read per request so a regenerate takes effect immediately; an empty token disables the feed
// (404), so it is never exposed by accident.
func blocklistFeedHandler(bl blockLister, tokenFn func(context.Context) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, err := tokenFn(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if token == "" {
			http.NotFound(w, r) // feed not enabled
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("token")), []byte(token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ips, err := bl.ActiveBlocks(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sort.Strings(ips)
		if r.URL.Query().Get("format") == "json" {
			writeJSON(w, http.StatusOK, map[string]any{
				"generated": time.Now().UTC().Format(time.RFC3339),
				"count":     len(ips),
				"ips":       ips,
			})
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		var b strings.Builder
		fmt.Fprintf(&b, "# DeusWatch blocklist - %d active blocks - %s\n", len(ips), time.Now().UTC().Format(time.RFC3339))
		for _, ip := range ips {
			b.WriteString(ip)
			b.WriteByte('\n')
		}
		_, _ = io.WriteString(w, b.String())
	}
}

func responsesHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := s.List(r.Context(), r.URL.Query().Get("status"), r.URL.Query().Get("q"), queryLimit(r, 100, 500))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, list)
	}
}

// offendersHandler returns the per-IP rollup for the IP-centric response view.
func offendersHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := s.Offenders(r.Context(), queryLimit(r, 200, 1000))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, list)
	}
}

// dismissIPHandler bulk-dismisses every pending recommendation for one IP.
func dismissIPHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IP string `json:"ip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		if net.ParseIP(req.IP) == nil {
			http.Error(w, "invalid IP", http.StatusBadRequest)
			return
		}
		n, err := s.DismissPendingForIP(r.Context(), req.IP, currentUsername(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "dismissed", "dismissed": n})
	}
}

func approveResponseHandler(e *respond.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := e.Approve(r.Context(), id, currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "approved", "id": id})
	}
}

// banIPHandler (POST /api/responses/ban) manually adds an IP to the ban list on an admin's explicit
// request. Body: {"ip":"1.2.3.4","minutes":60}, minutes omitted/0 uses the progressive-ban ladder.
// The API's engine doesn't live-reload, so refresh the whitelist + ban policy from the DB per call:
// this guarantees a just-whitelisted IP is still refused and the configured ladder is used.
func banIPHandler(e *respond.Engine, s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IP      string `json:"ip"`
			Minutes int    `json:"minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if nets, err := s.WhitelistNets(r.Context()); err == nil {
			e.SetWhitelist(nets)
		}
		if p, err := s.LoadPolicy(r.Context()); err == nil {
			e.SetPolicy(p)
		}
		var dur time.Duration
		if req.Minutes > 0 {
			dur = time.Duration(req.Minutes) * time.Minute
		}
		a, err := e.BanIP(r.Context(), req.IP, dur, currentUsername(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, a)
	}
}

func unbanResponseHandler(e *respond.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		n, err := e.Unban(r.Context(), id, currentUsername(r))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// lifted is reported because one click can clear several rows: enforcement is per IP, so
		// an unban lifts every active block for that address. Saying how many is the difference
		// between "that worked" and understanding why the Response list just changed in four
		// places.
		writeJSON(w, http.StatusOK, map[string]any{"status": "unbanned", "id": id, "lifted": n})
	}
}

func dismissResponseHandler(e *respond.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := e.Dismiss(r.Context(), id, currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "dismissed", "id": id})
	}
}

// ── Network containment (host isolation) ──────────────────

func containmentsHandler(s *respond.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		list, err := s.ListContainments(r.Context(), r.URL.Query().Get("status"), queryLimit(r, 100, 500))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, list)
	}
}

func approveContainmentHandler(e *respond.ContainmentEngine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := e.Approve(r.Context(), id, currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "contained", "id": id})
	}
}

func dismissContainmentHandler(e *respond.ContainmentEngine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := e.Dismiss(r.Context(), id, currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "dismissed", "id": id})
	}
}

func releaseContainmentHandler(e *respond.ContainmentEngine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if err := e.Release(r.Context(), id, currentUsername(r)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "released", "id": id})
	}
}

func currentUsername(r *http.Request) string {
	if u, ok := auth.UserFrom(r.Context()); ok {
		return u.Username
	}
	return ""
}

func queryLimit(r *http.Request, def, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func dialTCP(ctx context.Context, addr string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// benchmarkSummaryHandler (GET /api/benchmarks) returns one row per agent and policy.
func benchmarkSummaryHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sums, err := st.BenchmarkSummaries(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": sums})
	}
}

// benchmarkChecksHandler (GET /api/benchmarks/checks?agent=&policy=&failed=1) returns the stored
// controls. failed=1 narrows it to what needs work, which is what this page is opened for.
func benchmarkChecksHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		agentName := strings.TrimSpace(r.URL.Query().Get("agent"))
		policy := strings.TrimSpace(r.URL.Query().Get("policy"))
		if agentName == "" || policy == "" {
			http.Error(w, "agent and policy are required", http.StatusBadRequest)
			return
		}
		checks, err := st.BenchmarkChecks(r.Context(), agentName, policy, r.URL.Query().Get("failed") == "1")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"checks": checks})
	}
}
