package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"deuswatch/internal/ingest"
)

// Count is a generic label/count pair for a dashboard series.
type Count struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// TimePoint is one bucket of the event timeline. Count is every event in the bucket; the
// four severity fields break that total down so the chart can draw a line per severity
// (Info-level events are in Count but in none of the bands, which is intended).
type TimePoint struct {
	Time     time.Time `json:"time"`
	Count    int64     `json:"count"`
	Critical int64     `json:"critical"`
	High     int64     `json:"high"`
	Medium   int64     `json:"medium"`
	Low      int64     `json:"low"`
}

// DashboardData is the bundle of series the customizable dashboard renders from.
// Widgets pick a series by key; the timeline drives line/area charts and the
// "countries" series drives the attack-origins map.
type DashboardData struct {
	TotalEvents int64              `json:"total_events"`
	TotalAlerts int64              `json:"total_alerts"`
	Alerts24h   int64              `json:"alerts_24h"`
	Series      map[string][]Count `json:"series"`
	Timeline    []TimePoint        `json:"timeline"`
	// RiskyIPs is the composite-score leaderboard (score + band, not just a count), for the
	// "Top risky IPs" widget. Empty until the worker's IP scorer has run at least once.
	RiskyIPs []IPScore `json:"risky_ips"`
	// SuspiciousIPs is the low-and-slow reconnaissance watchlist, for the "Suspicious IPs" widget.
	SuspiciousIPs []SuspiciousIP `json:"suspicious_ips"`
	// SlowScanners is the MULTI-DAY watchlist: sources that keep coming back at a volume too low
	// for any burst rule to fire. Independent of the dashboard time range (it is a days-long view).
	SlowScanners []SlowScanner `json:"slow_scanners"`
	// CommFlow feeds the Communication Graph widget (v2.13.0): source (ASN or country or
	// internal-subnet) → destination (agent or IP) grouped by traffic direction.
	CommFlow []CommFlow `json:"comm_flow,omitempty"`
	// SrcDstFlow feeds the Source→Destination Graph widget (v2.13.0): external source IP →
	// agent CN edge counts.
	SrcDstFlow []SrcDstFlow `json:"src_dst_flow,omitempty"`
}

// ScopeInfo carries a request's resolved tenant scope so a read-only assembly can fan its
// independent queries out into their own scoped transactions. One pgx transaction cannot run
// queries concurrently, so parallel reads each need their own; RLS still applies to every one.
// Stashed in the context by the API's scope-resolution middleware.
type ScopeInfo struct {
	TenantIDs  []string
	Superadmin bool
}

type scopeInfoKey struct{}

// WithScopeInfo stashes the resolved scope in ctx. The caller must NOT also hold an open scoped
// transaction on the same request (runScopedParallel opens its own): a held outer connection plus
// the parallel ones could starve the pool and deadlock on acquire.
func WithScopeInfo(ctx context.Context, tenantIDs []string, superadmin bool) context.Context {
	return context.WithValue(ctx, scopeInfoKey{}, ScopeInfo{TenantIDs: tenantIDs, Superadmin: superadmin})
}

// ScopeInfoFrom returns the scope stashed by WithScopeInfo, if any.
func ScopeInfoFrom(ctx context.Context) (ScopeInfo, bool) {
	si, ok := ctx.Value(scopeInfoKey{}).(ScopeInfo)
	return si, ok
}

// runScopedParallel runs each job concurrently, each inside its OWN tenant-scoped transaction, with
// at most maxConc in flight. Returns the first error; it waits for every job either way, so the
// result struct the jobs wrote is safe to read once this returns. The caller must not already hold a
// scoped transaction (see WithScopeInfo). maxConc bounds how many pool connections one assembly can
// hold at once (the API pool is DB_MAX_CONNS, default 30).
func (s *Store) runScopedParallel(ctx context.Context, info ScopeInfo, maxConc int, jobs []func(context.Context) error) error {
	if maxConc < 1 {
		maxConc = 1
	}
	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	for _, job := range jobs {
		job := job
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				fail(ctx.Err())
				return
			}
			defer func() { <-sem }()
			if err := s.WithTenantScope(ctx, info.TenantIDs, info.Superadmin, func(sctx context.Context) error {
				return job(sctx)
			}); err != nil {
				fail(err)
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// dashboardSeriesQueries is the set of top-N series the dashboard shows, keyed by series name.
// Shared by the sequential and parallel assembly paths so the SQL lives in one place.
func dashboardSeriesQueries() map[string]string {
	return map[string]string{
		"source_ips": `SELECT host(source_ip), count(*) FROM events
			WHERE time >= $1 AND time <= $2 AND source_ip IS NOT NULL AND dw_label IS NOT NULL
			GROUP BY source_ip ORDER BY count(*) DESC LIMIT 10`,
		"rules": `SELECT COALESCE(rule_name, rule_id), count(*) FROM events
			WHERE time >= $1 AND time <= $2 AND dw_label IS NOT NULL AND rule_id IS NOT NULL
			GROUP BY COALESCE(rule_name, rule_id) ORDER BY count(*) DESC LIMIT 10`,
		"techniques": `SELECT trim(COALESCE(threat_technique_id,'')||' '||COALESCE(threat_tactic_name,'')), count(*) FROM events
			WHERE time >= $1 AND time <= $2 AND threat_technique_id IS NOT NULL
			GROUP BY threat_technique_id, threat_tactic_name ORDER BY count(*) DESC LIMIT 10`,
		"countries": `SELECT source_geo_country_iso, count(*) FROM events
			WHERE time >= $1 AND time <= $2 AND source_geo_country_iso IS NOT NULL
			GROUP BY source_geo_country_iso ORDER BY count(*) DESC LIMIT 20`,
		"verdicts": `SELECT dw_llm_verdict, count(*) FROM events
			WHERE time >= $1 AND time <= $2 AND dw_llm_verdict IS NOT NULL
			GROUP BY dw_llm_verdict ORDER BY count(*) DESC`,
		"destination_ports": `SELECT destination_port::text, count(*) FROM events
			WHERE time >= $1 AND time <= $2 AND destination_port IS NOT NULL
			GROUP BY destination_port ORDER BY count(*) DESC LIMIT 10`,
		"destination_ips": `SELECT COALESCE(host(destination_ip), agent_id, '(unknown)'), count(*) FROM events
			WHERE time >= $1 AND time <= $2 AND (destination_ip IS NOT NULL OR agent_id IS NOT NULL)
			GROUP BY 1 ORDER BY count(*) DESC LIMIT 10`,
	}
}

// Dashboard assembles all dashboard series for the window [since, until]. `bucketOverride` forces
// the timeline bucket width ("1 minute", "5 minutes", …); "" = auto based on the window span.
//
// When the request carries a resolved tenant scope (ScopeInfo in ctx, set by the API), the ~15
// independent aggregations run in parallel, each in its own scoped transaction, so the wall-clock
// latency collapses from their sum to about the slowest one - the 30-day view is the one that
// needed it. Without scope info (worker, tests) it runs sequentially on the caller's connection.
func (s *Store) Dashboard(ctx context.Context, since, until time.Time, bucketOverride string) (DashboardData, error) {
	if until.IsZero() {
		until = time.Now()
	}
	if since.IsZero() || !since.Before(until) {
		since = until.Add(-24 * time.Hour)
	}
	if info, ok := ScopeInfoFrom(ctx); ok {
		return s.dashboardParallel(ctx, info, since, until, bucketOverride)
	}
	return s.dashboardSeq(ctx, since, until, bucketOverride)
}

// dashboardSeq assembles the dashboard one query at a time on the caller's connection. Used when
// there is no resolved scope to fan out with (worker, tests).
func (s *Store) dashboardSeq(ctx context.Context, since, until time.Time, bucketOverride string) (DashboardData, error) {
	d := DashboardData{Series: map[string][]Count{}}

	// Counters, all three windowed to [since, until] so a range change (1h → 6h → 24h) doesn't
	// silently scan the whole events hypertable every time. The Timescale chunk-time index prunes
	// off-window chunks, so a 1h refresh reads a couple of chunks instead of millions of rows.
	for _, q := range []struct {
		sql  string
		dest *int64
	}{
		{`SELECT count(*) FROM events WHERE time >= $1 AND time <= $2`, &d.TotalEvents},
		{`SELECT count(*) FROM events WHERE time >= $1 AND time <= $2 AND dw_label IS NOT NULL`, &d.TotalAlerts},
		{`SELECT count(*) FROM events WHERE dw_label IS NOT NULL AND time > now() - interval '24 hours'`, &d.Alerts24h},
	} {
		var err error
		if q.dest == &d.Alerts24h {
			err = s.q(ctx).QueryRow(ctx, q.sql).Scan(q.dest)
		} else {
			err = s.q(ctx).QueryRow(ctx, q.sql, since, until).Scan(q.dest)
		}
		if err != nil {
			return d, fmt.Errorf("store: dashboard counters: %w", err)
		}
	}

	sev, err := s.dashSeverity(ctx, since, until)
	if err != nil {
		return d, err
	}
	d.Series["severity"] = sev

	for key, q := range dashboardSeriesQueries() {
		c, err := s.dashCounts(ctx, q, since, until)
		if err != nil {
			return d, err
		}
		d.Series[key] = c
	}

	if d.Timeline, err = s.dashTimeline(ctx, since, until, bucketOverride); err != nil {
		return d, err
	}
	if dir, derr := s.dashDirectionCounts(ctx, since, until); derr == nil {
		d.Series["direction"] = dir
	}
	if risky, rerr := s.TopIPScores(ctx, 10); rerr == nil {
		d.RiskyIPs = risky
	}
	if susp, serr := s.TopSuspiciousIPs(ctx, 10); serr == nil {
		d.SuspiciousIPs = susp
	}
	if slow, serr := s.TopSlowScanners(ctx, 10); serr == nil {
		d.SlowScanners = slow
	}
	if cf, cerr := s.CommunicationFlow(ctx, since, until, 60); cerr == nil {
		d.CommFlow = cf
	}
	if sd, serr := s.SourceDestinationFlow(ctx, since, until, 60); serr == nil {
		d.SrcDstFlow = sd
	}
	return d, nil
}

// dashboardParallel assembles the dashboard with its independent aggregations running concurrently,
// each in its own scoped transaction. Hard-fail queries (counters, severity, series, timeline)
// propagate their error; the best-effort widgets (direction, score lists, graphs) log-and-skip
// exactly as the sequential path does, so a heavy CTE failing never blanks the whole dashboard.
func (s *Store) dashboardParallel(ctx context.Context, info ScopeInfo, since, until time.Time, bucketOverride string) (DashboardData, error) {
	d := DashboardData{Series: map[string][]Count{}}
	var mu sync.Mutex
	setSeries := func(key string, c []Count) { mu.Lock(); d.Series[key] = c; mu.Unlock() }

	jobs := []func(context.Context) error{
		// Headline counters.
		func(c context.Context) error {
			var te, ta, a24 int64
			if err := s.q(c).QueryRow(c, `SELECT count(*) FROM events WHERE time >= $1 AND time <= $2`, since, until).Scan(&te); err != nil {
				return fmt.Errorf("store: dashboard counters: %w", err)
			}
			if err := s.q(c).QueryRow(c, `SELECT count(*) FROM events WHERE time >= $1 AND time <= $2 AND dw_label IS NOT NULL`, since, until).Scan(&ta); err != nil {
				return fmt.Errorf("store: dashboard counters: %w", err)
			}
			if err := s.q(c).QueryRow(c, `SELECT count(*) FROM events WHERE dw_label IS NOT NULL AND time > now() - interval '24 hours'`).Scan(&a24); err != nil {
				return fmt.Errorf("store: dashboard counters: %w", err)
			}
			mu.Lock()
			d.TotalEvents, d.TotalAlerts, d.Alerts24h = te, ta, a24
			mu.Unlock()
			return nil
		},
		// Severity breakdown.
		func(c context.Context) error {
			sev, err := s.dashSeverity(c, since, until)
			if err != nil {
				return err
			}
			setSeries("severity", sev)
			return nil
		},
		// The top-N series (run together within this one transaction).
		func(c context.Context) error {
			for key, q := range dashboardSeriesQueries() {
				cnt, err := s.dashCounts(c, q, since, until)
				if err != nil {
					return err
				}
				setSeries(key, cnt)
			}
			return nil
		},
		// Timeline.
		func(c context.Context) error {
			tl, err := s.dashTimeline(c, since, until, bucketOverride)
			if err != nil {
				return err
			}
			mu.Lock()
			d.Timeline = tl
			mu.Unlock()
			return nil
		},
		// Direction pie + composite-score leaderboards (best-effort).
		func(c context.Context) error {
			if dir, derr := s.dashDirectionCounts(c, since, until); derr == nil {
				setSeries("direction", dir)
			}
			if risky, rerr := s.TopIPScores(c, 10); rerr == nil {
				mu.Lock()
				d.RiskyIPs = risky
				mu.Unlock()
			}
			if susp, serr := s.TopSuspiciousIPs(c, 10); serr == nil {
				mu.Lock()
				d.SuspiciousIPs = susp
				mu.Unlock()
			}
			if slow, serr := s.TopSlowScanners(c, 10); serr == nil {
				mu.Lock()
				d.SlowScanners = slow
				mu.Unlock()
			}
			return nil
		},
		// Communication graph (heavy CTE, best-effort).
		func(c context.Context) error {
			if cf, cerr := s.CommunicationFlow(c, since, until, 60); cerr == nil {
				mu.Lock()
				d.CommFlow = cf
				mu.Unlock()
			}
			return nil
		},
		// Source->Destination graph (heavy CTE, best-effort).
		func(c context.Context) error {
			if sd, serr := s.SourceDestinationFlow(c, since, until, 60); serr == nil {
				mu.Lock()
				d.SrcDstFlow = sd
				mu.Unlock()
			}
			return nil
		},
	}
	// maxConc 6: at most 6 of this assembly's queries hold a pool connection at once (pool is 30),
	// so a few concurrent dashboard loads can't exhaust it. All jobs are independent reads.
	if err := s.runScopedParallel(ctx, info, 6, jobs); err != nil {
		return d, err
	}
	return d, nil
}

func (s *Store) dashSeverity(ctx context.Context, since, until time.Time) ([]Count, error) {
	rows, err := s.q(ctx).Query(ctx,
		`SELECT event_severity, count(*) FROM events
		 WHERE time >= $1 AND time <= $2 AND event_severity IS NOT NULL
		 GROUP BY event_severity ORDER BY event_severity DESC`, since, until)
	if err != nil {
		return nil, fmt.Errorf("store: dashboard severity: %w", err)
	}
	defer rows.Close()
	out := make([]Count, 0, 5)
	for rows.Next() {
		var sev int
		var n int64
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		out = append(out, Count{Label: ingest.Severity(sev).String(), Count: n})
	}
	return out, rows.Err()
}

func (s *Store) dashCounts(ctx context.Context, query string, since, until time.Time) ([]Count, error) {
	rows, err := s.q(ctx).Query(ctx, query, since, until)
	if err != nil {
		return nil, fmt.Errorf("store: dashboard series: %w", err)
	}
	defer rows.Close()
	out := make([]Count, 0, 10)
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Label, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CommFlow is one edge of the Communication Graph widget: an aggregated event count between a
// source node (grouped by ASN if we have it, else country, else "internal RFC1918", else "ext
// other") and a destination node (an enrolled agent's CN, else the raw destination IP, else
// "unknown"), stamped with the traffic direction.
type CommFlow struct {
	SourceKey   string `json:"source_key"`
	SourceLabel string `json:"source_label"`
	DestKey     string `json:"dest_key"`
	DestLabel   string `json:"dest_label"`
	Direction   string `json:"direction"` // inbound|outbound|lateral|unknown
	Count       int64  `json:"count"`
}

// CommunicationFlow returns the top N flows for the Communication Graph widget. Grouped in SQL
// (so the frontend gets a compact edge list, not raw event rows); ASN is preferred but the
// classifier falls through to country → int-subnet → "ext other" when the ASN DB isn't loaded.
func (s *Store) CommunicationFlow(ctx context.Context, since, until time.Time, limit int) ([]CommFlow, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	const q = `
SELECT
  CASE
    WHEN source_ip IS NULL THEN 'unk'
    WHEN source_asn_org IS NOT NULL AND source_asn_org <> ''
      THEN 'asn:AS' || COALESCE(source_asn_number::text,'?') || ' ' || source_asn_org
    WHEN source_geo_country_iso IS NOT NULL AND source_geo_country_iso <> ''
      THEN 'cc:' || source_geo_country_iso
    WHEN source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr
      OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr
      THEN 'int:internal'
    ELSE 'ext:other'
  END AS source_key,
  CASE
    WHEN agent_id IS NOT NULL AND agent_id <> '' THEN 'agent:' || agent_id
    WHEN destination_ip IS NOT NULL THEN 'ip:' || host(destination_ip)
    ELSE 'unk'
  END AS dest_key,
  CASE
    WHEN source_ip IS NULL THEN 'unknown'
    WHEN (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr
       OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
      AND destination_ip IS NOT NULL
      AND (destination_ip <<= '10.0.0.0/8'::cidr OR destination_ip <<= '172.16.0.0/12'::cidr
        OR destination_ip <<= '192.168.0.0/16'::cidr OR destination_ip <<= '127.0.0.0/8'::cidr)
      THEN 'lateral'
    WHEN (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr
       OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
      AND destination_ip IS NOT NULL
      THEN 'outbound'
    WHEN NOT (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr
          OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
      AND (destination_ip IS NOT NULL OR (agent_id IS NOT NULL AND agent_id <> ''))
      THEN 'inbound'
    ELSE 'unknown'
  END AS direction,
  count(*) AS n
FROM events
WHERE time >= $1 AND time <= $2 AND (source_ip IS NOT NULL OR destination_ip IS NOT NULL OR agent_id IS NOT NULL)
GROUP BY 1, 2, 3
ORDER BY n DESC
LIMIT $3`
	rows, err := s.q(ctx).Query(ctx, q, since, until, limit)
	if err != nil {
		return nil, fmt.Errorf("store: comm flow: %w", err)
	}
	defer rows.Close()
	out := make([]CommFlow, 0, limit)
	for rows.Next() {
		var f CommFlow
		if err := rows.Scan(&f.SourceKey, &f.DestKey, &f.Direction, &f.Count); err != nil {
			return nil, err
		}
		f.SourceLabel = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(f.SourceKey, "asn:"), "cc:"), "int:"), "ext:")
		f.DestLabel = strings.TrimPrefix(strings.TrimPrefix(f.DestKey, "agent:"), "ip:")
		if f.SourceLabel == "" {
			f.SourceLabel = "unknown"
		}
		if f.DestLabel == "" {
			f.DestLabel = "unknown"
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SrcDstFlow is one edge of the Source→Destination Graph widget: an external source IP → an
// enrolled agent (identified by name; the agent's own last-known source IP is looked up
// separately in the frontend from the agents list).
type SrcDstFlow struct {
	SourceIP  string `json:"source_ip"`
	AgentName string `json:"agent_name"`
	Count     int64  `json:"count"`
}

// SourceDestinationFlow returns the top N attacker-IP → agent flows for the widget. Filters
// out events with no agent_id (there's nothing to draw on the right side) and rows where the
// source itself is one of our agents (a self-generated event is not "attacker → agent").
func (s *Store) SourceDestinationFlow(ctx context.Context, since, until time.Time, limit int) ([]SrcDstFlow, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	const q = `
SELECT host(source_ip), agent_id, count(*) AS n
FROM events
WHERE time >= $1 AND time <= $2
  AND source_ip IS NOT NULL
  AND agent_id IS NOT NULL AND agent_id <> ''
  AND NOT (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr
       OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
GROUP BY 1, 2
ORDER BY n DESC
LIMIT $3`
	rows, err := s.q(ctx).Query(ctx, q, since, until, limit)
	if err != nil {
		return nil, fmt.Errorf("store: src-dst flow: %w", err)
	}
	defer rows.Close()
	out := make([]SrcDstFlow, 0, limit)
	for rows.Next() {
		var f SrcDstFlow
		if err := rows.Scan(&f.SourceIP, &f.AgentName, &f.Count); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// TenantTimeline is one row of the multi-tenant event trend (superadmin view). Each series is a
// gap-filled per-bucket count for one tenant, so all series share the same X axis and can be
// stacked or overlaid on a single chart without alignment work in the frontend.
type TenantTimeline struct {
	TenantID   string      `json:"tenant_id"`
	TenantName string      `json:"tenant_name"`
	Points     []TimePoint `json:"points"`
}

// TenantTimelines returns per-tenant timelines for the window. Requires the calling scope to be
// superadmin (RLS bypass), otherwise the events view only exposes the caller's own tenant and
// the result trivially collapses to one series (i.e. The same shape as the plain timeline).
// bucketOverride uses the same whitelist as dashTimeline.
func (s *Store) TenantTimelines(ctx context.Context, since, until time.Time, bucketOverride string) ([]TenantTimeline, error) {
	if until.IsZero() {
		until = time.Now()
	}
	if since.IsZero() || !since.Before(until) {
		since = until.Add(-24 * time.Hour)
	}
	bucket := resolveBucket(until.Sub(since), bucketOverride)
	// One gap-filled series per tenant, resolved via LEFT JOIN so tenants with zero events in
	// the window still surface (as a flat line at 0) rather than disappearing. The tenant list
	// is intersected against tenants that have events in the WHOLE table (not just the window)
	// so a brand-new empty tenant doesn't clutter the chart.
	const q = `
WITH active_tenants AS (
    SELECT DISTINCT t.id, t.name
    FROM tenants t
    WHERE EXISTS(SELECT 1 FROM events e WHERE e.tenant_id = t.id)
),
buckets AS (
    SELECT g AS b FROM generate_series(
        time_bucket($3::interval, $1),
        time_bucket($3::interval, $2),
        $3::interval
    ) g
),
counts AS (
    SELECT
        e.tenant_id,
        time_bucket($3::interval, e.time) AS b,
        count(*) AS cnt
    FROM events e
    WHERE e.time >= $1 AND e.time <= $2
    GROUP BY 1, 2
)
SELECT
    at.id::text,
    at.name,
    bk.b,
    COALESCE(c.cnt, 0)
FROM active_tenants at
CROSS JOIN buckets bk
LEFT JOIN counts c ON c.tenant_id = at.id AND c.b = bk.b
ORDER BY at.name, bk.b`
	rows, err := s.q(ctx).Query(ctx, q, since, until, bucket)
	if err != nil {
		return nil, fmt.Errorf("store: tenant timelines: %w", err)
	}
	defer rows.Close()

	byID := make(map[string]*TenantTimeline)
	var order []string
	for rows.Next() {
		var (
			id, name string
			t        time.Time
			c        int64
		)
		if err := rows.Scan(&id, &name, &t, &c); err != nil {
			return nil, err
		}
		tt, ok := byID[id]
		if !ok {
			tt = &TenantTimeline{TenantID: id, TenantName: name}
			byID[id] = tt
			order = append(order, id)
		}
		tt.Points = append(tt.Points, TimePoint{Time: t, Count: c})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]TenantTimeline, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out, nil
}

// dashDirectionCounts classifies every event in the window into Inbound / Outbound / Lateral /
// Unknown and returns tallies for the traffic-direction pie widget. Matches AttachDirection's
// logic (internal/store/direction.go) but runs in SQL so the pie summarizes the full window, not
// just the sample the events view returned. Internal-nets bootstrap uses RFC1918 + loopback only
// , a per-tenant custom whitelist is left for a future release.
func (s *Store) dashDirectionCounts(ctx context.Context, since, until time.Time) ([]Count, error) {
	// Pure boolean expression, no CTE, no correlated EXISTS. Faster because Postgres can push
	// the internal-net checks into the same seq/index scan as the time-window filter, instead of
	// materialising a "classified" intermediate row set with 2 subquery lookups per event. On a
	// 24h window with 100k+ events this alone shaved multiple seconds off the dashboard fetch.
	const q = `
SELECT
  CASE
    WHEN source_ip IS NULL THEN 'unknown'
    WHEN (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
      AND destination_ip IS NOT NULL
      AND (destination_ip <<= '10.0.0.0/8'::cidr OR destination_ip <<= '172.16.0.0/12'::cidr OR destination_ip <<= '192.168.0.0/16'::cidr OR destination_ip <<= '127.0.0.0/8'::cidr)
      THEN 'lateral'
    WHEN (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
      AND destination_ip IS NOT NULL
      THEN 'outbound'
    WHEN NOT (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
      AND (destination_ip IS NOT NULL OR (agent_id IS NOT NULL AND agent_id <> ''))
      THEN 'inbound'
    WHEN (source_ip <<= '10.0.0.0/8'::cidr OR source_ip <<= '172.16.0.0/12'::cidr OR source_ip <<= '192.168.0.0/16'::cidr OR source_ip <<= '127.0.0.0/8'::cidr)
      AND destination_ip IS NULL
      AND (agent_id IS NOT NULL AND agent_id <> '')
      THEN 'lateral'
    ELSE 'unknown'
  END AS direction,
  count(*)
FROM events
WHERE time >= $1 AND time <= $2
GROUP BY 1
ORDER BY 2 DESC`
	rows, err := s.q(ctx).Query(ctx, q, since, until)
	if err != nil {
		return nil, fmt.Errorf("store: dashboard direction: %w", err)
	}
	defer rows.Close()
	out := make([]Count, 0, 4)
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Label, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// allowedBuckets whitelists the operator-selectable bucket widths for the timeline widget.
// The map key is what the API accepts on ?bucket=; the value is the TimescaleDB interval
// literal fed to time_bucket(). Anything else falls through to bucketFor's automatic pick
// (never trust a caller-supplied interval string in raw SQL).
var allowedBuckets = map[string]string{
	"1min":  "1 minute",
	"5min":  "5 minutes",
	"15min": "15 minutes",
	"30min": "30 minutes",
	"1h":    "1 hour",
	"6h":    "6 hours",
	"1d":    "1 day",
}

// bucketFor picks a timeline bucket width so the chart always has a sensible
// number of points (~24-150) regardless of the selected window.
func bucketFor(span time.Duration) string {
	switch {
	case span <= 2*time.Hour:
		return "1 minute"
	case span <= 12*time.Hour:
		return "10 minutes"
	case span <= 3*24*time.Hour:
		return "1 hour"
	case span <= 21*24*time.Hour:
		return "6 hours"
	default:
		return "1 day"
	}
}

// bucketSeconds is the width, in seconds, of every interval bucketFor / allowedBuckets can produce.
// Used to bound the point count before running the gap-filled timeline query.
var bucketSeconds = map[string]float64{
	"1 minute": 60, "5 minutes": 300, "10 minutes": 600, "15 minutes": 900,
	"30 minutes": 1800, "1 hour": 3600, "6 hours": 21600, "1 day": 86400,
}

// maxTimelineBuckets caps how many buckets a timeline query may generate. A 30-day window at a
// 1-minute bucket is ~43,200 points; generate_series emits a row per bucket and the browser then
// has to render that many x5 severity series, which hangs the tab. Anything over this cap is a
// resolution no one can read on a line chart anyway.
const maxTimelineBuckets = 1500

// resolveBucket chooses the timeline bucket: the operator's override when it keeps the point count
// within maxTimelineBuckets for this span, otherwise the automatic width for the span. This is the
// single guard that stops a too-fine override (e.g. 1-minute over 30 days) from hanging the client
// and hammering the DB, no matter what a caller sends on ?bucket=.
func resolveBucket(span time.Duration, override string) string {
	bucket := bucketFor(span)
	if b, ok := allowedBuckets[override]; ok {
		if secs := bucketSeconds[b]; secs > 0 && span.Seconds()/secs <= maxTimelineBuckets {
			bucket = b
		}
		// else: the override is too fine for this span, keep the auto pick so the chart stays sane.
	}
	return bucket
}

// dashTimeline returns a gap-filled series: every bucket across [since, until]
// is present (zero where there were no events) so the line renders continuously
// even when activity is sparse or confined to a single bucket. `bucketOverride`
// forces a specific TimescaleDB interval literal ("1 minute", "5 minutes", …);
// unrecognized values (or "") fall back to bucketFor(span).
func (s *Store) dashTimeline(ctx context.Context, since, until time.Time, bucketOverride string) ([]TimePoint, error) {
	bucket := resolveBucket(until.Sub(since), bucketOverride)
	rows, err := s.q(ctx).Query(ctx,
		`SELECT g AS bucket, COALESCE(e.cnt, 0),
		        COALESCE(e.crit, 0), COALESCE(e.high, 0), COALESCE(e.med, 0), COALESCE(e.low, 0)
		 FROM generate_series(time_bucket($3::interval, $1), time_bucket($3::interval, $2), $3::interval) AS g
		 LEFT JOIN (
		     SELECT time_bucket($3::interval, time) AS b, count(*) AS cnt,
		            count(*) FILTER (WHERE event_severity = 4) AS crit,
		            count(*) FILTER (WHERE event_severity = 3) AS high,
		            count(*) FILTER (WHERE event_severity = 2) AS med,
		            count(*) FILTER (WHERE event_severity = 1) AS low
		     FROM events WHERE time >= $1 AND time <= $2 GROUP BY b
		 ) e ON e.b = g
		 ORDER BY g`, since, until, bucket)
	if err != nil {
		return nil, fmt.Errorf("store: dashboard timeline: %w", err)
	}
	defer rows.Close()
	out := make([]TimePoint, 0, 48)
	for rows.Next() {
		var p TimePoint
		if err := rows.Scan(&p.Time, &p.Count, &p.Critical, &p.High, &p.Medium, &p.Low); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetDashboardLayout returns the stored layout JSON for a user (nil if none).
func (s *Store) GetDashboardLayout(ctx context.Context, userID string) ([]byte, error) {
	var raw []byte
	err := s.q(ctx).QueryRow(ctx, `SELECT layout FROM user_dashboards WHERE user_id=$1`, userID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: get dashboard layout: %w", err)
	}
	return raw, nil
}

// SaveDashboardLayout upserts a user's dashboard layout JSON.
func (s *Store) SaveDashboardLayout(ctx context.Context, userID string, layout []byte) error {
	_, err := s.q(ctx).Exec(ctx,
		`INSERT INTO user_dashboards (user_id, layout) VALUES ($1,$2)
		 ON CONFLICT (user_id) DO UPDATE SET layout=$2, updated_at=now()`, userID, layout)
	if err != nil {
		return fmt.Errorf("store: save dashboard layout: %w", err)
	}
	return nil
}

// DeleteDashboardLayout removes a user's saved layout, so the dashboard falls back to the default
// PANELS order. Idempotent, no error when the row doesn't exist.
func (s *Store) DeleteDashboardLayout(ctx context.Context, userID string) error {
	_, err := s.q(ctx).Exec(ctx, `DELETE FROM user_dashboards WHERE user_id=$1`, userID)
	if err != nil {
		return fmt.Errorf("store: delete dashboard layout: %w", err)
	}
	return nil
}

// GetWorkspaceDashboardLayout returns the shared default layout for a workspace (nil if none). Every
// member of the workspace falls back to this when they have no personal layout of their own.
func (s *Store) GetWorkspaceDashboardLayout(ctx context.Context, workspaceID string) ([]byte, error) {
	var raw []byte
	err := s.q(ctx).QueryRow(ctx, `SELECT layout FROM workspace_dashboards WHERE workspace_id=$1`, workspaceID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: get workspace dashboard layout: %w", err)
	}
	return raw, nil
}

// SaveWorkspaceDashboardLayout upserts a workspace's shared default layout JSON. The caller gates
// this on manage_settings; it changes what every member of the workspace sees by default.
func (s *Store) SaveWorkspaceDashboardLayout(ctx context.Context, workspaceID string, layout []byte) error {
	_, err := s.q(ctx).Exec(ctx,
		`INSERT INTO workspace_dashboards (workspace_id, layout) VALUES ($1,$2)
		 ON CONFLICT (workspace_id) DO UPDATE SET layout=$2, updated_at=now()`, workspaceID, layout)
	if err != nil {
		return fmt.Errorf("store: save workspace dashboard layout: %w", err)
	}
	return nil
}

// DeleteWorkspaceDashboardLayout removes a workspace's shared default layout, so members fall back
// to the coded PANELS order (unless they have a personal layout). Idempotent.
func (s *Store) DeleteWorkspaceDashboardLayout(ctx context.Context, workspaceID string) error {
	_, err := s.q(ctx).Exec(ctx, `DELETE FROM workspace_dashboards WHERE workspace_id=$1`, workspaceID)
	if err != nil {
		return fmt.Errorf("store: delete workspace dashboard layout: %w", err)
	}
	return nil
}
