package certs

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"github.com/rs/zerolog"
)

const (
	// minimumPassInterval is the shortest time between the end of a pass and the start of the next. A mistake in the rules can then cost one cheap pass a second and never a processor, which on a machine with a CPU allowance would mean throttled DNS.
	minimumPassInterval = time.Second
	// panicPause follows a pass that panicked: a bug in the scheduling must not be retried at the pace of ordinary passes.
	panicPause = 5 * time.Minute
	// maximumWait bounds the time between two passes. Wall-clock deadlines are waited for with timers, which do not follow the wall clock, so the decision is taken again at least every hour.
	maximumWait = time.Hour
	// minimumRenewalInterval holds back the automatic renewal of a certificate this process obtained. A wall clock that runs ahead, or renewal information that asks for every new certificate to be replaced at once, would otherwise turn each success into the next order, and an hour changes nothing for a real renewal, which comes days or weeks after the issuance.
	minimumRenewalInterval = time.Hour

	saveRetryInterval          = time.Minute
	renewalInfoErrorInterval   = time.Hour
	withoutRenewalInfoInterval = 24 * time.Hour
)

// Manager keeps the certificate for the domain and the one for its wildcard issued, renewed and stored. Site and Wildcard may be called from any goroutine; everything else it holds belongs to the goroutine that runs Run.
type Manager struct {
	logger zerolog.Logger
	store  *store
	ca     authority
	// wall reads the wall clock, against which certificate validity and the authority's suggested renewal time are compared. It is time.Now outside tests.
	wall func() time.Time
	// renew carries RenewNow's request to the loop; its capacity of one makes requests that arrive before the loop takes them count once.
	renew chan struct{}

	site, wildcard certificateState

	failures   int
	pauseUntil time.Time
}

// certificateState is one certificate with what the manager knows about it. Every moment in it is elapsed time, compared with time.Now.
type certificateState struct {
	id        string
	names     []string
	published atomic.Pointer[Certificate]

	lastAttempt     time.Time
	issuedAt        time.Time
	requested       bool
	withoutReplaces bool
	renewal         *renewalInfo
	infoCheckAt     time.Time
	// saveRetryAt is when to try again to store the published certificate, and the zero time when no save is pending.
	saveRetryAt time.Time
}

// NewManager checks cfg and loads the stored certificates. It never contacts the authority, and a state directory that cannot be read is a warning, not an error.
func NewManager(cfg Config) (*Manager, error) {
	checked, err := checkConfig(cfg)
	if err != nil {
		return nil, err
	}
	ca, err := newACMEAuthority(checked)
	if err != nil {
		return nil, fmt.Errorf("certs: %w", err)
	}
	return newManager(checked, ca)
}

func newManager(cfg Config, ca authority) (*Manager, error) {
	cfg, err := checkConfig(cfg)
	if err != nil {
		return nil, err
	}
	st, err := newStore(cfg)
	if err != nil {
		return nil, fmt.Errorf("certs: %w", err)
	}
	m := &Manager{
		logger:   cfg.Logger,
		store:    st,
		ca:       ca,
		wall:     time.Now,
		renew:    make(chan struct{}, 1),
		site:     certificateState{id: "site", names: []string{cfg.Domain}},
		wildcard: certificateState{id: "wildcard", names: []string{"*." + cfg.Domain}},
	}
	for _, c := range m.certificates() {
		m.load(c)
	}
	return m, nil
}

func (m *Manager) load(c *certificateState) {
	var loaded *Certificate
	err := m.guard("loading certificate "+c.id, func() error {
		var err error
		loaded, err = m.store.loadCertificate(c.id, c.names)
		return err
	})
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		m.logger.Warn().Str("certificate", c.id).Str("path", m.store.certificatePath(c.id)).Err(err).Msg("Ignoring stored certificate")
	default:
		c.published.Store(loaded)
		leaf := loaded.TLS.Leaf
		m.logger.Info().Str("certificate", c.id).Str("serial", leaf.SerialNumber.Text(16)).Time("not_after", leaf.NotAfter).Msg("Loaded stored certificate")
	}
}

// Run keeps both certificates issued and renewed until ctx is cancelled, then returns nil. No failure makes it return.
func (m *Manager) Run(ctx context.Context) error {
	return m.loop(ctx, m.pass)
}

// RenewNow asks for both certificates to be renewed without waiting for their time. It never blocks and may be called from any goroutine, before or during Run.
func (m *Manager) RenewNow() {
	select {
	case m.renew <- struct{}{}:
	default:
	}
}

// Site returns the certificate for Domain; nil while there is none. It is safe for concurrent use and costs one atomic load.
func (m *Manager) Site() *Certificate {
	return m.site.published.Load()
}

// Wildcard returns the certificate for *.Domain; nil while there is none. It is safe for concurrent use and costs one atomic load.
func (m *Manager) Wildcard() *Certificate {
	return m.wildcard.published.Load()
}

// certificates lists the two certificates in the order that breaks ties: site first.
func (m *Manager) certificates() [2]*certificateState {
	return [2]*certificateState{&m.site, &m.wildcard}
}

// loop runs pass until ctx is cancelled. It takes the pass as a parameter so that its safety net can be tested with a pass that misbehaves.
func (m *Manager) loop(ctx context.Context, pass func(context.Context) time.Duration) error {
	for {
		m.takeRenewRequest()
		wait, panicked := m.runPass(ctx, pass)
		if ctx.Err() != nil {
			return nil
		}
		ended := time.Now()
		if panicked {
			// Only cancellation ends this wait early: a pass that panics on a request would otherwise panic at the pace of the requests.
			if !sleep(ctx, panicPause) {
				return nil
			}
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		case <-m.renew:
			timer.Stop()
			m.requestRenewal()
		}
		if !sleep(ctx, minimumPassInterval-time.Since(ended)) {
			return nil
		}
	}
}

// runPass recovers a panic of the pass, because the DNS server shares the process and must outlive a bug here. The value is logged as text: fmt contains a panic raised by the value's own methods, where a JSON encoding would let it escape this recovery, and it keeps the message of an error with unexported fields.
func (m *Manager) runPass(ctx context.Context, pass func(context.Context) time.Duration) (wait time.Duration, panicked bool) {
	defer func() {
		if value := recover(); value != nil {
			m.logger.Error().Str("panic", fmt.Sprint(value)).Str("stack", string(debug.Stack())).Msg("Certificate manager recovered from a panic")
			panicked = true
		}
	}()
	return pass(ctx), false
}

// sleep waits for d and reports false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// takeRenewRequest lets a request that arrived before Run, or during the pause after a panic, be served by the pass about to start rather than one interval later.
func (m *Manager) takeRenewRequest() {
	select {
	case <-m.renew:
		m.requestRenewal()
	default:
	}
}

// requestRenewal keeps failures, so that a new failure continues the series, but ends our own pause: an operator's request is not held back by it. What the authority asked for with Retry-After is not ours to waive, and the request stays recorded until it can be served.
func (m *Manager) requestRenewal() {
	m.site.requested = true
	m.wildcard.requested = true
	m.pauseUntil = time.Time{}
}

// guard turns a panic of f into an error, so that a panic in the store or the authority follows that operation's ordinary failure path instead of cutting the pass short.
func (m *Manager) guard(operation string, f func() error) (err error) {
	defer func() {
		if value := recover(); value != nil {
			m.logger.Error().Str("operation", operation).Str("panic", fmt.Sprint(value)).Str("stack", string(debug.Stack())).Msg("Recovered from a panic in the certificate manager")
			err = fmt.Errorf("panic while %s: %v", operation, value)
		}
	}()
	return f()
}

// never is the wait of an action that has nothing to do: it is not ready, and it does not shorten the wait for the next pass.
const never = time.Duration(math.MaxInt64)

// pass does what can be done now and returns how long to wait before the next pass.
//
// Each thing it can do answers one question, how long until it may run: zero or less means now, and never means there is nothing to do. The pass runs what is ready and waits for the shortest answer, so whether an action runs and when the loop wakes for it are one decision and can never disagree.
func (m *Manager) pass(ctx context.Context) time.Duration {
	for _, c := range m.certificates() {
		if m.untilSave(c) <= 0 {
			m.save(c)
		}
	}

	// Asked again before each request: the answer to the previous one can be the refusal that forbids this one.
	for _, c := range m.certificates() {
		if m.untilRenewalInfo(c) <= 0 && !m.refreshRenewalInfo(ctx, c) {
			return 0
		}
	}

	// Orders are strictly sequential: both certificates are validated at the same record name and share the authority's budget of failed validations. Of two that need a new certificate, the one whose last attempt is older goes first. What holds every order back is looked at once, after both were judged: looked at for each, a pause that ends between the two looks would let the second certificate pass the first.
	var (
		next   *certificateState
		reason string
	)
	for _, c := range m.certificates() {
		if wait, why := m.untilRenewal(c); wait <= 0 && (next == nil || c.lastAttempt.Before(next.lastAttempt)) {
			next, reason = c, why
		}
	}
	if next != nil && m.untilOrders() <= 0 {
		m.order(ctx, next, reason)
		// The other certificate may need one too.
		return 0
	}

	// A certificate is ordered once it needs a new one and orders are no longer held back, so the loop wakes for it at the later of the two.
	wait := maximumWait
	held := m.untilOrders()
	for _, c := range m.certificates() {
		untilRenewal, _ := m.untilRenewal(c)
		wait = min(wait, m.untilSave(c), m.untilRenewalInfo(c), max(untilRenewal, held))
	}
	return wait
}

// untilSave is how long until the certificate c publishes is to be stored again.
func (m *Manager) untilSave(c *certificateState) time.Duration {
	if c.saveRetryAt.IsZero() {
		return never
	}
	return time.Until(c.saveRetryAt)
}

// untilRenewalInfo is how long until the authority is to be asked for the renewal information of c.
func (m *Manager) untilRenewalInfo(c *certificateState) time.Duration {
	if c.published.Load() == nil {
		return never
	}
	return max(time.Until(c.infoCheckAt), time.Until(m.ca.waitUntil()))
}

// untilOrders is how long every order is held back, whatever its reason, by our own pause and by the authority.
func (m *Manager) untilOrders() time.Duration {
	return max(time.Until(m.pauseUntil), time.Until(m.ca.waitUntil()))
}

// untilRenewal is how long until c needs a new certificate, and why it does.
func (m *Manager) untilRenewal(c *certificateState) (time.Duration, string) {
	published := c.published.Load()
	switch {
	case published == nil:
		return 0, "missing"
	case c.requested:
		return 0, "requested"
	}
	deadline, reason := renewalDeadline(published.TLS.Leaf), "lifetime"
	if c.renewal != nil && c.renewal.renewAt.Before(deadline) {
		deadline, reason = c.renewal.renewAt, "renewal information"
	}
	untilDeadline := deadline.Sub(m.wall())
	var untilReleased time.Duration
	// A certificate loaded from the store has a zero issuedAt and is never held back.
	if !c.issuedAt.IsZero() {
		untilReleased = time.Until(c.issuedAt.Add(minimumRenewalInterval))
	}
	return max(untilDeadline, untilReleased), reason
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// save stores the certificate c publishes now, which must exist. It is the only writer of saveRetryAt and always writes what is published, so an older certificate can never be written over a newer one and a retry left by the previous certificate ends with the first save of the next that succeeds.
func (m *Manager) save(c *certificateState) {
	published := c.published.Load()
	err := m.guard("storing certificate "+c.id, func() error { return m.store.saveCertificate(c.id, published) })
	if err != nil {
		c.saveRetryAt = time.Now().Add(saveRetryInterval)
		m.logger.Error().Str("certificate", c.id).Err(err).Time("retry_at", c.saveRetryAt).Msg("Could not store certificate, serving it from memory")
		return
	}
	c.saveRetryAt = time.Time{}
	m.logger.Info().Str("certificate", c.id).Str("path", m.store.certificatePath(c.id)).Msg("Stored certificate")
}

// refreshRenewalInfo asks the authority for the renewal information of c, which must be published, and reports false when ctx was cancelled during the request. Renewal information is advisory: a failure keeps what was known.
func (m *Manager) refreshRenewalInfo(ctx context.Context, c *certificateState) bool {
	published := c.published.Load()
	var (
		info renewalInfo
		ok   bool
	)
	err := m.guard("getting renewal information for "+c.id, func() error {
		var err error
		info, ok, err = m.ca.renewalInfo(ctx, published.TLS.Leaf)
		return err
	})
	now := time.Now()
	switch {
	case err != nil && ctx.Err() != nil:
		return false
	case err != nil:
		c.infoCheckAt = now.Add(renewalInfoErrorInterval)
		m.logger.Warn().Str("certificate", c.id).Err(err).Msg("Could not get renewal information")
	case !ok:
		c.renewal = nil
		c.infoCheckAt = now.Add(withoutRenewalInfoInterval)
	default:
		c.renewal = &info
		c.infoCheckAt = now.Add(info.checkAfter)
	}
	return true
}

func (m *Manager) order(ctx context.Context, c *certificateState, reason string) {
	// Set before the order starts, so that even an order that ends in a panic has had its turn.
	c.lastAttempt = time.Now()
	var replaces *x509.Certificate
	if current := c.published.Load(); current != nil && !c.withoutReplaces {
		replaces = current.TLS.Leaf
	}
	m.logger.Info().Str("certificate", c.id).Str("reason", reason).Bool("replaces", replaces != nil).Msg("Ordering certificate")

	var (
		issued  *Certificate
		renewal *renewalInfo
	)
	err := m.guard("ordering certificate "+c.id, func() error {
		result, err := m.ca.issue(ctx, c.names, replaces)
		if err != nil {
			return err
		}
		issued, err = newCertificate(result.keyPEM, result.chainPEM, c.names)
		if err != nil {
			return fmt.Errorf("accepting the issued certificate: %w", err)
		}
		renewal = result.renewal
		return nil
	})
	returned := time.Now()

	if err != nil {
		if ctx.Err() != nil {
			return
		}
		m.failures++
		m.pauseUntil = returned.Add(pauseAfter(m.failures))
		event := m.logger.Error().Str("certificate", c.id).Str("reason", reason).Err(err)
		if problem, ok := problemOf(err); ok {
			event = event.Str("problem_type", problem.Type).Str("problem_detail", problem.Detail)
			// A refusal caused by replaces (a certificate the authority does not know, or one issued to another account) must never block a renewal, while a rate limit or an error without a problem document says nothing about that field.
			if problem.Type != acme.ProblemTypeRateLimited {
				c.withoutReplaces = true
			}
		}
		event.Int("failures", m.failures).Time("retry_at", later(m.pauseUntil, m.ca.waitUntil())).Msg("Certificate order failed")
		return
	}

	c.published.Store(issued)
	m.save(c)
	c.issuedAt = returned
	m.failures = 0
	m.pauseUntil = time.Time{}
	c.requested = false
	c.withoutReplaces = false
	if renewal != nil {
		c.renewal = renewal
		c.infoCheckAt = time.Now().Add(renewal.checkAfter)
	} else {
		c.renewal = nil
		c.infoCheckAt = time.Now()
	}
	leaf := issued.TLS.Leaf
	m.logger.Info().Str("certificate", c.id).Str("serial", leaf.SerialNumber.Text(16)).Time("not_before", leaf.NotBefore).Time("not_after", leaf.NotAfter).Time("renew_by", renewalDeadline(leaf)).Msg("Certificate issued")
}
