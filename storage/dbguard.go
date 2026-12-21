package storage

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"enode/logging"
)

// ErrStorageUnavailable is the answer of a guarded engine while its circuit is open:
// the database stopped answering and the guard refuses work until a probe gets through.
var ErrStorageUnavailable = errors.New("storage: database unavailable")

// ErrStorageBusy is the answer of a guarded engine when MaxPending operations are
// already running or waiting for a connection, and no slot came free within
// SlotWait (or MaxWaiting callers were already waiting for one).
var ErrStorageBusy = errors.New("storage: too many database operations pending")

// GuardConfig bounds how a database engine (mysql, mongodb) or the Manticore index
// waits for its server. Without it, a database that stops answering parks every
// caller for good: sessions, UDP workers and searches pile up behind the connection
// pool until the process runs out of memory. See docs/storage-guard.md.
type GuardConfig struct {
	// OpTimeout bounds one operation, its wait for a pooled connection included.
	OpTimeout time.Duration
	// MaxPending is how many operations may run or wait for a pooled connection at
	// once. One more waits up to SlotWait for a slot, then fails with ErrStorageBusy.
	MaxPending int
	// SlotWait is how long an operation waits for a slot when MaxPending are out.
	// The wait is in process: nothing is sent to the database until a slot is free,
	// and an operation whose circuit opens meanwhile fails without running.
	// Negative turns the wait off (fail at once).
	SlotWait time.Duration
	// MaxWaiting is how many operations may wait for a slot at once. One more fails
	// at once with ErrStorageBusy.
	MaxWaiting int
	// FailureThreshold is how many operations in a row must time out or lose their
	// connection before the circuit opens.
	FailureThreshold int
	// OpenFor is how long an open circuit refuses every operation before it lets
	// a single probe through.
	OpenFor time.Duration
}

// Defaults for the GuardConfig fields left zero.
const (
	DefaultGuardOpTimeout        = 10 * time.Second
	DefaultGuardMaxPending       = 256
	DefaultGuardSlotWait         = 1 * time.Second
	DefaultGuardMaxWaiting       = 1024
	DefaultGuardFailureThreshold = 5
	DefaultGuardOpenFor          = 15 * time.Second
)

// withDefaults fills the fields left zero.
func (c GuardConfig) withDefaults() GuardConfig {
	if c.OpTimeout <= 0 {
		c.OpTimeout = DefaultGuardOpTimeout
	}
	if c.MaxPending <= 0 {
		c.MaxPending = DefaultGuardMaxPending
	}
	if c.SlotWait == 0 {
		c.SlotWait = DefaultGuardSlotWait
	}
	if c.MaxWaiting <= 0 {
		c.MaxWaiting = DefaultGuardMaxWaiting
	}
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = DefaultGuardFailureThreshold
	}
	if c.OpenFor <= 0 {
		c.OpenFor = DefaultGuardOpenFor
	}
	return c
}

// Circuit states reported in GuardStatus.State.
const (
	GuardClosed   = "closed"
	GuardOpen     = "open"
	GuardHalfOpen = "half-open"
)

// GuardStatus is a snapshot of one guard, for the admin page and the login gate.
type GuardStatus struct {
	Name string
	// Available is false while the circuit is open, until OpenFor has passed and
	// the next operation may be the probe.
	Available bool
	State     string
	// Pending is how many operations hold a slot now; Waiting how many wait for one.
	Pending int
	Waiting int
	// Failures is the current run of failed operations.
	Failures int
	// Opened, Rejected and Timeouts count since start: circuits opened, operations
	// refused (open circuit, MaxPending or MaxWaiting), operations that ran out of
	// time. Waited counts operations that had to wait for a slot, WaitTimeouts those
	// whose wait ended without one (also counted in Rejected).
	Opened       uint64
	Rejected     uint64
	Timeouts     uint64
	Waited       uint64
	WaitTimeouts uint64
	OpenSince    time.Time
	LastError    string
}

// GuardReporter is implemented by an engine with a guard in front of its database.
type GuardReporter interface {
	GuardStatus() GuardStatus
}

// StoreAvailable reports whether the database engine underneath any wrapper takes
// work. An engine without a guard (memory) always does. Manticore is not asked: a
// failing index costs searches, not logins.
func StoreAvailable(engine Engine) bool {
	if g, ok := UnwrapEngine(engine).(GuardReporter); ok {
		return g.GuardStatus().Available
	}
	return true
}

// dbGuard is a circuit breaker with a cap on pending operations. With the circuit
// open acquire fails at once; past MaxPending it waits up to SlotWait for a slot,
// at most MaxWaiting callers at a time, and fails with ErrStorageBusy after.
//
// The circuit opens after FailureThreshold operations in a row timed out or lost
// their connection. While open, everything is refused for OpenFor; then one
// operation goes through as a probe. Its success closes the circuit, its failure
// opens it again. An answer of the database, even an error, counts as success:
// only silence and broken connections are outages.
type dbGuard struct {
	name     string
	cfg      GuardConfig
	isOutage func(error) bool
	slots    chan struct{}
	// waiting counts callers in the slot wait.
	waiting atomic.Int64

	mu sync.Mutex
	// tripped is closed when the circuit opens, waking every caller in the slot
	// wait so it fails instead of running against a database that stopped
	// answering. A new one is made when the circuit closes.
	tripped   chan struct{}
	failures  int
	open      bool
	openUntil time.Time
	openSince time.Time
	probing   bool
	lastError string

	opened       atomic.Uint64
	rejected     atomic.Uint64
	timeouts     atomic.Uint64
	waited       atomic.Uint64
	waitTimeouts atomic.Uint64
}

// newDBGuard returns a guard named name for logs. isOutage tells an error that
// means the database is gone from one it answered with; nil takes only timeouts
// as outages.
func newDBGuard(name string, cfg GuardConfig, isOutage func(error) bool) *dbGuard {
	cfg = cfg.withDefaults()
	if isOutage == nil {
		isOutage = func(error) bool { return false }
	}
	return &dbGuard{name: name, cfg: cfg, isOutage: isOutage, slots: make(chan struct{}, cfg.MaxPending),
		tripped: make(chan struct{})}
}

// Status returns a snapshot of the guard.
func (g *dbGuard) Status() GuardStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := GuardStatus{
		Name:         g.name,
		Available:    !g.open,
		State:        GuardClosed,
		Pending:      len(g.slots),
		Waiting:      int(g.waiting.Load()),
		Failures:     g.failures,
		Opened:       g.opened.Load(),
		Rejected:     g.rejected.Load(),
		Timeouts:     g.timeouts.Load(),
		Waited:       g.waited.Load(),
		WaitTimeouts: g.waitTimeouts.Load(),
		LastError:    g.lastError,
	}
	if g.open {
		st.State = GuardOpen
		st.OpenSince = g.openSince
		if g.probing || !time.Now().Before(g.openUntil) {
			st.State = GuardHalfOpen
		}
		// Once OpenFor has passed, the next operation is the probe: whoever asks
		// may go ahead and be it, or the circuit would wait on background work.
		st.Available = !g.probing && !time.Now().Before(g.openUntil)
	}
	return st
}

// noDeadline, as the timeout of acquireFrom or contextFrom, adds no deadline of
// the guard's own: the caller's context alone bounds the operation. For
// maintenance passes whose length grows with the data.
const noDeadline time.Duration = -1

// acquire admits one operation bounded by timeout (OpTimeout when zero). done must
// be called once with the operation's error; it records the outcome, cancels ctx
// and frees the slot. An error means the operation must not run.
func (g *dbGuard) acquire(timeout time.Duration) (ctx context.Context, done func(error), err error) {
	return g.acquireFrom(context.Background(), timeout)
}

// acquireFrom is acquire for a caller with a context of its own: ctx is derived
// from parent, so the caller's deadline and cancellation still apply. A parent
// already done is handed back as the error without running or counting anything.
// A timeout of noDeadline leaves the bound to parent.
func (g *dbGuard) acquireFrom(parent context.Context, timeout time.Duration) (ctx context.Context, done func(error), err error) {
	if err := parent.Err(); err != nil {
		return nil, nil, err
	}
	probe, tripped, err := g.admit()
	if err != nil {
		g.rejected.Add(1)
		return nil, nil, err
	}
	select {
	case g.slots <- struct{}{}:
	default:
		// The probe of a half-open circuit does not wait: a full pool means the
		// database is not back to normal yet.
		if probe {
			g.endProbe(false, ErrStorageBusy)
			g.rejected.Add(1)
			return nil, nil, ErrStorageBusy
		}
		if err := g.waitSlot(parent, tripped); err != nil {
			g.rejected.Add(1)
			return nil, nil, err
		}
	}
	var cancel context.CancelFunc
	switch {
	case timeout == noDeadline:
		ctx, cancel = context.WithCancel(parent)
	case timeout <= 0:
		ctx, cancel = context.WithTimeout(parent, g.cfg.OpTimeout)
	default:
		ctx, cancel = context.WithTimeout(parent, timeout)
	}
	var once sync.Once
	done = func(opErr error) {
		once.Do(func() {
			// The caller's own deadline counts too: the database did not answer
			// within the time the caller had.
			timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(opErr, context.DeadlineExceeded)
			callerCanceled := !timedOut && (errors.Is(parent.Err(), context.Canceled) || errors.Is(opErr, context.Canceled))
			cancel()
			<-g.slots
			if timedOut {
				g.timeouts.Add(1)
				if opErr == nil {
					opErr = context.DeadlineExceeded
				}
			}
			if callerCanceled {
				if probe {
					g.abortProbe()
				}
				return
			}
			g.record(probe, timedOut || g.isOutage(opErr), opErr)
		})
	}
	return ctx, done, nil
}

// context is acquire for a caller that only passes a context on: refused, the
// context comes back already cancelled, so the operation fails at once with
// context.Canceled (context.Cause names why). cancel must be called; the outcome
// is taken from the deadline alone.
func (g *dbGuard) context(timeout time.Duration) (context.Context, context.CancelFunc) {
	return g.contextFrom(context.Background(), timeout)
}

// contextFrom is context derived from the caller's parent; see acquireFrom.
func (g *dbGuard) contextFrom(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, done, err := g.acquireFrom(parent, timeout)
	if err != nil {
		refused, cancel := context.WithCancelCause(parent)
		cancel(err)
		return refused, func() {}
	}
	return ctx, func() { done(nil) }
}

// admit decides whether an operation may start, and whether it is the probe of an
// open circuit. tripped is the channel closed when the circuit next opens.
func (g *dbGuard) admit() (probe bool, tripped <-chan struct{}, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open {
		return false, g.tripped, nil
	}
	if g.probing || time.Now().Before(g.openUntil) {
		return false, nil, ErrStorageUnavailable
	}
	g.probing = true
	return true, g.tripped, nil
}

// waitSlot waits up to SlotWait for a slot after MaxPending were out. Nothing
// reaches the database meanwhile. It fails with ErrStorageBusy when the wait is off,
// MaxWaiting callers already wait or no slot came free in time; with
// ErrStorageUnavailable when the circuit opened meanwhile (the slot taken is given
// back, so no operation runs against a database that stopped answering); and with
// the parent's error when the caller gave up.
func (g *dbGuard) waitSlot(parent context.Context, tripped <-chan struct{}) error {
	if g.cfg.SlotWait < 0 {
		return ErrStorageBusy
	}
	if g.waiting.Add(1) > int64(g.cfg.MaxWaiting) {
		g.waiting.Add(-1)
		return ErrStorageBusy
	}
	defer g.waiting.Add(-1)
	g.waited.Add(1)
	timer := time.NewTimer(g.cfg.SlotWait)
	defer timer.Stop()
	select {
	case g.slots <- struct{}{}:
	case <-tripped:
		return ErrStorageUnavailable
	case <-parent.Done():
		return parent.Err()
	case <-timer.C:
		g.waitTimeouts.Add(1)
		return ErrStorageBusy
	}
	// A slot and the circuit opening can be ready at once; select picks either.
	select {
	case <-tripped:
		<-g.slots
		return ErrStorageUnavailable
	default:
		return nil
	}
}

// record books the outcome of a finished operation.
func (g *dbGuard) record(probe, failed bool, err error) {
	if probe {
		g.endProbe(!failed, err)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open {
		// A straggler that started before the circuit opened says nothing new.
		return
	}
	if !failed {
		g.failures = 0
		return
	}
	g.failures++
	g.lastError = errString(err)
	if g.failures >= g.cfg.FailureThreshold {
		g.trip(time.Now())
	}
}

// abortProbe releases a half-open probe whose caller cancelled before the
// database answered, leaving the circuit open and ready for the next probe.
func (g *dbGuard) abortProbe() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.probing = false
}

// endProbe closes the circuit after a probe that succeeded, and opens it again
// after one that did not.
func (g *dbGuard) endProbe(ok bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.probing = false
	if ok {
		down := time.Since(g.openSince).Round(time.Second)
		g.open, g.failures = false, 0
		g.tripped = make(chan struct{})
		logging.Infof("%s: database answers again, accepting work (unavailable for %s)", g.name, down)
		return
	}
	g.lastError = errString(err)
	g.openUntil = time.Now().Add(g.cfg.OpenFor)
}

// trip opens the circuit. g.mu must be held.
func (g *dbGuard) trip(now time.Time) {
	g.open = true
	g.openSince = now
	g.openUntil = now.Add(g.cfg.OpenFor)
	g.opened.Add(1)
	close(g.tripped)
	logging.Warnf("%s: %d operations in a row failed (last: %s); refusing work, probing again every %s",
		g.name, g.failures, g.lastError, g.cfg.OpenFor)
}

// mysqlOutage reports whether err from go-sql-driver means the server is out of
// reach rather than that it answered: anything but a server error and no rows.
// Manticore speaks the same protocol, so it shares the test.
func mysqlOutage(err error) bool {
	if err == nil || errors.Is(err, sql.ErrNoRows) || errors.Is(err, context.Canceled) {
		return false
	}
	var serverErr *mysqldriver.MySQLError
	return !errors.As(err, &serverErr)
}

// mongoOutage reports whether err from the MongoDB driver means the server is
// unreachable or stepping down rather than answering with an application/data error.
func mongoOutage(err error) bool {
	if err == nil || errors.Is(err, mongo.ErrNoDocuments) || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || mongo.IsTimeout(err) || mongo.IsNetworkError(err) {
		return true
	}
	if mongo.IsDuplicateKeyError(err) {
		return false
	}
	var marshalErr mongo.MarshalError
	if errors.As(err, &marshalErr) {
		return false
	}
	var cmdErr mongo.CommandError
	if errors.As(err, &cmdErr) {
		return cmdErr.HasErrorLabel("ResetPool") || cmdErr.HasErrorLabel("NetworkError") || isMongoOutageCode(cmdErr.Code)
	}
	var writeErr mongo.WriteException
	if errors.As(err, &writeErr) {
		return writeErr.WriteConcernError != nil && isMongoOutageCode(int32(writeErr.WriteConcernError.Code))
	}
	var bulkErr mongo.BulkWriteException
	if errors.As(err, &bulkErr) {
		return bulkErr.WriteConcernError != nil && isMongoOutageCode(int32(bulkErr.WriteConcernError.Code))
	}
	// Any other error (EOF, connection reset, server selection, topology failure) is an outage.
	return true
}

func isMongoOutageCode(code int32) bool {
	switch code {
	case 6, // HostUnreachable
		7,     // HostNotFound
		50,    // MaxTimeMSExpired
		89,    // NetworkTimeout
		91,    // ShutdownInProgress
		189,   // PrimarySteppedDown
		9001,  // SocketException
		10107, // NotWritablePrimary
		11600, // InterruptedAtShutdown
		11602, // InterruptedDueToReplStateChange
		13435, // NotPrimaryNoSecondaryOk
		13436: // NotPrimaryOrSecondary
		return true
	}
	return false
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
