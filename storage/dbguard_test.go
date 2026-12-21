package storage

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func TestDBGuardOpensAfterThresholdAndRecoversByProbe(t *testing.T) {
	g := newDBGuard("test", GuardConfig{OpTimeout: time.Second, FailureThreshold: 3, OpenFor: 50 * time.Millisecond}, mysqlOutage)
	lost := mysqldriver.ErrInvalidConn
	for i := 0; i < 3; i++ {
		_, done, err := g.acquire(0)
		if err != nil {
			t.Fatalf("acquire %d refused before the threshold: %v", i, err)
		}
		done(lost)
		t.Logf("failure %d -> status %+v", i+1, g.Status())
	}
	st := g.Status()
	if st.Available || st.State != GuardOpen || st.Opened != 1 {
		t.Fatalf("after 3 lost connections want an open circuit, got %+v", st)
	}
	if _, _, err := g.acquire(0); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("open circuit: want ErrStorageUnavailable, got %v", err)
	}

	time.Sleep(60 * time.Millisecond)
	if st := g.Status(); !st.Available || st.State != GuardHalfOpen {
		t.Fatalf("after OpenFor the next caller may probe: want available half-open, got %+v", st)
	}
	_, probeDone, err := g.acquire(0)
	if err != nil {
		t.Fatalf("after OpenFor the probe must be let through: %v", err)
	}
	if _, _, err := g.acquire(0); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("a second operation while the probe is out: want ErrStorageUnavailable, got %v", err)
	}
	if st := g.Status(); st.Available {
		t.Fatalf("while the probe is out the store is unavailable, got %+v", st)
	}
	probeDone(nil)
	st = g.Status()
	t.Logf("after a successful probe -> %+v", st)
	if !st.Available || st.State != GuardClosed || st.Failures != 0 {
		t.Fatalf("a successful probe must close the circuit, got %+v", st)
	}
}

func TestDBGuardFailedProbeReopens(t *testing.T) {
	g := newDBGuard("test", GuardConfig{FailureThreshold: 1, OpenFor: 30 * time.Millisecond}, mysqlOutage)
	_, done, _ := g.acquire(0)
	done(mysqldriver.ErrInvalidConn)
	time.Sleep(40 * time.Millisecond)
	_, probeDone, err := g.acquire(0)
	if err != nil {
		t.Fatalf("probe refused: %v", err)
	}
	probeDone(mysqldriver.ErrInvalidConn)
	st := g.Status()
	t.Logf("after a failed probe -> %+v", st)
	if st.Available || st.State != GuardOpen {
		t.Fatalf("a failed probe must leave the circuit open, got %+v", st)
	}
	if _, _, err := g.acquire(0); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("right after a failed probe: want ErrStorageUnavailable, got %v", err)
	}
}

func TestDBGuardServerAnswersAreNotOutages(t *testing.T) {
	g := newDBGuard("test", GuardConfig{FailureThreshold: 2}, mysqlOutage)
	answers := []error{
		&mysqldriver.MySQLError{Number: 1213, Message: "Deadlock found"},
		sql.ErrNoRows,
		&mysqldriver.MySQLError{Number: 1062, Message: "Duplicate entry"},
		nil,
	}
	for _, e := range answers {
		_, done, err := g.acquire(0)
		if err != nil {
			t.Fatalf("acquire refused: %v", err)
		}
		done(e)
		t.Logf("outcome %v -> failures %d", e, g.Status().Failures)
	}
	if st := g.Status(); !st.Available || st.Failures != 0 {
		t.Fatalf("errors the server answered with must not count, got %+v", st)
	}
}

func TestDBGuardTimeoutCountsAsOutage(t *testing.T) {
	g := newDBGuard("test", GuardConfig{FailureThreshold: 1}, nil)
	ctx, cancel := g.context(10 * time.Millisecond)
	<-ctx.Done()
	cancel()
	st := g.Status()
	t.Logf("after a deadline -> %+v", st)
	if st.Available || st.Timeouts != 1 {
		t.Fatalf("an operation that ran out of time must open a threshold-1 circuit, got %+v", st)
	}
	refused, cancelRefused := g.context(0)
	defer cancelRefused()
	t.Logf("refused context err=%v cause=%v", refused.Err(), context.Cause(refused))
	if !errors.Is(refused.Err(), context.Canceled) || !errors.Is(context.Cause(refused), ErrStorageUnavailable) {
		t.Fatalf("an open circuit must hand out a cancelled context, got err=%v cause=%v", refused.Err(), context.Cause(refused))
	}
}

func TestDBGuardMaxPending(t *testing.T) {
	// SlotWait < 0: fail at once, as before the wait existed.
	g := newDBGuard("test", GuardConfig{MaxPending: 2, SlotWait: -1}, mysqlOutage)
	_, d1, _ := g.acquire(0)
	_, d2, _ := g.acquire(0)
	_, _, err := g.acquire(0)
	t.Logf("third operation with MaxPending 2 -> %v (pending %d)", err, g.Status().Pending)
	if !errors.Is(err, ErrStorageBusy) {
		t.Fatalf("want ErrStorageBusy, got %v", err)
	}
	d1(nil)
	d2(nil)
	d2(nil) // twice is harmless
	if _, d3, err := g.acquire(0); err != nil {
		t.Fatalf("a freed slot must admit again: %v", err)
	} else {
		d3(nil)
	}
	if st := g.Status(); !st.Available || st.Pending != 0 || st.Rejected != 1 {
		t.Fatalf("busy must neither open the circuit nor leak slots, got %+v", st)
	}
}

// TestDBGuardSlotWaitGetsFreedSlot: past MaxPending an operation waits, and runs
// once a slot is freed within SlotWait.
func TestDBGuardSlotWaitGetsFreedSlot(t *testing.T) {
	g := newDBGuard("test", GuardConfig{MaxPending: 1, SlotWait: time.Second}, mysqlOutage)
	_, d1, _ := g.acquire(0)
	got := make(chan error, 1)
	go func() {
		_, d2, err := g.acquire(0)
		if err == nil {
			d2(nil)
		}
		got <- err
	}()
	waitForGuard(t, func() bool { return g.Status().Waiting == 1 })
	t.Logf("while the slot is out -> %+v", g.Status())
	d1(nil)
	if err := <-got; err != nil {
		t.Fatalf("a slot freed within SlotWait must admit the waiter: %v", err)
	}
	st := g.Status()
	t.Logf("after -> %+v", st)
	if st.Waited != 1 || st.WaitTimeouts != 0 || st.Rejected != 0 || st.Pending != 0 || st.Waiting != 0 {
		t.Fatalf("want one wait that got its slot and nothing leaked, got %+v", st)
	}
}

// TestDBGuardSlotWaitTimesOut: no slot within SlotWait fails with ErrStorageBusy,
// after about SlotWait and not much longer.
func TestDBGuardSlotWaitTimesOut(t *testing.T) {
	g := newDBGuard("test", GuardConfig{MaxPending: 1, SlotWait: 30 * time.Millisecond}, mysqlOutage)
	_, d1, _ := g.acquire(0)
	defer d1(nil)
	start := time.Now()
	_, _, err := g.acquire(0)
	took := time.Since(start)
	st := g.Status()
	t.Logf("second operation -> err=%v after %s, status %+v", err, took, st)
	if !errors.Is(err, ErrStorageBusy) || took < 30*time.Millisecond || took > time.Second {
		t.Fatalf("want ErrStorageBusy after about SlotWait, got %v after %s", err, took)
	}
	if st.WaitTimeouts != 1 || st.Rejected != 1 || st.Waiting != 0 || !st.Available {
		t.Fatalf("a busy wait must count once and leave the circuit closed, got %+v", st)
	}
}

// TestDBGuardMaxWaiting: callers past MaxWaiting fail at once instead of queueing.
func TestDBGuardMaxWaiting(t *testing.T) {
	g := newDBGuard("test", GuardConfig{MaxPending: 1, SlotWait: time.Second, MaxWaiting: 1}, mysqlOutage)
	_, d1, _ := g.acquire(0)
	got := make(chan error, 1)
	go func() {
		_, d2, err := g.acquire(0)
		if err == nil {
			d2(nil)
		}
		got <- err
	}()
	waitForGuard(t, func() bool { return g.Status().Waiting == 1 })
	start := time.Now()
	_, _, err := g.acquire(0)
	t.Logf("third operation with MaxWaiting 1 -> err=%v after %s", err, time.Since(start))
	if !errors.Is(err, ErrStorageBusy) || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("past MaxWaiting want ErrStorageBusy at once, got %v after %s", err, time.Since(start))
	}
	d1(nil)
	if err := <-got; err != nil {
		t.Fatalf("the admitted waiter must still get the slot: %v", err)
	}
}

// TestDBGuardTripWakesWaiters: when the circuit opens, every waiter fails with
// ErrStorageUnavailable at once and none takes a slot, so none sends a query.
func TestDBGuardTripWakesWaiters(t *testing.T) {
	g := newDBGuard("test", GuardConfig{MaxPending: 1, SlotWait: 5 * time.Second, FailureThreshold: 1, OpenFor: time.Minute}, mysqlOutage)
	_, d1, _ := g.acquire(0)
	const waiters = 3
	got := make(chan error, waiters)
	for range waiters {
		go func() {
			_, d, err := g.acquire(0)
			if err == nil {
				d(nil)
			}
			got <- err
		}()
	}
	waitForGuard(t, func() bool { return g.Status().Waiting == waiters })
	start := time.Now()
	d1(mysqldriver.ErrInvalidConn) // opens the circuit and frees the slot
	for range waiters {
		if err := <-got; !errors.Is(err, ErrStorageUnavailable) {
			t.Fatalf("a waiter after the circuit opened: want ErrStorageUnavailable, got %v", err)
		}
	}
	st := g.Status()
	t.Logf("waiters released after %s -> %+v", time.Since(start), st)
	if time.Since(start) > time.Second || st.Pending != 0 || st.Waiting != 0 || st.State != GuardOpen {
		t.Fatalf("waiters must fail at once without holding a slot, got %+v", st)
	}
}

// TestDBGuardSlotWaitCallerGivesUp: a caller whose context ends stops waiting.
func TestDBGuardSlotWaitCallerGivesUp(t *testing.T) {
	g := newDBGuard("test", GuardConfig{MaxPending: 1, SlotWait: 5 * time.Second}, mysqlOutage)
	_, d1, _ := g.acquire(0)
	defer d1(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, _, err := g.acquireFrom(ctx, 0)
	t.Logf("caller deadline during the wait -> %v, status %+v", err, g.Status())
	if !errors.Is(err, context.DeadlineExceeded) || g.Status().Waiting != 0 {
		t.Fatalf("want the caller's deadline, got %v", err)
	}
}

func waitForGuard(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 2s")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestMySQLEngineSilentDatabaseFailsFast points the engine at a listener that
// accepts and never says a word: what a database behind a stalled tunnel looks
// like. Every call must come back within the deadline, and once the circuit is
// open, at once.
func TestMySQLEngineSilentDatabaseFailsFast(t *testing.T) {
	port := silentListener(t)
	m, err := NewMySQLEngine(MySQLConfig{Host: "127.0.0.1", Port: port, User: "u", Database: "d",
		Guard: GuardConfig{OpTimeout: 200 * time.Millisecond, FailureThreshold: 3, OpenFor: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	m.db, err = sql.Open("mysql", m.dsn())
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()

	for i := 0; i < 3; i++ {
		start := time.Now()
		_, err := m.ClientsCountChecked()
		took := time.Since(start)
		t.Logf("call %d against a silent database: err=%v took=%s", i+1, err, took)
		if err == nil || took > 2*time.Second {
			t.Fatalf("call %d must fail within the deadline, got err=%v after %s", i+1, err, took)
		}
	}
	if StoreAvailable(m) {
		t.Fatalf("after 3 timeouts the store must report unavailable: %+v", m.GuardStatus())
	}
	start := time.Now()
	_, err = m.ClientsCountChecked()
	took := time.Since(start)
	connected := m.IsConnected(ClientInfo{Hash: make([]byte, 16)})
	t.Logf("with the circuit open: err=%v took=%s isConnected=%t status=%+v", err, took, connected, m.GuardStatus())
	if !errors.Is(err, ErrStorageUnavailable) || took > 50*time.Millisecond {
		t.Fatalf("an open circuit must refuse at once, got err=%v after %s", err, took)
	}
}

func TestStoreAvailableWithoutGuard(t *testing.T) {
	ok := StoreAvailable(NewMemoryEngine())
	t.Logf("memory engine -> %t", ok)
	if !ok {
		t.Fatal("an engine without a guard is always available")
	}
}

func TestDBGuardAcquireFromCallerContext(t *testing.T) {
	g := newDBGuard("test", GuardConfig{OpTimeout: time.Minute, FailureThreshold: 1}, mysqlOutage)

	gone, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := g.acquireFrom(gone, 0)
	st := g.Status()
	t.Logf("input: caller context already cancelled; output: err=%v status=%+v", err, st)
	if !errors.Is(err, context.Canceled) || !st.Available || st.Rejected != 0 || st.Failures != 0 {
		t.Fatalf("a caller that gave up must get its own error back, uncounted; got err=%v status=%+v", err, st)
	}

	short, cancelShort := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancelShort()
	ctx, done, err := g.acquireFrom(short, 0)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	<-ctx.Done()
	done(ctx.Err())
	st = g.Status()
	t.Logf("input: caller deadline 20ms, OpTimeout 1m; output: deadline in %s, status=%+v", time.Until(deadline), st)
	if time.Until(deadline) > time.Second {
		t.Fatalf("the caller's earlier deadline must bound the operation, got %s", time.Until(deadline))
	}
	if st.Available || st.Timeouts != 1 {
		t.Fatalf("the database not answering within the caller's deadline is a timeout, got %+v", st)
	}

	open := newDBGuard("test", GuardConfig{}, nil)
	ctx, done, _ = open.acquireFrom(context.Background(), noDeadline)
	_, has := ctx.Deadline()
	done(nil)
	t.Logf("input: noDeadline without a caller deadline; output: has deadline=%t", has)
	if has {
		t.Fatal("noDeadline must leave the bound to the caller")
	}
}

// TestMySQLEd3kAndAccountsSilentDatabaseFailFast: the ed3k index store and
// accounts take the caller's context, and still end at the guard's deadline and
// are refused at once by an open circuit; a transaction included.
func TestMySQLEd3kAndAccountsSilentDatabaseFailFast(t *testing.T) {
	port := silentListener(t)
	m, err := NewMySQLEngine(MySQLConfig{Host: "127.0.0.1", Port: port, User: "u", Database: "d",
		Guard: GuardConfig{OpTimeout: 200 * time.Millisecond, FailureThreshold: 3, OpenFor: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	if m.db, err = sql.Open("mysql", m.dsn()); err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()

	// The callers' contexts are generous: the guard's deadline must cut them short.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	calls := []struct {
		name string
		run  func() error
	}{
		{"AccountByID", func() error { _, err := m.AccountByID(ctx, 1); return err }},
		{"SearchEd3kSources", func() error { _, _, err := m.SearchEd3kSources(ctx, [16]byte{1}, 0, 10, time.Now()); return err }},
		{"ed3kTx", func() error {
			return m.ed3kTx(ctx, "test tx", func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "SELECT 1")
				return err
			})
		}},
	}
	for _, c := range calls {
		start := time.Now()
		err := c.run()
		took := time.Since(start)
		t.Logf("input: %s against a silent database; output: err=%v took=%s", c.name, err, took)
		if err == nil || took > 2*time.Second {
			t.Fatalf("%s must fail within the guard's deadline, got err=%v after %s", c.name, err, took)
		}
	}
	if StoreAvailable(m) {
		t.Fatalf("after 3 timeouts the store must report unavailable: %+v", m.GuardStatus())
	}
	for _, c := range calls {
		start := time.Now()
		err := c.run()
		took := time.Since(start)
		t.Logf("input: %s with the circuit open; output: err=%v took=%s", c.name, err, took)
		if !errors.Is(err, ErrStorageUnavailable) || took > 50*time.Millisecond {
			t.Fatalf("%s with an open circuit must be refused at once, got err=%v after %s", c.name, err, took)
		}
	}
}

// TestMongoEd3kAndAccountsSilentDatabaseFailFast is the MongoDB side: the driver
// waits in server selection, the call context ends it, and an open circuit hands
// out cancelled contexts.
func TestMongoEd3kAndAccountsSilentDatabaseFailFast(t *testing.T) {
	port := silentListener(t)
	uri := "mongodb://127.0.0.1:" + strconv.Itoa(port) + "/?directConnection=true"
	m, err := NewMongoDBEngine(MongoConfig{URI: uri, Database: "d", Timeout: 200 * time.Millisecond,
		Guard: GuardConfig{FailureThreshold: 3, OpenFor: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Disconnect(context.Background())
	m.db = client.Database("d")

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	calls := []struct {
		name string
		run  func() error
	}{
		{"AccountByID", func() error { _, err := m.AccountByID(ctx, 1); return err }},
		{"SearchEd3kSources", func() error { _, _, err := m.SearchEd3kSources(ctx, [16]byte{1}, 0, 10, time.Now()); return err }},
		{"Ed3kStats", func() error { _, err := m.Ed3kStats(ctx, time.Now()); return err }},
	}
	for _, c := range calls {
		start := time.Now()
		err := c.run()
		took := time.Since(start)
		t.Logf("input: %s against a silent database; output: err=%v took=%s", c.name, err, took)
		if err == nil || took > 2*time.Second {
			t.Fatalf("%s must fail within the guard's deadline, got err=%v after %s", c.name, err, took)
		}
	}
	if StoreAvailable(m) {
		t.Fatalf("after 3 timeouts the store must report unavailable: %+v", m.GuardStatus())
	}
	for _, c := range calls {
		start := time.Now()
		err := c.run()
		took := time.Since(start)
		t.Logf("input: %s with the circuit open; output: err=%v took=%s", c.name, err, took)
		if err == nil || took > 50*time.Millisecond {
			t.Fatalf("%s with an open circuit must be refused at once, got err=%v after %s", c.name, err, took)
		}
	}
	if st := m.GuardStatus(); st.Rejected < uint64(len(calls)) {
		t.Fatalf("refused calls must be counted, got %+v", st)
	}
}

// silentListener accepts connections and never says a word: what a database
// behind a stalled tunnel looks like. It returns the port.
func silentListener(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})
	return ln.Addr().(*net.TCPAddr).Port
}
