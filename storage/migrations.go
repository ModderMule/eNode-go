package storage

import "context"

// DeferredMigrator is an engine that left the schema migrations it found pending
// because Config.DeferMigrations was set: a process taking over by handover must
// not reshape tables its predecessor still serves from, nor spend its boot on an
// index build that can outlast the predecessor's patience (handoff Ready). The
// successor calls RunDeferredMigrations once the takeover has committed.
type DeferredMigrator interface {
	// RunDeferredMigrations applies what Init deferred, and nothing when nothing
	// was. It blocks for as long as the migrations take (an index build on a large
	// table: minutes to hours), so callers run it on a goroutine of its own; ctx
	// cancels it on shutdown, and the next start runs what was left.
	RunDeferredMigrations(ctx context.Context)
}

// RunDeferredMigrations runs engine's deferred migrations if it has any.
func RunDeferredMigrations(ctx context.Context, engine Engine) {
	if d, ok := engine.(DeferredMigrator); ok {
		d.RunDeferredMigrations(ctx)
	}
}
