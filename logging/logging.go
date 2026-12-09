package logging

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type Level int32

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

var currentLevel int32 = int32(LevelInfo)
var atomicLevel = zap.NewAtomicLevelAt(zapcore.InfoLevel)
var sugarPtr atomic.Pointer[zap.SugaredLogger]
var tableSugarPtr atomic.Pointer[zap.SugaredLogger]
var outputMu sync.Mutex
var logWriter ReopenWriter

func init() {
	rebuildLoggers()
}

func ParseLevel(value string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return LevelDebug, nil
	case "info":
		return LevelInfo, nil
	case "warn", "warning":
		return LevelWarn, nil
	case "error":
		return LevelError, nil
	default:
		return LevelInfo, fmt.Errorf("unknown log level %q", value)
	}
}

func SetLevel(level Level) {
	atomic.StoreInt32(&currentLevel, int32(level))
	atomicLevel.SetLevel(toZapLevel(level))
}

func SetLevelFromString(value string) error {
	level, err := ParseLevel(value)
	if err != nil {
		return err
	}
	SetLevel(level)
	return nil
}

// SetOutputFile sends the log to path with no size limit, as well as stdout. An empty
// path logs to stdout only.
func SetOutputFile(path string) error {
	return SetOutput(path, RotateOptions{MaxSizeMB: -1})
}

// SetOutput sends the log to path, bounded as opts says, as well as stdout. An empty
// path logs to stdout only. The previous file is closed.
func SetOutput(path string, opts RotateOptions) error {
	outputMu.Lock()
	defer outputMu.Unlock()

	var next ReopenWriter
	if strings.TrimSpace(path) != "" {
		w, err := NewSizeLimitedWriter(path, opts)
		if err != nil {
			return err
		}
		// Verify the path can be opened now without writing/truncating existing logs.
		if p, ok := w.(interface{ probeOpen() error }); ok {
			if err := p.probeOpen(); err != nil {
				return err
			}
		} else if _, err := w.Write(nil); err != nil {
			return err
		}
		next = w
	}
	old := logWriter
	logWriter = next
	// Publish the new loggers BEFORE closing old, so concurrent log calls never
	// hit old after Close() and reopen a leaked file descriptor.
	rebuildLoggers()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Reopen closes the log file; the next line opens its path again. After an external
// logrotate moved the file away, logging continues in a new file at the same path.
func Reopen() error {
	outputMu.Lock()
	defer outputMu.Unlock()
	if logWriter == nil {
		return nil
	}
	return logWriter.Reopen()
}

func enabled(level Level) bool {
	return Level(atomic.LoadInt32(&currentLevel)) <= level
}

// DebugEnabled reports whether debug lines are written. A caller checks it before
// building an argument that costs something: Debugf drops a line only after its
// arguments were evaluated, and a per-packet log line built for nothing was a quarter
// of what a login allocated (docs/memory-footprint.local.md §2.5).
func DebugEnabled() bool {
	return enabled(LevelDebug)
}

func Debugf(format string, args ...any) {
	if enabled(LevelDebug) {
		sugarPtr.Load().Debugf(format, args...)
	}
}

func DebugTablef(format string, args ...any) {
	if enabled(LevelDebug) {
		tableSugarPtr.Load().Debugf(format, args...)
	}
}

func Infof(format string, args ...any) {
	if enabled(LevelInfo) {
		sugarPtr.Load().Infof(format, args...)
	}
}

func Warnf(format string, args ...any) {
	if enabled(LevelWarn) {
		sugarPtr.Load().Warnf(format, args...)
		recent.add(LevelWarn, format, args)
	}
}

func Errorf(format string, args ...any) {
	if enabled(LevelError) {
		sugarPtr.Load().Errorf(format, args...)
		recent.add(LevelError, format, args)
	}
}

func Fatalf(format string, args ...any) {
	sugarPtr.Load().Fatalf(format, args...)
}

func newLogger() *zap.Logger {
	return newLoggerWithSyncer(currentSyncer())
}

func newLoggerWithSyncer(ws zapcore.WriteSyncer) *zap.Logger {
	encoderCfg := zapcore.EncoderConfig{
		TimeKey:        "time",
		LevelKey:       "level",
		MessageKey:     "msg",
		EncodeTime:     zapcore.ISO8601TimeEncoder,
		EncodeLevel:    zapcore.CapitalLevelEncoder,
		EncodeDuration: zapcore.StringDurationEncoder,
	}
	core := zapcore.NewCore(zapcore.NewConsoleEncoder(encoderCfg), ws, atomicLevel)
	return zap.New(core)
}

func newTableLogger() *zap.Logger {
	return newTableLoggerWithSyncer(currentSyncer())
}

func newTableLoggerWithSyncer(ws zapcore.WriteSyncer) *zap.Logger {
	encoderCfg := zapcore.EncoderConfig{
		MessageKey: "msg",
	}
	core := zapcore.NewCore(zapcore.NewConsoleEncoder(encoderCfg), ws, atomicLevel)
	return zap.New(core)
}

func currentSyncer() zapcore.WriteSyncer {
	stdout := zapcore.AddSync(os.Stdout)
	if logWriter == nil {
		return stdout
	}
	return zapcore.NewMultiWriteSyncer(stdout, zapcore.AddSync(logWriter))
}

func rebuildLoggers() {
	ws := currentSyncer()
	sugarPtr.Store(newLoggerWithSyncer(ws).Sugar())
	tableSugarPtr.Store(newTableLoggerWithSyncer(ws).Sugar())
}

func toZapLevel(level Level) zapcore.Level {
	switch level {
	case LevelDebug:
		return zapcore.DebugLevel
	case LevelWarn:
		return zapcore.WarnLevel
	case LevelError:
		return zapcore.ErrorLevel
	default:
		return zapcore.InfoLevel
	}
}
