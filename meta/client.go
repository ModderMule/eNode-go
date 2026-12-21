package meta

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"

	"enode/internal/netbind"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/ModderMule/enodemeta/gen/enode/meta/v1/metav1connect"
)

// NewClient returns a MetaIngest client for a catalogue daemon at baseURL, e.g.
// http://127.0.0.1:9701. A non-empty token is sent as `Authorization: Bearer <token>`
// on every call, which is how the daemons' ingest.auth_token is checked.
//
// It speaks the Connect protocol, which the daemons serve alongside gRPC and
// gRPC-Web from one handler, over HTTP/1.1 or HTTP/2 — no h2c or trailers needed.
// The HTTP client has no timeout: it would cut the Subscribe stream, which is meant
// to stay open for weeks. Unary calls are bounded by their context instead.
//
// maxMetafileBytes is metaApi.maxMetafileBytes: a message may carry a metafile of
// that size plus its framing, and never less than the 16 MiB default, which also
// bounds Search replies and Subscribe batches.
func NewClient(baseURL, token string, maxMetafileBytes int) metav1connect.MetaIngestClient {
	httpTransport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         netbind.DialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}),
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	httpClient := &http.Client{
		Transport: httpTransport,
		// Never follow redirects on RPC calls: prevents Bearer token leakage.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	transport := connecthttp.NewTransport(
		httpClient,
		strings.TrimRight(baseURL, "/"),
		connecthttp.WithSendGzip(),
		connecthttp.WithCompressMinBytes(1024),
		connecthttp.WithReadMaxBytes(clientReadMaxBytes(maxMetafileBytes)),
	)
	var interceptors []connect.ClientInterceptor
	if token = strings.TrimSpace(token); token != "" {
		interceptors = append(interceptors, bearerToken(token))
	}
	return metav1connect.NewMetaIngestClient(connect.NewClient(transport, interceptors...))
}

// bearerToken sets the daemon's auth header on each call. The client attaches a
// fresh CallInfo before the interceptor chain runs, so the header always has a home.
func bearerToken(token string) connect.ClientInterceptor {
	value := "Bearer " + token
	return func(next connect.ClientFunc) connect.ClientFunc {
		return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
			if info, ok := connect.CallInfoForClientContext(ctx); ok {
				info.RequestHeader().Set("Authorization", value)
			}
			return next(ctx, spec)
		}
	}
}

// defaultClientReadMaxBytes is the read cap when maxMetafileBytes is smaller or
// unset: the 16 MiB metaApi.maxMetafileBytes default.
const defaultClientReadMaxBytes = 16 << 20

// clientReadFraming is room for the protobuf fields and envelope around a
// metafile, as metaapi's server allows on its send side.
const clientReadFraming = 64 << 10

// clientReadMaxBytes is the largest message the client accepts: a metafile of
// maxMetafileBytes (at least the default) with its framing.
func clientReadMaxBytes(maxMetafileBytes int) int {
	return max(maxMetafileBytes, defaultClientReadMaxBytes) + clientReadFraming
}
