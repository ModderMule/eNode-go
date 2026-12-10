// Package metaapi serves the client-facing Meta API of enode.meta.v1 — MetaApi and
// AccountApi — to eMuleQt: the .torrent or .nzb behind a meta search row, and,
// when the operator enables accounts, login status, login and the registration
// link. See docs/meta-api.md.
//
// It runs on up to two listeners: gRPC (and gRPC-Web), on whenever the API is; and
// an optional plain-HTTP one serving the Connect protocol, a raw metafile route and
// the account website.
package metaapi

import (
	"container/list"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"enode/accounts"
	"enode/internal/ratelimit"
	"enode/locales"
	"enode/logging"
	"enode/storage"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectproto"
	metav1 "github.com/ModderMule/enodemeta/gen/enode/meta/v1"
	"github.com/ModderMule/enodemeta/gen/enode/meta/v1/metav1connect"
)

// ContractVersion is the enode.meta.v1 major version served.
const ContractVersion = 1

// basicCacheTTL is how long a verified Basic credential is remembered. A client
// sending Basic on every call would otherwise pay a memory-hard hash per download.
const (
	basicCacheTTL  = 5 * time.Minute
	basicCacheMax  = 4096
	bearerCacheTTL = 20 * time.Second
	bearerCacheMax = 4096
)

// Service implements metav1connect.MetaApiHandler and AccountApiHandler.
type Service struct {
	fetcher *Fetcher
	// accounts is nil when the API is public.
	accounts *accounts.Service
	// httpURL is the optional HTTP endpoint's base URL, for GetCaps.
	httpURL           string
	maxMetafileBytes  int
	trustForwardedFor bool

	// requests caps every request, per address and per account, on top of the
	// per-call limits below.
	requests limits
	// metafileLimits cap GetMetaFile; search has its own.
	metafileLimits limits
	loginLimit     *ratelimit.Limiter
	// search is nil when MetaApi.Search is not served.
	search *catalogSearch

	authMu       sync.Mutex
	basicCache   map[[32]byte]*list.Element
	basicLRU     *list.List
	basicByAcct  map[uint64]map[[32]byte]struct{}
	bearerCache  map[[32]byte]*list.Element
	bearerLRU    *list.List
	bearerByAcct map[uint64]map[[32]byte]struct{}

	stats ServiceStats
}

// ServiceStats are the API's own counters, for the dashboard.
type ServiceStats struct {
	RateLimited  atomic.Int64
	AuthFailures atomic.Int64
	Logins       atomic.Int64
	Searches     atomic.Int64
}

type basicEntry struct {
	key         [32]byte
	accountID   uint64
	acct        storage.Account
	acctExpires time.Time
	expires     time.Time
}

type bearerEntry struct {
	key          [32]byte
	acct         storage.Account
	sessExpires  time.Time
	cacheExpires time.Time
}

// ServiceConfig configures a Service.
type ServiceConfig struct {
	HTTPURL             string
	MaxMetafileBytes    int
	PerIPPerMinute      int
	PerAccountPerMinute int
	// RequestsPerMinute caps every request per client address and per account,
	// whatever it asks for. 0 disables it.
	RequestsPerMinute int
	TrustForwardedFor bool
	// Search serves MetaApi.Search; nil answers it unimplemented.
	Search *SearchConfig
}

var (
	_ metav1connect.MetaApiHandler    = (*Service)(nil)
	_ metav1connect.AccountApiHandler = (*Service)(nil)
)

// NewService returns the API over fetcher; accts may be nil for a public API.
func NewService(cfg ServiceConfig, fetcher *Fetcher, accts *accounts.Service) *Service {
	s := &Service{
		fetcher:           fetcher,
		accounts:          accts,
		httpURL:           cfg.HTTPURL,
		maxMetafileBytes:  cfg.MaxMetafileBytes,
		trustForwardedFor: cfg.TrustForwardedFor,
		requests:          limits{ip: ratelimit.New(cfg.RequestsPerMinute), account: ratelimit.New(cfg.RequestsPerMinute)},
		metafileLimits:    limits{ip: ratelimit.New(cfg.PerIPPerMinute), account: ratelimit.New(cfg.PerAccountPerMinute)},
		loginLimit:        ratelimit.New(20),
		basicCache:        make(map[[32]byte]*list.Element),
		basicLRU:          list.New(),
		basicByAcct:       make(map[uint64]map[[32]byte]struct{}),
		bearerCache:       make(map[[32]byte]*list.Element),
		bearerLRU:         list.New(),
		bearerByAcct:      make(map[uint64]map[[32]byte]struct{}),
	}
	if accts != nil {
		accts.OnInvalidate(s.invalidateAuthCache)
	}
	if cfg.Search != nil && cfg.Search.Catalog != nil {
		s.search = &catalogSearch{
			cfg: *cfg.Search,
			limits: limits{
				ip:      ratelimit.New(cfg.Search.PerIPPerMinute),
				account: ratelimit.New(cfg.Search.PerAccountPerMinute),
			},
		}
	}
	return s
}

// Stats returns the counters.
func (s *Service) Stats() *ServiceStats { return &s.stats }

// AdmitIP takes one request from ip's share of the global limit. A refusal is a
// resource_exhausted connect error carrying rate_limited. Every RPC calls it; the
// HTTP listener calls it for its other routes.
func (s *Service) AdmitIP(ip string) error {
	if s.requests.ip.Allow(ip) {
		return nil
	}
	return s.rateLimited()
}

// AuthMode is the server's mode.
func (s *Service) AuthMode() metav1.AuthMode {
	if s.accounts == nil {
		return metav1.AuthMode_AUTH_MODE_PUBLIC
	}
	return metav1.AuthMode_AUTH_MODE_ACCOUNT_REQUIRED
}

// GetCaps describes the server. Never authenticated.
func (s *Service) GetCaps(ctx context.Context, _ *metav1.GetCapsRequest) (*metav1.Caps, error) {
	if err := s.admitCall(ctx); err != nil {
		return nil, err
	}
	return s.Caps(), nil
}

// Caps builds the server capability descriptor without applying RPC rate limits
// (for HTTP routes already gated by Server.limitRequests).
func (s *Service) Caps() *metav1.Caps {
	caps := &metav1.Caps{
		ContractVersion:  ContractVersion,
		Kinds:            s.fetcher.Kinds(),
		AuthMode:         s.AuthMode(),
		MaxMetafileBytes: uint32(s.maxMetafileBytes),
		HttpUrl:          s.httpURL,
		Networks:         s.SearchNetworks(),
	}
	caps.SearchAvailable = len(caps.Networks) > 0
	caps.SearchRequiresAccount = caps.SearchAvailable && s.accounts != nil && s.search.cfg.RequireAccount
	if s.accounts != nil {
		caps.RegistrationUrl = s.accounts.RegistrationURL()
		caps.AccountUrl = s.accounts.AccountURL()
	}
	return caps
}

// GetMetaFile returns the metafile behind a row, once the caller is allowed to.
func (s *Service) GetMetaFile(ctx context.Context, req *metav1.GetMetaFileRequest) (*metav1.MetaFile, error) {
	auth, ip := callAuth(ctx, s.trustForwardedFor)
	if err := s.AdmitIP(ip); err != nil {
		return nil, err
	}
	acct, err := s.Authorize(ctx, auth, ip)
	if err != nil {
		return nil, err
	}
	mf, err := s.fetcher.Get(ctx, req.GetMetaHash(), req.GetCatalogId(), fetchClient(acct, ip))
	if err != nil {
		return nil, s.toConnectError(err)
	}
	return mf, nil
}

// GetAuthStatus reports the caller's login state. It never fails for a missing or
// bad credential; it reports it.
func (s *Service) GetAuthStatus(ctx context.Context, _ *metav1.GetAuthStatusRequest) (*metav1.AuthStatus, error) {
	if err := s.admitCall(ctx); err != nil {
		return nil, err
	}
	if s.accounts == nil {
		return &metav1.AuthStatus{AuthMode: metav1.AuthMode_AUTH_MODE_PUBLIC}, nil
	}
	auth, ip := callAuth(ctx, s.trustForwardedFor)
	out := &metav1.AuthStatus{
		AuthMode:        metav1.AuthMode_AUTH_MODE_ACCOUNT_REQUIRED,
		RegistrationUrl: s.accounts.RegistrationURL(),
		AccountUrl:      s.accounts.AccountURL(),
		MsgCode:         accounts.CodeAuthRequired,
	}
	if auth == "" {
		return out, nil
	}
	acct, err := s.resolve(ctx, auth, ip)
	if err != nil {
		out.MsgCode = accounts.AsError(err).MsgCode
		if accounts.AsError(err).Kind == accounts.KindUnavailable {
			return nil, s.toConnectError(err)
		}
		return out, nil
	}
	status, err := s.accounts.Evaluate(ctx, &acct)
	if err != nil {
		return nil, s.toConnectError(err)
	}
	s.fillStatus(ctx, out, acct, status)
	return out, nil
}

// Login exchanges a username and password for a bearer token.
func (s *Service) Login(ctx context.Context, req *metav1.LoginRequest) (*metav1.LoginResponse, error) {
	if err := s.admitCall(ctx); err != nil {
		return nil, err
	}
	if s.accounts == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, "this server's Meta API is public: no login is needed")
	}
	_, ip := callAuth(ctx, s.trustForwardedFor)
	if !s.loginLimit.Allow(ip) {
		s.stats.RateLimited.Add(1)
		return nil, s.toConnectError(accounts.NewError(accounts.KindRateLimited, accounts.CodeRateLimited))
	}
	token, sess, acct, err := s.accounts.Login(ctx, req.GetUsername(), req.GetPassword(), req.GetClient())
	if err != nil {
		if accounts.AsError(err).Kind == accounts.KindUnauthenticated {
			s.stats.AuthFailures.Add(1)
		}
		return nil, s.toConnectError(err)
	}
	s.stats.Logins.Add(1)
	status, err := s.accounts.Evaluate(ctx, &acct)
	if err != nil {
		return nil, s.toConnectError(err)
	}
	out := &metav1.AuthStatus{
		AuthMode:        metav1.AuthMode_AUTH_MODE_ACCOUNT_REQUIRED,
		RegistrationUrl: s.accounts.RegistrationURL(),
		AccountUrl:      s.accounts.AccountURL(),
	}
	s.fillStatus(ctx, out, acct, status)
	logging.Infof("meta api: %q logged in from %s (%s)", acct.Username, ip, req.GetClient())
	return &metav1.LoginResponse{Token: token, TokenExpiresAtUnix: sess.ExpiresAt.Unix(), Status: out}, nil
}

// Logout revokes the bearer token of the call.
func (s *Service) Logout(ctx context.Context, _ *metav1.LogoutRequest) (*metav1.LogoutResponse, error) {
	if err := s.admitCall(ctx); err != nil {
		return nil, err
	}
	if s.accounts == nil {
		return &metav1.LogoutResponse{}, nil
	}
	auth, _ := callAuth(ctx, s.trustForwardedFor)
	if token, ok := bearer(auth); ok {
		if err := s.accounts.Logout(ctx, token); err != nil {
			return nil, s.toConnectError(err)
		}
	}
	return &metav1.LogoutResponse{}, nil
}

// Authorize applies the metafile rate limits and, when accounts are on, requires an
// active account. auth is the Authorization header, ip the client address. It
// returns the account (zero when public) or a connect error carrying ErrorInfo.
func (s *Service) Authorize(ctx context.Context, auth, ip string) (storage.Account, error) {
	return s.authorize(ctx, auth, ip, s.metafileLimits, s.accounts != nil)
}

// resolve turns an Authorization header into an account and takes one request
// from that account's share of the global limit, so one account spread over many
// addresses is still capped.
func (s *Service) resolve(ctx context.Context, auth, ip string) (storage.Account, error) {
	acct, err := s.resolveCredential(ctx, auth, ip)
	if err != nil {
		return acct, err
	}
	if !s.requests.account.Allow("a:" + acct.Username) {
		s.stats.RateLimited.Add(1)
		return storage.Account{}, accounts.NewError(accounts.KindRateLimited, accounts.CodeRateLimited)
	}
	return acct, nil
}

// resolveCredential turns an Authorization header into an account: a bearer
// session token, or Basic username and password.
func (s *Service) resolveCredential(ctx context.Context, auth, ip string) (storage.Account, error) {
	now := s.accounts.Now()
	if token, ok := bearer(auth); ok {
		if token == "" {
			s.stats.AuthFailures.Add(1)
			return storage.Account{}, accounts.NewError(accounts.KindUnauthenticated, accounts.CodeAuthRequired)
		}
		var tk [32]byte
		copy(tk[:], accounts.TokenHash(token))
		if acct, hit := s.bearerCacheGet(tk, now); hit {
			return acct, nil
		}
		acct, sess, err := s.accounts.Authenticate(ctx, token)
		if err != nil {
			if accounts.AsError(err).Kind == accounts.KindUnauthenticated {
				s.stats.AuthFailures.Add(1)
			}
			return storage.Account{}, err
		}
		s.bearerCachePut(tk, acct, sess.ExpiresAt, s.accounts.Now())
		return acct, nil
	}
	user, pass, ok := basic(auth)
	if !ok {
		return storage.Account{}, accounts.NewError(accounts.KindUnauthenticated, accounts.CodeAuthRequired)
	}
	var bk [32]byte
	copy(bk[:], accounts.TokenHash(accounts.NormalizeUsername(user)+"\x00"+pass))
	if acct, acctID, acctFresh, hit := s.basicCacheGet(bk, now); hit {
		if acctFresh {
			return acct, nil
		}
		fresh, err := s.accounts.Store().AccountByID(ctx, acctID)
		if err != nil {
			if errors.Is(err, storage.ErrAccountNotFound) {
				s.basicCacheEvictKey(bk)
				s.stats.AuthFailures.Add(1)
				return storage.Account{}, accounts.NewError(accounts.KindUnauthenticated, accounts.CodeInvalidCredentials)
			}
			return storage.Account{}, accounts.WrapError(accounts.KindUnavailable, accounts.CodeServerError, err)
		}
		s.basicCacheRefreshAccount(bk, fresh, s.accounts.Now())
		return fresh, nil
	}
	if !s.loginLimit.Allow(ip) {
		s.stats.RateLimited.Add(1)
		return storage.Account{}, accounts.NewError(accounts.KindRateLimited, accounts.CodeRateLimited)
	}
	acct, err := s.accounts.CheckPassword(ctx, user, pass)
	if err != nil {
		if accounts.AsError(err).Kind == accounts.KindUnauthenticated {
			s.stats.AuthFailures.Add(1)
		}
		return storage.Account{}, err
	}
	s.basicCachePut(bk, acct, s.accounts.Now())
	return acct, nil
}

// forbidden is the permission_denied error for a valid login whose account is not
// active, listing what is left to do.
func (s *Service) forbidden(ctx context.Context, status accounts.Status) error {
	info := s.errorInfo(status.MsgCode)
	info.PendingSteps = s.pendingSteps(ctx, status)
	e := connect.NewError(connect.CodePermissionDenied, locales.T(locales.Default, status.MsgCode))
	if d, err := connectproto.NewErrorDetail(info); err == nil {
		e = e.WithDetail(d)
	}
	return e
}

// toConnectError maps an accounts or fetch error onto a connect error with an
// ErrorInfo detail.
func (s *Service) toConnectError(err error) error {
	// Only an error that is already ours passes through as is. errors.As would also
	// find a daemon's connect error wrapped inside a FetchError, and hand its message
	// to the client instead of the MsgCode.
	if ce, ok := err.(*connect.Error); ok {
		return ce
	}
	var fe *FetchError
	if errors.As(err, &fe) {
		e := connect.NewError(fe.Code, locales.T(locales.Default, fe.MsgCode))
		if d, derr := connectproto.NewErrorDetail(&metav1.ErrorInfo{MsgCode: fe.MsgCode}); derr == nil {
			e = e.WithDetail(d)
		}
		return e
	}
	ae := accounts.AsError(err)
	code := connect.CodeUnavailable
	switch ae.Kind {
	case accounts.KindInvalid:
		code = connect.CodeInvalidArgument
	case accounts.KindUnauthenticated:
		code = connect.CodeUnauthenticated
	case accounts.KindForbidden:
		code = connect.CodePermissionDenied
	case accounts.KindConflict:
		code = connect.CodeAlreadyExists
	case accounts.KindRateLimited:
		code = connect.CodeResourceExhausted
	default:
		logging.Errorf("meta api: %v (cause: %v)", err, errors.Unwrap(ae))
	}
	e := connect.NewError(code, ae.Error())
	if d, derr := connectproto.NewErrorDetail(s.errorInfo(ae.MsgCode)); derr == nil {
		e = e.WithDetail(d)
	}
	return e
}

func (s *Service) errorInfo(code string) *metav1.ErrorInfo {
	info := &metav1.ErrorInfo{MsgCode: code}
	if s.accounts != nil {
		info.RegistrationUrl = s.accounts.RegistrationURL()
		info.AccountUrl = s.accounts.AccountURL()
	}
	return info
}

// callAuth reads the Authorization header and the client address of a connect call.
func callAuth(ctx context.Context, trustForwardedFor bool) (auth, ip string) {
	info, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return "", ""
	}
	auth = info.RequestHeader().Get("Authorization")
	ip = ratelimit.ResolveClientIP(info.PeerAddr, info.RequestHeader().Values("X-Forwarded-For"), trustForwardedFor, nil)
	return auth, ip
}

func (s *Service) fillStatus(ctx context.Context, out *metav1.AuthStatus, acct storage.Account, status accounts.Status) {
	out.LoggedIn = true
	out.Username = acct.Username
	out.State = metav1.AccountState(status.State)
	if !status.AccessUntil.IsZero() {
		out.ExpiresAtUnix = status.AccessUntil.Unix()
	}
	out.MsgCode = status.MsgCode
	out.PendingSteps = s.pendingSteps(ctx, status)
}

// pendingSteps lists the open steps, titled in the caller's Accept-Language.
func (s *Service) pendingSteps(ctx context.Context, status accounts.Status) []*metav1.PendingStep {
	lang := locales.Default
	if info, ok := connect.CallInfoForServerContext(ctx); ok {
		lang = locales.Negotiate(info.RequestHeader().Get("Accept-Language"))
	}
	out := make([]*metav1.PendingStep, 0, len(status.Pending))
	for _, p := range status.Pending {
		out = append(out, &metav1.PendingStep{
			Id: p.ID, Kind: metav1.StepKind(p.Kind), Title: s.accounts.StepTitle(p.ID, lang), Url: p.URL, MsgCode: p.MsgCode,
		})
	}
	return out
}

func bearer(auth string) (string, bool) {
	const prefix = "Bearer "
	if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
		return strings.TrimSpace(auth[len(prefix):]), true
	}
	return "", false
}

func basic(auth string) (user, pass string, ok bool) {
	const prefix = "Basic "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(raw), ":")
	return user, pass, ok
}

// authorize applies lim and, when required, demands an active account.
func (s *Service) authorize(ctx context.Context, auth, ip string, lim limits, required bool) (storage.Account, error) {
	if !lim.ip.Allow(ip) {
		s.stats.RateLimited.Add(1)
		return storage.Account{}, s.toConnectError(accounts.NewError(accounts.KindRateLimited, accounts.CodeRateLimited))
	}
	if !required {
		return storage.Account{}, nil
	}
	if auth == "" {
		return storage.Account{}, s.toConnectError(accounts.NewError(accounts.KindUnauthenticated, accounts.CodeAuthRequired))
	}
	acct, err := s.resolve(ctx, auth, ip)
	if err != nil {
		return storage.Account{}, s.toConnectError(err)
	}
	status, err := s.accounts.Authorize(ctx, &acct)
	if err != nil {
		return storage.Account{}, s.toConnectError(err)
	}
	if !status.Active() {
		return storage.Account{}, s.forbidden(ctx, status)
	}
	if !lim.account.Allow("a:" + acct.Username) {
		s.stats.RateLimited.Add(1)
		return storage.Account{}, s.toConnectError(accounts.NewError(accounts.KindRateLimited, accounts.CodeRateLimited))
	}
	return acct, nil
}

// admitCall is AdmitIP for the address of an RPC.
func (s *Service) admitCall(ctx context.Context) error {
	_, ip := callAuth(ctx, s.trustForwardedFor)
	return s.AdmitIP(ip)
}

// rateLimited counts a refusal and returns it as a connect error.
func (s *Service) rateLimited() error {
	s.stats.RateLimited.Add(1)
	return s.toConnectError(accounts.NewError(accounts.KindRateLimited, accounts.CodeRateLimited))
}

// fetchClient names a metafile's requester for the per-network fetch counters: the
// account when the call carried one, else the address.
func fetchClient(acct storage.Account, ip string) string {
	if acct.ID != 0 {
		return "a:" + strconv.FormatUint(acct.ID, 10)
	}
	if ip == "" {
		return ""
	}
	return "ip:" + ip
}

func (s *Service) bearerCacheGet(key [32]byte, now time.Time) (storage.Account, bool) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	el, ok := s.bearerCache[key]
	if !ok {
		return storage.Account{}, false
	}
	ent := el.Value.(*bearerEntry)
	if !now.Before(ent.cacheExpires) || !now.Before(ent.sessExpires) {
		s.removeBearerElemLocked(el)
		return storage.Account{}, false
	}
	s.bearerLRU.MoveToFront(el)
	return ent.acct, true
}

func (s *Service) bearerCachePut(key [32]byte, acct storage.Account, sessExpires, now time.Time) {
	cacheExp := now.Add(bearerCacheTTL)
	if sessExpires.Before(cacheExp) {
		cacheExp = sessExpires
	}
	if !now.Before(cacheExp) {
		return
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if el, ok := s.bearerCache[key]; ok {
		s.removeBearerElemLocked(el)
	}
	if s.bearerLRU.Len() >= bearerCacheMax {
		if back := s.bearerLRU.Back(); back != nil {
			s.removeBearerElemLocked(back)
		}
	}
	ent := &bearerEntry{key: key, acct: acct, sessExpires: sessExpires, cacheExpires: cacheExp}
	s.bearerCache[key] = s.bearerLRU.PushFront(ent)
	set := s.bearerByAcct[acct.ID]
	if set == nil {
		set = make(map[[32]byte]struct{}, 1)
		s.bearerByAcct[acct.ID] = set
	}
	set[key] = struct{}{}
}

func (s *Service) removeBearerElemLocked(el *list.Element) {
	ent := el.Value.(*bearerEntry)
	s.bearerLRU.Remove(el)
	delete(s.bearerCache, ent.key)
	if set := s.bearerByAcct[ent.acct.ID]; set != nil {
		delete(set, ent.key)
		if len(set) == 0 {
			delete(s.bearerByAcct, ent.acct.ID)
		}
	}
}

func (s *Service) basicCacheGet(key [32]byte, now time.Time) (storage.Account, uint64, bool, bool) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	el, ok := s.basicCache[key]
	if !ok {
		return storage.Account{}, 0, false, false
	}
	ent := el.Value.(*basicEntry)
	if !now.Before(ent.expires) {
		s.removeBasicElemLocked(el)
		return storage.Account{}, 0, false, false
	}
	s.basicLRU.MoveToFront(el)
	if now.Before(ent.acctExpires) {
		return ent.acct, ent.accountID, true, true
	}
	return storage.Account{}, ent.accountID, false, true
}

func (s *Service) basicCachePut(key [32]byte, acct storage.Account, now time.Time) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if el, ok := s.basicCache[key]; ok {
		s.removeBasicElemLocked(el)
	}
	if s.basicLRU.Len() >= basicCacheMax {
		if back := s.basicLRU.Back(); back != nil {
			s.removeBasicElemLocked(back)
		}
	}
	ent := &basicEntry{
		key:         key,
		accountID:   acct.ID,
		acct:        acct,
		acctExpires: now.Add(bearerCacheTTL),
		expires:     now.Add(basicCacheTTL),
	}
	s.basicCache[key] = s.basicLRU.PushFront(ent)
	set := s.basicByAcct[acct.ID]
	if set == nil {
		set = make(map[[32]byte]struct{}, 1)
		s.basicByAcct[acct.ID] = set
	}
	set[key] = struct{}{}
}

func (s *Service) basicCacheRefreshAccount(key [32]byte, acct storage.Account, now time.Time) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if el, ok := s.basicCache[key]; ok {
		ent := el.Value.(*basicEntry)
		ent.acct = acct
		ent.acctExpires = now.Add(bearerCacheTTL)
		s.basicLRU.MoveToFront(el)
	}
}

func (s *Service) basicCacheEvictKey(key [32]byte) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if el, ok := s.basicCache[key]; ok {
		s.removeBasicElemLocked(el)
	}
}

func (s *Service) removeBasicElemLocked(el *list.Element) {
	ent := el.Value.(*basicEntry)
	s.basicLRU.Remove(el)
	delete(s.basicCache, ent.key)
	if set := s.basicByAcct[ent.accountID]; set != nil {
		delete(set, ent.key)
		if len(set) == 0 {
			delete(s.basicByAcct, ent.accountID)
		}
	}
}

func (s *Service) invalidateAuthCache(accountID uint64, tokenHash []byte) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if len(tokenHash) == 32 {
		var tk [32]byte
		copy(tk[:], tokenHash)
		if el, ok := s.bearerCache[tk]; ok {
			s.removeBearerElemLocked(el)
		}
	}
	if accountID != 0 {
		if set := s.bearerByAcct[accountID]; set != nil {
			keys := make([][32]byte, 0, len(set))
			for k := range set {
				keys = append(keys, k)
			}
			for _, k := range keys {
				if el, ok := s.bearerCache[k]; ok {
					s.removeBearerElemLocked(el)
				}
			}
		}
		if set := s.basicByAcct[accountID]; set != nil {
			for k := range set {
				if el, ok := s.basicCache[k]; ok {
					el.Value.(*basicEntry).acctExpires = time.Time{}
				}
			}
		}
	}
}
