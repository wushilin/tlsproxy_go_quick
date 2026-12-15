package main

// Rules with service_rule keys (see serve_config.go) serve HTTP themselves:
// the TLS connection the proxy terminates goes straight to a net/http
// server in this process, with no target and no extra hop. The client's
// address is the connection's own (or what a trusted PROXY header in front
// of the listener said), so X-Forwarded-For needs no second PROXY header.
//
// Each request is routed again with the configuration running at that
// moment: a reload applies to the next request even on an open connection.
// A request whose Host belongs to another rule (a browser reusing an HTTP/2
// connection for a second name its certificate covers) is answered 421, so
// the client opens a connection of its own for it.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxServeHeader caps a request's line and headers.
const maxServeHeader = 64 << 10

// webServer is a net/http server fed with connections the proxy has
// terminated: one per listener with serving rules, per configuration.
type webServer struct {
	srv   *http.Server
	conns chan net.Conn
	done  chan struct{}
	start sync.Once
	stop  sync.Once
}

func (w *webServer) Accept() (net.Conn, error) {
	select {
	case c := <-w.conns:
		return c, nil
	case <-w.done:
		return nil, net.ErrClosed
	}
}

// Close stops taking connections; those it has keep being served.
func (w *webServer) Close() error {
	w.stop.Do(func() { close(w.done) })
	return nil
}

func (w *webServer) Addr() net.Addr { return &net.TCPAddr{} }

// push hands a connection over, false once the server is closed.
func (w *webServer) push(s *Server, c net.Conn) bool {
	w.start.Do(func() {
		s.stats.GoroutinesStarted.Add(1)
		go func() {
			defer s.stats.GoroutinesFinished.Add(1)
			w.srv.Serve(w)
		}()
	})
	select {
	case w.conns <- c:
		return true
	case <-w.done:
		return false
	}
}

// serveState is what one configuration serves with: per listener its web
// server, per static route its folder, per proxy route its reverse proxy.
type serveState struct {
	web        map[string]*webServer
	dirs       map[*ServiceRoute]*staticDir
	proxies    map[*ServiceRoute]*httputil.ReverseProxy
	transports []*http.Transport
}

// newServeState opens what cfg's serving rules need. A base_dir that cannot
// be opened is logged; its route answers 503 until it can (see staticDir).
func (s *Server) newServeState(cfg *Config) *serveState {
	st := &serveState{web: map[string]*webServer{}, dirs: map[*ServiceRoute]*staticDir{},
		proxies: map[*ServiceRoute]*httputil.ReverseProxy{}}
	transports := map[bool]*http.Transport{} // by tls_verify
	transport := func(verify bool) *http.Transport {
		if t := transports[verify]; t != nil {
			return t
		}
		t := &http.Transport{
			Proxy: nil, // never an HTTP_PROXY from the environment
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				p, _ := strconv.Atoi(port)
				return s.dialer.Dial(host, p, cfg.ConnectTimeout)
			},
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: !verify, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     90 * time.Second,
		}
		transports[verify] = t
		st.transports = append(st.transports, t)
		return t
	}
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if !r.Serves() {
			continue
		}
		if st.web[r.Listener] == nil {
			lc := cfg.ForListener(cfg.Listener(r.Listener))
			st.web[r.Listener] = &webServer{conns: make(chan net.Conn), done: make(chan struct{}), srv: &http.Server{
				Handler:           webHandler{s},
				ReadHeaderTimeout: lc.HandshakeTimeout,
				IdleTimeout:       lc.IdleTimeout,
				MaxHeaderBytes:    maxServeHeader,
				ConnContext:       s.servedContext,
				ErrorLog:          log.New(webErrorLog{}, "", 0),
			}}
		}
		for _, route := range r.Routes {
			switch route.Type {
			case routeStatic:
				d := &staticDir{path: route.BaseDir}
				if _, _, err := d.open(); err != nil {
					errorf("rule at line %d: %s: base_dir: %v; its requests are answered 503 until it exists", r.Line, route.Key, err)
				}
				st.dirs[route] = d
			case routeProxy:
				t := transport(route.TLSVerify)
				if route.endpoint != nil {
					t = st.relayTransport(s, cfg, route)
				}
				st.proxies[route] = reverseProxy(r, route, t)
			}
		}
	}
	return st
}

// relayTransport is a reverse_proxy route's own transport through its
// endpoint's tunnel: every connection it makes is a stream on the tunnel,
// wherever the request's URL says. With relay+ssl:// it speaks TLS through
// the stream, checking the certificate against the request's URL host,
// which reverseProxy sets to the Host sent on (see relayHost).
func (st *serveState) relayTransport(s *Server, cfg *Config, route *ServiceRoute) *http.Transport {
	e := route.endpoint
	t := &http.Transport{
		Proxy: nil,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return s.relays.dial(e, cfg.ConnectTimeout)
		},
		ForceAttemptHTTP2:   route.RelayTLS, // h2 by ALPN; plaintext stays HTTP/1.1
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}
	if route.RelayTLS {
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: !route.TLSVerify, MinVersion: tls.VersionTLS12}
	}
	st.transports = append(st.transports, t)
	return t
}

// relayHost is the URL host of a request sent through a tunnel: the name
// the Host header sent on carries (force_host, else the client's), which a
// relay+ssl:// target is sent as SNI and has its certificate checked
// against. A request without one uses the name the client connected with.
func relayHost(out, in *http.Request) string {
	h := out.Host
	if name, _, err := net.SplitHostPort(h); err == nil {
		h = name
	}
	if h == "" && in.TLS != nil {
		h = in.TLS.ServerName
	}
	if h == "" {
		h = "localhost"
	}
	return h
}

// retire lets go of a state the configuration no longer uses: its web
// servers take no new connections at once, its folders and idle upstream
// connections are closed once requests still using them have had a minute.
func (s *Server) retire(st *serveState) {
	if st == nil {
		return
	}
	for _, w := range st.web {
		w.Close()
	}
	s.retiringMu.Lock()
	if s.retiring == nil {
		s.retiring = map[*serveState]bool{}
	}
	s.retiring[st] = true
	s.retiringMu.Unlock()
	time.AfterFunc(time.Minute, func() {
		s.retiringMu.Lock()
		delete(s.retiring, st)
		s.retiringMu.Unlock()
		st.close()
	})
}

// stopServing closes every serve state at once, the current one and those
// still retiring: nothing is left open (Windows can't remove an open folder).
func (s *Server) stopServing() {
	s.retiringMu.Lock()
	all := []*serveState{s.runtime.Load().serve}
	for st := range s.retiring {
		all = append(all, st)
	}
	s.retiring = nil
	s.retiringMu.Unlock()
	for _, st := range all {
		st.close()
	}
	s.relays.closeAll()
}

// close lets go of everything a state holds, now.
func (st *serveState) close() {
	if st == nil {
		return
	}
	for _, w := range st.web {
		w.Close()
	}
	for _, d := range st.dirs {
		d.close()
	}
	for _, t := range st.transports {
		t.CloseIdleConnections()
	}
}

// webErrorLog sends net/http's own messages to the error log.
type webErrorLog struct{}

func (webErrorLog) Write(p []byte) (int, error) {
	errorf("serve: %s", strings.TrimSpace(string(p)))
	return len(p), nil
}

// servedConn is the client's side of a served connection, under TLS: it
// counts the bytes, applies the speed limits, and says when it is closed.
type servedConn struct {
	net.Conn
	c        *ConnState
	stats    *Stats
	limits   [2][4]*limiter
	done     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	reason   string        // why the proxy closed it; "" = the client or the web server did
	pattern  string        // the rule that routed it: its Key without the listener
	live     *liveListener // the sockets it came in on: their listener's name follows a takeover
	listener string        // its listener when there is no live one (tests)
	sni      string
}

// listenerName is the listener the connection belongs to now: the one
// whose sockets accepted it, renamed if another took them over.
func (sc *servedConn) listenerName() string {
	if sc.live != nil {
		return *sc.live.name.Load()
	}
	return sc.listener
}

// ruleKey is the Key of the rule the connection was routed to, on the
// listener it belongs to now.
func (sc *servedConn) ruleKey() string { return sc.listenerName() + "\x00" + sc.pattern }

func (sc *servedConn) Read(b []byte) (int, error) {
	n, err := sc.Conn.Read(b)
	if n > 0 {
		if !waitAll(int64(n), sc.done, sc.limits[cToS][:]...) {
			return 0, net.ErrClosed
		}
		sc.count(cToS, n)
	}
	return n, err
}

func (sc *servedConn) Write(b []byte) (int, error) {
	if !waitAll(int64(len(b)), sc.done, sc.limits[sToC][:]...) {
		return 0, net.ErrClosed
	}
	n, err := sc.Conn.Write(b)
	if n > 0 {
		sc.count(sToC, n)
	}
	return n, err
}

func (sc *servedConn) count(d direction, n int) {
	c := sc.c
	if d == cToS {
		c.BytesUp.Add(int64(n))
		c.host.BytesUp.Add(int64(n))
		c.rule.BytesUp.Add(int64(n))
		c.lstats.BytesUp.Add(int64(n))
		sc.stats.BytesUp.Add(int64(n))
	} else {
		c.BytesDown.Add(int64(n))
		c.host.BytesDown.Add(int64(n))
		c.rule.BytesDown.Add(int64(n))
		c.lstats.BytesDown.Add(int64(n))
		sc.stats.BytesDown.Add(int64(n))
	}
	c.touch()
}

func (sc *servedConn) Close() error {
	sc.once.Do(func() { close(sc.done) })
	return sc.Conn.Close()
}

// kill closes it from the proxy's side (the console, a stopped rule).
func (sc *servedConn) kill(reason string) {
	sc.mu.Lock()
	if sc.reason == "" {
		sc.reason = reason
	}
	sc.mu.Unlock()
	sc.Close()
}

type servedKey struct{}

// servedContext gives each request the connection it came on.
func (s *Server) servedContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		if sc, ok := s.served.Load(tc); ok {
			return context.WithValue(ctx, servedKey{}, sc)
		}
	}
	return ctx
}

// serveHere completes TLS with the client and hands the connection to the
// web server of its listener, then waits until it is closed. helloBuf goes
// back to the pool once the handshake has read the ClientHello.
func (s *Server) serveHere(c *ConnState, client net.Conn, hello, helloBuf []byte, info helloInfo, d Decision, cfg *Config, rt *Runtime) {
	rule := d.Rule
	var protos []string
	for _, p := range []string{"h2", "http/1.1"} {
		if info.offers(p) {
			protos = append(protos, p)
		}
	}
	_, pattern, _ := strings.Cut(rule.Key(), "\x00")
	s.listenersMu.Lock()
	live := s.listeners[cfg.listener.Name]
	s.listenersMu.Unlock()
	sc := &servedConn{Conn: &prefixConn{Conn: client, prefix: hello}, c: c, stats: s.stats, done: make(chan struct{}),
		pattern: pattern, live: live, listener: cfg.listener.Name, sni: info.SNI}
	l := cfg.listener
	for dir := range sc.limits {
		sc.limits[dir][0] = newLimiter(rule.MaxSingleConnectionSpeed, cfg.BufferSize)
		if agg := rt.limits[rule]; agg != nil {
			sc.limits[dir][1] = agg.dir[dir]
		}
		sc.limits[dir][2] = newLimiter(l.MaxSingleConnectionSpeed, cfg.BufferSize)
		if agg := rt.listenerLimits[l.Name]; agg != nil {
			sc.limits[dir][3] = agg.dir[dir]
		}
	}
	var served *tls.Certificate
	tc := tls.Server(sc, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := s.certs.CertificateForClient(rule, info, addrOf(client.LocalAddr()))
			served = cert
			return cert, err
		},
		NextProtos: protos,
		MinVersion: tls.VersionTLS12,
	})
	tc.SetDeadline(time.Now().Add(cfg.HandshakeTimeout))
	err := tc.Handshake()
	rt.pool.Put(helloBuf) // the handshake has read the ClientHello
	src, sniDisp := c.Src, c.SNI
	if sniDisp == "" {
		sniDisp = "<none>"
	}
	if err != nil {
		s.stats.Failed.Add(1)
		c.setEnd(flowFailed, fmt.Sprintf("client TLS handshake failed: %v", err))
		vlogf("[#%d] closed src=%s sni=%s: client TLS handshake failed: %v", c.ID, src, sniDisp, err)
		return
	}
	tc.SetDeadline(time.Time{})
	st := tc.ConnectionState()
	alpn := st.NegotiatedProtocol
	if alpn == "" {
		alpn = "none"
	}
	how := fmt.Sprintf("TLS terminated here: client %s alpn=%s, %s; served here", tls.VersionName(st.Version), alpn, describeCert(rule, served, st.DidResume))
	c.host.Terminated.Add(1)
	c.mu.Lock()
	c.Mode = how
	c.how.TLS, c.how.ClientTLS, c.how.ALPN, c.how.Resumed, c.how.Upstream = "terminated", tls.VersionName(st.Version), st.NegotiatedProtocol, st.DidResume, "served"
	c.mu.Unlock()
	c.touch()
	vlogf("[#%d] connected %s -> served here (%s)", c.ID, src, withLimits(how, rule))
	s.stats.flows.emit("route", c)

	s.served.Store(tc, sc)
	defer s.served.Delete(tc)
	c.setKill(sc.kill)
	if s.stoppedRules()[sc.ruleKey()] {
		sc.kill("rule stopped from the console; closed by proxy")
	}
	for !s.webFor(rt, sc.listenerName()).push(s, tc) {
		rt = s.runtime.Load() // a reload retired that server an instant ago: the current one serves it
		if s.webFor(rt, sc.listenerName()) == nil {
			sc.kill("its rule no longer serves after a reload; closed by proxy")
			break
		}
	}
	<-sc.done
	sc.mu.Lock()
	reason := sc.reason
	sc.mu.Unlock()
	if reason == "" {
		reason = "closed (HTTP connection ended)"
	}
	s.stats.Completed.Add(1)
	c.setEnd(flowClosed, reason)
	vlogf("[#%d] closed src=%s sni=%s dst=served here up=%s down=%s duration=%s reason=%s",
		c.ID, src, sniDisp, humanBytes(c.BytesUp.Load()), humanBytes(c.BytesDown.Load()), humanDuration(time.Since(c.Start)), reason)
}

// webFor is the web server of a listener in rt, nil if it serves nothing.
func (s *Server) webFor(rt *Runtime, listener string) *webServer {
	if rt.serve == nil {
		return nil
	}
	return rt.serve.web[listener]
}

// webHandler serves the requests of every served connection.
type webHandler struct{ s *Server }

func (h webHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setServerHeader(w.Header())
	sc, _ := r.Context().Value(servedKey{}).(*servedConn)
	if sc == nil {
		http.Error(w, "not a served connection", http.StatusInternalServerError)
		return
	}
	sw := &statusWriter{ResponseWriter: w}
	start := time.Now()
	note := h.s.serveRequest(sw, r, sc)
	if sw.status == 0 {
		sw.status = http.StatusOK
	}
	took := time.Since(start)
	vlogf("[#%d] %s %s %s%s -> %d%s, %d bytes, %s", sc.c.ID, r.Proto, r.Method, r.Host, r.URL.RequestURI(), sw.status, note, sw.bytes, humanDuration(took))
	accessRequest(sc.c, r.Method, r.Host, r.URL.RequestURI(), r.Proto, sw.status, int64(sw.bytes), took,
		accessField{"ua", r.UserAgent()}, accessField{"referer", r.Referer()},
		accessField{"note", accessNote(note)})
}

// requestName is the name a request's Host routes as: "" for an IP
// address, as for a client that sent no SNI.
func requestName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

// serveRequest answers one request with the rule that routes its Host
// now. It returns what to add to the log line.
func (s *Server) serveRequest(w http.ResponseWriter, r *http.Request, sc *servedConn) string {
	rt := s.runtime.Load()
	cfg := rt.byListener[sc.listenerName()]
	var d Decision
	if cfg != nil {
		d = cfg.RouteExcept(requestName(r.Host), s.stoppedRules())
	}
	if d.Rule == nil || d.Rule.Key() != sc.ruleKey() || !d.Rule.Serves() {
		w.Header().Set("Connection", "close")
		http.Error(w, "misdirected request: this connection is not for "+r.Host, http.StatusMisdirectedRequest)
		return " (Host is not this connection's rule)"
	}
	rule := d.Rule
	if rule.Console {
		if s.console == nil {
			http.Error(w, "the console is not running", http.StatusServiceUnavailable)
			return " (console not running)"
		}
		s.console.handler.ServeHTTP(w, r)
		return " (console)"
	}
	if strings.HasPrefix(r.URL.Path, oidcPathPrefix) && len(providersOf(rule)) > 0 {
		if ok, note := s.oidc.handle(w, r, rule); ok {
			return note
		}
	}
	route := rule.RouteFor(r.URL.Path)
	// /docs for the prefix /docs/: send the client to the folder, as nginx
	// does, unless a prefix at least as long as /docs takes it as it is.
	for _, x := range rule.Routes {
		if folder := strings.TrimSuffix(x.Prefix, "/"); len(x.Prefix) > 1 && folder != x.Prefix && r.URL.Path == folder && (route == nil || len(route.Prefix) < len(folder)) {
			http.Redirect(w, r, (&url.URL{Path: x.Prefix, RawQuery: r.URL.RawQuery}).String(), http.StatusMovedPermanently)
			return " (to the folder " + x.Prefix + ")"
		}
	}
	if route == nil {
		http.NotFound(w, r)
		return " (no service_rule prefix matches)"
	}
	note := fmt.Sprintf(" via %s", route.Key)
	if route.auth != nil {
		user, password, hasBasic := r.BasicAuth()
		ok, why := false, "no credentials"
		cookieUser, cookieWhy := s.basicSession(r, route.auth)
		switch {
		case hasBasic:
			if ok, why = s.auth.check(route.auth, user, password); ok && cookieUser != user {
				s.setBasicSession(w, route.auth, user)
			}
		case cookieUser != "":
			user, ok = cookieUser, true
			note += " (session cookie)"
		case cookieWhy != "":
			why = cookieWhy
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+strings.ReplaceAll(rule.Source, `"`, "")+`", charset="UTF-8"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return note + " (basic_auth: " + why + ")"
		}
		r.Header.Del("Authorization") // the password stays here: it is not the backend's
		stripProxyCookies(r)
		note += " user=" + user
		r = r.WithContext(context.WithValue(r.Context(), oidcUserKey{}, &oidcIdentity{User: user}))
	}
	if route.oidc != nil {
		id, why := s.oidc.gate(w, r, route)
		if id == nil {
			return note + " (oidc: " + why + ")"
		}
		stripProxyCookies(r)
		note += " user=" + id.User
		r = r.WithContext(context.WithValue(r.Context(), oidcUserKey{}, id))
	}
	switch route.Type {
	case routeStatic:
		root, files, err := rt.serve.dirs[route].open()
		if err != nil {
			http.Error(w, "base_dir is not available", http.StatusServiceUnavailable)
			return note + fmt.Sprintf(" (base_dir: %v)", err)
		}
		note += serveFile(w, r, route, root, files)
	case routeProxy:
		rt.serve.proxies[route].ServeHTTP(w, r)
		if route.EndpointName != "" {
			note += " -> " + route.TargetAddr()
		} else {
			note += " -> " + route.Target.Scheme + "://" + route.TargetAddr()
		}
	}
	return note
}

// forwardedHeader is RFC 7239's Forwarded for a request from client
// (an address) to host: for=192.0.2.1;host=www.example.com;proto=https,
// an IPv6 address bracketed and quoted, a host with a port quoted.
func forwardedHeader(client, host string) string {
	quote := func(v string) string {
		if strings.ContainsAny(v, ":[]\"\\ ") {
			return strconv.Quote(v)
		}
		return v
	}
	if strings.Contains(client, ":") {
		client = "[" + client + "]"
	}
	out := "for=" + quote(client)
	if host != "" {
		out += ";host=" + quote(host)
	}
	return out + ";proto=https"
}

// staticDir is a route's base_dir, opened once. One that could not be
// opened (not made yet, say) is tried again by a request, at most once a
// second, so making the folder is enough: no reload needed.
type staticDir struct {
	path   string
	mu     sync.Mutex
	root   *os.Root
	files  http.Handler
	err    error
	tried  time.Time
	closed bool // by close: never opened again
}

// open is the folder and its file server, opening it if it isn't yet.
func (d *staticDir) open() (*os.Root, http.Handler, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.files == nil && !d.closed && time.Since(d.tried) >= time.Second {
		d.tried = time.Now()
		if d.root, d.err = os.OpenRoot(d.path); d.err == nil {
			d.files = http.FileServer(rootDir{d.root})
		}
	}
	if d.closed && d.files == nil {
		return nil, nil, os.ErrClosed
	}
	return d.root, d.files, d.err
}

// close closes the folder; a request still using it gets errors, not a crash.
func (d *staticDir) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.root != nil && !d.closed {
		d.root.Close()
	}
	d.closed = true
}

// serveFile answers from a route's base_dir, the prefix standing for it:
// GET and HEAD only, no hidden files (a path part starting with "."),
// except .well-known at its top. A folder is served by its index.html, else
// its index.htm, else a listing if the route allows one, else 403.
func serveFile(w http.ResponseWriter, r *http.Request, route *ServiceRoute, root *os.Root, files http.Handler) string {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return ""
	}
	rest := "/" + strings.TrimPrefix(r.URL.Path, route.Prefix)
	for i, part := range strings.Split(path.Clean(rest), "/") {
		if strings.HasPrefix(part, ".") && !(i == 1 && part == ".well-known") {
			http.NotFound(w, r)
			return ""
		}
	}
	name := strings.TrimPrefix(path.Clean(rest), "/")
	if name == "" {
		name = "."
	}
	if info, err := root.Stat(name); err == nil && info.IsDir() {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, (&url.URL{Path: r.URL.Path + "/", RawQuery: r.URL.RawQuery}).String(), http.StatusMovedPermanently)
			return " (to the folder)"
		}
		for _, index := range []string{"index.html", "index.htm"} {
			f, err := root.Open(path.Join(name, index))
			if err != nil {
				continue
			}
			defer f.Close()
			if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
				http.ServeContent(w, r, index, fi.ModTime(), f)
				return " (" + index + ")"
			}
		}
		if !route.Listing {
			http.Error(w, "forbidden", http.StatusForbidden)
			return " (a folder without index.html; directory_listing is off)"
		}
		if err := serveListing(w, r, root, name); err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return fmt.Sprintf(" (listing: %v)", err)
		}
		return " (listing)"
	}
	// The file server sees the path below the prefix, and redirects
	// (index.html to its folder) relative to it, so the redirects still
	// point under the prefix.
	r2 := new(http.Request)
	*r2 = *r
	r2.URL = new(url.URL)
	*r2.URL = *r.URL
	r2.URL.Path, r2.URL.RawPath = rest, ""
	files.ServeHTTP(w, r2)
	return ""
}

// statusWriter remembers the status of a response, for the log line.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach Flush and Hijack (WebSocket).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack and Flush serve handlers that ask the writer itself (the
// console's WebSockets, the reverse proxy's streaming).
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *statusWriter) Flush() { http.NewResponseController(w.ResponseWriter).Flush() }

// rootDir serves a base_dir through os.Root, so nothing outside it is
// reached (a symlink that leads out is refused). It hides directories that
// have no index.html, so the file server never lists one.
type rootDir struct{ root *os.Root }

func (d rootDir) Open(name string) (http.File, error) {
	name = strings.TrimPrefix(path.Clean("/"+name), "/")
	if name == "" {
		name = "."
	}
	f, err := d.root.Open(name)
	if err != nil {
		if !errors.Is(err, fs.ErrPermission) {
			err = fs.ErrNotExist // a symlink out of base_dir, too: as if it weren't there
		}
		return nil, err
	}
	// Folders are serveFile's: the file server never lists one.
	if info, err := f.Stat(); err == nil && info.IsDir() {
		f.Close()
		return nil, fs.ErrNotExist
	}
	return f, nil
}

// reverseProxy is the proxy for one reverse_proxy route. The client's
// address comes from the connection; the X-Forwarded-* headers and Forwarded
// it sent itself are replaced or removed, never passed on.
// viaName is a signature as a Via pseudonym: a token, so up to the first
// character that cannot be in one ("nginx/1.24.0" is "nginx").
func viaName(sig string) string {
	for i := 0; i < len(sig); i++ {
		c := sig[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			sig = sig[:i]
			break
		}
	}
	if sig == "" {
		return "proxy"
	}
	return sig
}

func reverseProxy(rule *Rule, route *ServiceRoute, transport *http.Transport) *httputil.ReverseProxy {
	target := route.TargetAddr()
	return &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // stream: server-sent events and long polls arrive as they are written
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.URL.Scheme, out.URL.Host = route.Target.Scheme, target
			if route.StripPrefix {
				escaped := pr.In.URL.EscapedPath()
				rest, ok := strings.CutPrefix(escaped, route.Prefix)
				if !ok {
					rest = strings.TrimPrefix(pr.In.URL.Path, route.Prefix)
				}
				if !strings.HasPrefix(rest, "/") {
					rest = "/" + rest
				}
				if p, err := url.PathUnescape(rest); err == nil {
					out.URL.Path, out.URL.RawPath = p, rest
				}
			}
			out.Host = pr.In.Host
			if route.ForceHost != "" {
				out.Host = route.ForceHost
			}
			if route.endpoint != nil { // the tunnel decides where it lands; the URL names the certificate
				out.URL.Scheme, out.URL.Host = "http", relayHost(out, pr.In)
				if route.RelayTLS {
					out.URL.Scheme = "https"
				}
			}
			client, _, err := net.SplitHostPort(pr.In.RemoteAddr)
			if err != nil {
				client = pr.In.RemoteAddr
			}
			// What the client sent in these is replaced, never appended to:
			// the backend would believe it.
			out.Header.Set("X-Forwarded-For", client)
			out.Header.Set("X-Real-IP", client)
			out.Header.Set("X-Forwarded-Proto", "https")
			out.Header.Del("X-Forwarded-Host")
			if pr.In.Host != "" {
				out.Header.Set("X-Forwarded-Host", pr.In.Host)
			}
			out.Header.Del("X-Forwarded-Port")
			if local, ok := pr.In.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
				if _, port, err := net.SplitHostPort(local.String()); err == nil {
					out.Header.Set("X-Forwarded-Port", port)
				}
			}
			out.Header.Del("X-Forwarded-Prefix")
			if p := strings.TrimSuffix(route.Prefix, "/"); route.StripPrefix && p != "" {
				out.Header.Set("X-Forwarded-Prefix", p) // what the path sent on lost
			}
			id, _ := pr.In.Context().Value(oidcUserKey{}).(*oidcIdentity)
			setIdentityHeaders(out.Header, id)
			out.Header.Del(identityHeader)
			if route.identitySecret != nil && id != nil {
				out.Header.Set(identityHeader, identityAssertion(rule, route, id, client, out.Method, out.URL.Path, time.Now()))
			}
			out.Header.Set("Forwarded", forwardedHeader(client, pr.In.Host)) // RFC 7239
			switch sig := currentSignature(); sig {
			case "":
			case serverName:
				out.Header.Set("X-Forwarded-By", serverName+"/"+strings.TrimPrefix(version, "v"))
				out.Header.Add("Via", fmt.Sprintf("%d.%d %s", pr.In.ProtoMajor, pr.In.ProtoMinor, serverName))
			default:
				out.Header.Set("X-Forwarded-By", sig)
				out.Header.Add("Via", fmt.Sprintf("%d.%d %s", pr.In.ProtoMajor, pr.In.ProtoMinor, viaName(sig)))
			}
		},
		// The response is this proxy's: the upstream's Server goes, and the
		// one webHandler already set (the signature, or none) stays, as nginx
		// does. Setting it here too would send it twice.
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			errorf("rule at line %d: %s: %s %s: upstream %s: %v", rule.Line, route.Key, r.Method, r.URL.RequestURI(), route.Target, err)
			w.WriteHeader(http.StatusBadGateway)
		},
		ErrorLog: log.New(webErrorLog{}, "", 0),
	}
}

// authChecker checks [[basic_auth]] passwords. A browser sends the password
// with every request and a hash takes a good part of a second, so a
// password that matched is remembered for a few minutes; and only a few
// hashes are computed at once, so a flood of wrong ones cannot use up the
// memory argon2id takes for each.
type authChecker struct {
	mu   sync.Mutex
	good map[[32]byte]time.Time // sha256(hash, user, password) -> until when
	sem  chan struct{}
}

const (
	authRemember    = 5 * time.Minute
	authRememberMax = 4096
)

func newAuthChecker() *authChecker {
	return &authChecker{good: map[[32]byte]time.Time{}, sem: make(chan struct{}, 2)}
}

// check says whether user may in with password, and if not why, for the
// log (the client is told nothing more than 401). A disabled or expired user
// is refused before any hash is worked out.
func (a *authChecker) check(ba *BasicAuth, user, password string) (bool, string) {
	cred, why := usableUser(ba, user)
	if why != "" {
		return false, why
	}
	if cred.hash == "" {
		if subtle.ConstantTimeCompare([]byte(cred.plain), []byte(password)) == 1 {
			return true, ""
		}
		return false, fmt.Sprintf("wrong password for %q", user)
	}
	key := sha256.Sum256([]byte(cred.hash + "\x00" + user + "\x00" + password))
	now := time.Now()
	a.mu.Lock()
	until, hit := a.good[key]
	a.mu.Unlock()
	if hit && now.Before(until) {
		return true, ""
	}
	a.sem <- struct{}{}
	good := checkPassword(cred.hash, password)
	<-a.sem
	if !good {
		return false, fmt.Sprintf("wrong password for %q", user)
	}
	a.mu.Lock()
	if len(a.good) >= authRememberMax {
		clear(a.good)
	}
	a.good[key] = now.Add(authRemember)
	a.mu.Unlock()
	return true, ""
}

// usableUser is user's credential, or why user may not sign in at all.
func usableUser(ba *BasicAuth, user string) (credential, string) {
	cred, ok := ba.Users[user]
	switch {
	case !ok:
		return cred, fmt.Sprintf("no user %q", user)
	case cred.disabled:
		return cred, fmt.Sprintf("user %q is disabled", user)
	case !cred.expires.IsZero() && !time.Now().Before(cred.expires):
		return cred, fmt.Sprintf("user %q expired on %s", user, cred.expires.UTC().Format(time.RFC3339))
	}
	return cred, ""
}

// basicSessionCookie keeps a basic_auth sign-in for the browser session, as the
// browser keeps the password: it has no Max-Age. Some browsers (Chrome and
// Safari on iOS among them) do not send a remembered password on every
// request: not on a WebSocket's handshake, a favicon, or a page put back
// after the app was in the background. They do send cookies, so with this
// they are not asked for the password again. It is encrypted with the
// process's cookie key (a restart signs browsers in again), and good only
// for the basic_auth it was made for and the user's password at the time:
// a changed password, a removed, disabled or expired user ends it.
// One per basic_auth (named like the OIDC sessions', by a hash of the
// name), so serve entries of different groups on one host each keep theirs.
func basicSessionCookie(ba *BasicAuth) string {
	h := sha256.Sum256([]byte(ba.Name))
	return basicCookiePrefix + hex.EncodeToString(h[:6])
}

const basicCookiePrefix = "__Host-tlsproxy-basic-"

type basicSessionValue struct {
	User string `json:"u"`
	Cred string `json:"c"` // credKey of the user's password when it was made
}

// credKey stands for a user's password in a cookie, so a change of it
// ends the user's sessions.
func credKey(c credential) string {
	h := sha256.Sum256([]byte(c.hash + "\x00" + c.plain))
	return base64.RawURLEncoding.EncodeToString(h[:12])
}

// basicSession is the user r's session cookie for ba signs in; "" and why
// not when it has one that is no good, "" and "" when it has none.
func (s *Server) basicSession(r *http.Request, ba *BasicAuth) (user, why string) {
	c, err := r.Cookie(basicSessionCookie(ba))
	if err != nil {
		return "", ""
	}
	var v basicSessionValue
	if !s.oidc.open("basic_auth", ba.Name, c.Value, &v) {
		return "", "session cookie from before a restart, or tampered with"
	}
	cred, why := usableUser(ba, v.User)
	if why != "" {
		return "", "session cookie: " + why
	}
	if subtle.ConstantTimeCompare([]byte(credKey(cred)), []byte(v.Cred)) != 1 {
		return "", fmt.Sprintf("session cookie: the password of %q has changed", v.User)
	}
	return v.User, ""
}

// setBasicSession gives the browser a session cookie for user of ba.
func (s *Server) setBasicSession(w http.ResponseWriter, ba *BasicAuth, user string) {
	cred, _ := usableUser(ba, user)
	http.SetCookie(w, &http.Cookie{Name: basicSessionCookie(ba), Value: s.oidc.seal("basic_auth", ba.Name, basicSessionValue{User: user, Cred: credKey(cred)}),
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
