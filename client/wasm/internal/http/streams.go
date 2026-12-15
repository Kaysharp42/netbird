package http

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	maxLive       = 8
	headerTimeout = 15 * time.Second
	idleTimeout   = 30 * time.Second
)

type requestID uint64

type streams struct {
	mu         sync.Mutex
	active     map[requestID]*operation
	last       requestID
	stopped    bool
	generation uint64
	// Only the last eight unobserved between-pull timeouts survive retirement.
	expired   [maxLive]requestID
	next      int
	transport func() *http.Transport
	connect   dialFunc
	// Zero uses the production budgets; tests inject short durations.
	headerWait time.Duration
	idleWait   time.Duration
}

func (s *streams) headerBudget() time.Duration {
	if s.headerWait > 0 {
		return s.headerWait
	}
	return headerTimeout
}

func (s *streams) idleBudget() time.Duration {
	if s.idleWait > 0 {
		return s.idleWait
	}
	return idleTimeout
}

type operation struct {
	owner         *streams
	id            requestID
	ctx           context.Context
	cancel        context.CancelFunc
	timer         *time.Timer
	deadline, due time.Time
	phase         phase
	pending       bool
	terminal      failure
	resp          *http.Response
	noBody        bool
	seq, total    int
	deferred      error
}

type part struct {
	seq  int
	data []byte
}

func closeQuietly(c io.Closer) {
	if err := c.Close(); err != nil {
		log.Debug("portal connection close failed")
	}
}

func (s *streams) reserve(id requestID, deadline time.Time) (*operation, failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil, failure{offline, validate}
	}
	if id <= s.last {
		return nil, failure{invalid, validate}
	}
	s.last = id
	if len(s.active) >= maxLive {
		return nil, failure{busy, validate}
	}
	ctx, cancel := context.WithCancel(context.Background())
	op := &operation{owner: s, id: id, ctx: ctx, cancel: cancel, deadline: deadline, phase: dial, pending: true}
	if s.active == nil {
		s.active = make(map[requestID]*operation)
	}
	s.active[id] = op
	op.arm(s.headerBudget())
	op.checkDeadline()
	if op.terminal.code != "" {
		return nil, op.terminal
	}
	return op, failure{}
}

func (o *operation) arm(limit time.Duration) {
	o.due = time.Now().Add(limit)
	if o.deadline.Before(o.due) {
		o.due = o.deadline
	}
	if o.timer == nil {
		o.timer = time.AfterFunc(time.Until(o.due), func() {
			o.owner.mu.Lock()
			defer o.owner.mu.Unlock()
			o.checkDeadline()
		})
	} else {
		o.timer.Reset(time.Until(o.due))
	}
}

func (o *operation) checkDeadline() {
	if o.terminal.code == "" && !time.Now().Before(o.due) {
		o.finish(failure{timeout, ""})
	}
}

func (o *operation) setPhase(p phase) {
	o.owner.mu.Lock()
	defer o.owner.mu.Unlock()
	if o.terminal.code == "" {
		o.phase = p
	}
}

// finish runs under owner.mu. Body.Close can wait on an in-flight Read.
func (o *operation) finish(f failure) {
	if o.terminal.code != "" {
		return
	}
	s := o.owner
	delete(s.active, o.id)
	if o.timer != nil {
		o.timer.Stop()
	}
	o.cancel()
	if f.phase == "" {
		f.phase = o.phase
	}
	o.terminal = f
	if o.resp != nil {
		go closeQuietly(o.resp.Body)
		if f.code == timeout && !o.pending {
			s.expired[s.next] = o.id
			s.next = (s.next + 1) % maxLive
		}
	}
}

func (s *streams) abort(id requestID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.active[id]; o != nil {
		o.finish(failure{aborted, ""})
	}
}

// A stop during asynchronous startup invalidates its eventual completion.
func (s *streams) beginStart() func() {
	s.mu.Lock()
	generation := s.generation
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if generation == s.generation {
			s.stopped = false
		}
	}
}

func (s *streams) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation++
	s.stopped = true
	for _, o := range s.active {
		o.finish(failure{aborted, ""})
	}
	clear(s.expired[:])
}

func (o *operation) open(req *http.Request) (*http.Response, failure) {
	s := o.owner
	resp, f := exchange(o.ctx, o.due, s.transport(), s.connect, req, o.setPhase)
	s.mu.Lock()
	defer s.mu.Unlock()
	o.checkDeadline()
	if o.terminal.code != "" || f.code != "" {
		if resp != nil {
			go closeQuietly(resp.Body)
		}
		if o.terminal.code != "" {
			return nil, o.terminal
		}
		if resp == nil && f.code == "" {
			f = failure{network, headers}
		}
		o.finish(f)
		return nil, f
	}
	if resp == nil {
		o.finish(failure{network, headers})
		return nil, o.terminal
	}
	o.pending = false
	o.resp = resp
	o.phase = body
	o.noBody = req.Method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 205 || resp.StatusCode == 304
	o.arm(s.idleBudget())
	return resp, failure{}
}

func (s *streams) pull(id requestID) (*operation, failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.active[id]; o != nil {
		if o.pending {
			return nil, failure{busy, body}
		}
		o.checkDeadline()
		if o.terminal.code == "" {
			o.pending = true
			return o, failure{}
		}
	}
	for i, old := range s.expired {
		if old == id && id != 0 {
			s.expired[i] = 0
			return nil, failure{timeout, body}
		}
	}
	return nil, failure{closed, body}
}

func (o *operation) read() (part, failure) {
	o.owner.mu.Lock()
	if o.terminal.code != "" {
		f := o.terminal
		o.owner.mu.Unlock()
		return part{}, f
	}
	o.owner.mu.Unlock()

	// Only the pending reader owns seq, total, deferred and trailer inspection.
	p := part{seq: o.seq}
	var err error
	switch {
	case o.noBody:
		err = io.EOF
	case o.deferred != nil:
		err = o.deferred
	default:
		for {
			size := min(maxChunk, maxBody-o.total)
			if size <= 0 {
				size = 1
			}
			buf := make([]byte, size)
			n, readErr := o.resp.Body.Read(buf)
			if n > 0 || readErr != nil {
				p.data, err = buf[:n], readErr
				break
			}
			o.owner.mu.Lock()
			if o.terminal.code != "" {
				f := o.terminal
				o.owner.mu.Unlock()
				return part{}, f
			}
			o.owner.mu.Unlock()
		}
	}
	o.owner.mu.Lock()
	defer o.owner.mu.Unlock()
	o.checkDeadline()
	if o.terminal.code != "" {
		return part{}, o.terminal
	}
	if len(p.data) > 0 {
		if o.total+len(p.data) > maxBody {
			o.finish(failure{large, body})
			return part{}, o.terminal
		}
		o.deferred = err
		o.total += len(p.data)
		o.seq++
		o.pending = false
		o.arm(o.owner.idleBudget())
		return p, failure{}
	}
	if err == io.EOF && len(o.resp.Trailer) == 0 {
		o.finish(failure{closed, body})
		return p, failure{}
	}
	if len(o.resp.Trailer) != 0 || errors.Is(err, io.ErrUnexpectedEOF) {
		o.finish(failure{protocol, body})
	} else {
		o.finish(failure{readErrorCode(err), body})
	}
	return part{}, o.terminal
}

func readErrorCode(err error) code {
	if err == nil {
		return network
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || isFramingError(err) {
		return protocol
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return network
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return network
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "tls:") {
		return tlsCode
	}
	if strings.Contains(msg, "chunk") || strings.Contains(msg, "trailer") || strings.Contains(msg, "malformed HTTP") {
		return protocol
	}
	return network
}
