package services

import (
	"context"
	"log"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"golang.org/x/time/rate"
)

type XrayDispatcher struct {
	routing.Dispatcher
	tracker *StatisticsTracker
}

func NewXrayDispatcher(d routing.Dispatcher, tracker *StatisticsTracker) *XrayDispatcher {
	return &XrayDispatcher{
		Dispatcher: d,
		tracker:    tracker,
	}
}

func (d *XrayDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	limiter := d.limiter(ctx)
	link, err := d.Dispatcher.Dispatch(ctx, dest)
	if err != nil || limiter == nil {
		return link, err
	}
	limited := *link
	limitLink(&limited, ctx, limiter)
	return &limited, nil
}

func (d *XrayDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	if limiter := d.limiter(ctx); limiter != nil {
		limitLink(link, ctx, limiter)
	}
	return d.Dispatcher.DispatchLink(ctx, dest, link)
}

func (d *XrayDispatcher) limiter(ctx context.Context) *rate.Limiter {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.User == nil || inbound.User.Email == "" {
		return nil
	}
	limiter := d.tracker.GetLimiterForUser(inbound.User.Email)
	if limiter != nil {
		// Xray's Vision raw TCP splice bypasses Link.Reader and Link.Writer.
		// Value 3 opts this session out without changing unlimited users.
		inbound.CanSpliceCopy = 3
	}
	return limiter
}

func limitLink(link *transport.Link, ctx context.Context, limiter *rate.Limiter) {
	if link.Reader != nil {
		link.Reader = &RateLimitedReader{Reader: link.Reader, limiter: limiter, ctx: ctx}
	}
	if link.Writer != nil {
		link.Writer = &RateLimitedWriter{Writer: link.Writer, limiter: limiter, ctx: ctx}
	}
}

// Xray 1.8+ uses Type(), older used something else.
func (d *XrayDispatcher) Type() interface{} {
	return routing.DispatcherType()
}

func (d *XrayDispatcher) Start() error {
	log.Printf("[XrayDispatcher] Start called")
	return d.Dispatcher.Start()
}

func (d *XrayDispatcher) Close() error {
	log.Printf("[XrayDispatcher] Close called")
	return d.Dispatcher.Close()
}

type RateLimitedWriter struct {
	buf.Writer
	limiter *rate.Limiter
	// ctx is the connection-level context (from Dispatch/DispatchLink).
	// When the connection is torn down, ctx is cancelled, which unblocks
	// any goroutine waiting in WaitN and prevents goroutine leaks.
	ctx context.Context
}

func (w *RateLimitedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	l := int64(mb.Len())
	if l > 0 && w.limiter != nil {
		// Split wait into burst-sized chunks to avoid WaitN(n > burst) errors.
		burst := w.limiter.Burst()
		remaining := int(l)
		for remaining > 0 {
			waitN := remaining
			if waitN > burst {
				waitN = burst
			}
			if err := w.limiter.WaitN(w.ctx, waitN); err != nil {
				// Context cancelled (connection closed) — stop throttling.
				break
			}
			remaining -= waitN
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

type RateLimitedReader struct {
	buf.Reader
	limiter *rate.Limiter
	// ctx mirrors the purpose of RateLimitedWriter.ctx.
	ctx context.Context
}

func (r *RateLimitedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if !mb.IsEmpty() && r.limiter != nil {
		burst := r.limiter.Burst()
		remaining := int(int64(mb.Len()))
		for remaining > 0 {
			waitN := remaining
			if waitN > burst {
				waitN = burst
			}
			if werr := r.limiter.WaitN(r.ctx, waitN); werr != nil {
				// Context cancelled — return data already read.
				break
			}
			remaining -= waitN
		}
	}
	return mb, err
}
