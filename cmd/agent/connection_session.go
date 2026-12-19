package main

import (
	"context"
	"errors"
	"io"
	"sync"

	pb "github.com/nezhahq/agent/proto"
)

// A delayed stream handler must never attach through the next connection.
type sessionClientKey struct{}

func streamClient(ctx context.Context) pb.NezhaServiceClient {
	if c, ok := ctx.Value(sessionClientKey{}).(pb.NezhaServiceClient); ok {
		return c
	}
	return client
}

type streamTaskRegistry struct {
	mu        sync.Mutex
	accepting bool
	active    int
	waitGroup sync.WaitGroup
	drained   chan struct{}
}

func newStreamTaskRegistry() *streamTaskRegistry {
	return &streamTaskRegistry{accepting: true, drained: make(chan struct{})}
}

func (r *streamTaskRegistry) start(run func()) bool {
	r.mu.Lock()
	if !r.accepting {
		r.mu.Unlock()
		return false
	}
	r.active++
	r.waitGroup.Add(1)
	r.mu.Unlock()
	go func() {
		defer func() {
			r.mu.Lock()
			r.active--
			if !r.accepting && r.active == 0 {
				close(r.drained)
			}
			r.mu.Unlock()
			r.waitGroup.Done()
		}()
		run()
	}()
	return true
}

func (r *streamTaskRegistry) closeRegistration() {
	r.mu.Lock()
	if r.accepting && r.active == 0 {
		close(r.drained)
	}
	r.accepting = false
	r.mu.Unlock()
}

func (r *streamTaskRegistry) wait() {
	r.waitGroup.Wait()
}

func (r *streamTaskRegistry) activeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.active
}

type connectionSession struct {
	streamContext        context.Context
	exitContext          context.Context
	longLivedTaskContext context.Context
	requestTaskContext   context.Context
	cancelStream         context.CancelCauseFunc
	requestExit          context.CancelCauseFunc
	cancelLongLivedTasks context.CancelCauseFunc
	cancelRequestTask    context.CancelCauseFunc
	daemons              sync.WaitGroup
	longLivedStreamTasks *streamTaskRegistry
	natSlots             chan struct{}
	transferSlots        chan struct{}
	interactiveSlots     chan struct{}
	resultSlots          chan struct{}
	resultMu             sync.Mutex
	pendingResults       []pendingResultTask
	pendingResultBytes   int
	busyReplies          chan struct{}
	busyWarning          sync.Once
	applyReplies         chan func()
	startReplies         sync.Once
	requestTask          *requestTaskSession
	reportState          *reportStateSession
}

type sessionShutdown struct {
	graceContext context.Context
	cause        error
}

func newConnectionSession(parent context.Context) *connectionSession {
	streamContext, cancelStream := context.WithCancelCause(parent)
	exitContext, requestExit := context.WithCancelCause(parent)
	longLivedTaskContext, cancelLongLivedTasks := context.WithCancelCause(parent)
	requestTaskContext, cancelRequestTask := context.WithCancelCause(streamContext)
	return &connectionSession{
		streamContext:        streamContext,
		exitContext:          exitContext,
		longLivedTaskContext: longLivedTaskContext,
		requestTaskContext:   requestTaskContext,
		cancelStream:         cancelStream,
		requestExit:          requestExit,
		cancelLongLivedTasks: cancelLongLivedTasks,
		cancelRequestTask:    cancelRequestTask,
		longLivedStreamTasks: newStreamTaskRegistry(),
		// Separate budgets keep file transfers and NAT visitors from occupying
		// all interactive streams or allocating unbounded pending responses.
		natSlots:         make(chan struct{}, 48),
		transferSlots:    make(chan struct{}, 8),
		interactiveSlots: make(chan struct{}, 16),
		resultSlots:      make(chan struct{}, 32),
		busyReplies:      make(chan struct{}, 8),
		applyReplies:     make(chan func(), 8),
	}
}

func (s *connectionSession) bindRequestTask(
	stream pb.NezhaService_RequestTaskClient,
) *requestTaskSession {
	requestSession := newRequestTaskSession(stream, s.cancelRequestTask)
	s.requestTask = requestSession
	return requestSession
}

func (s *connectionSession) newReportStateSession() *reportStateSession {
	return newReportStateSession(s.streamContext)
}

func (s *connectionSession) bindReportState(
	reportSession *reportStateSession,
	stream pb.NezhaService_ReportSystemStateClient,
) {
	reportSession.bind(stream)
	s.reportState = reportSession
}

func (s *connectionSession) startDaemon(run func()) {
	s.daemons.Go(run)
}

func (s *connectionSession) startLongLivedStreamTask(run func(context.Context)) bool {
	return s.longLivedStreamTasks.start(func() { run(s.longLivedTaskContext) })
}

type pendingResultTask struct {
	bytes int
	run   func()
}

// Never wait for a result slot in the only Recv loop: a transfer cancellation
// behind an ordinary task must be processed before the reload timer fires.
// Hand off queued work under the same lock as slot release to avoid lost wakeups.
func (s *connectionSession) submitResultTask(task pendingResultTask) bool {
	s.resultMu.Lock()
	defer s.resultMu.Unlock()
	if s.exitContext.Err() != nil {
		return false
	}
	select {
	case s.resultSlots <- struct{}{}:
		go s.runResultTasks(task)
	default:
		if len(s.pendingResults) >= cap(s.resultSlots) || task.bytes > (8<<20)-s.pendingResultBytes {
			return false
		}
		s.pendingResults = append(s.pendingResults, task)
		s.pendingResultBytes += task.bytes
	}
	return true
}

func (s *connectionSession) runResultTasks(task pendingResultTask) {
	for {
		if s.exitContext.Err() == nil {
			task.run()
		}
		s.resultMu.Lock()
		if len(s.pendingResults) == 0 || s.exitContext.Err() != nil {
			s.pendingResults = nil
			s.pendingResultBytes = 0
			<-s.resultSlots
			s.resultMu.Unlock()
			return
		}
		task = s.pendingResults[0]
		s.pendingResults[0] = pendingResultTask{}
		s.pendingResults = s.pendingResults[1:]
		s.pendingResultBytes -= task.bytes
		s.resultMu.Unlock()
	}
}

// Apply in receive order but never wait for a blocked Send before reading
// the next transfer cancellation. One bounded queue preserves reply order.
func (s *connectionSession) enqueueApplyReply(send func()) {
	s.startReplies.Do(func() {
		go func() {
			for {
				select {
				case <-s.exitContext.Done():
					return
				case reply := <-s.applyReplies:
					if s.exitContext.Err() != nil {
						return
					}
					reply()
				}
			}
		}()
	})
	select {
	case s.applyReplies <- send:
	case <-s.exitContext.Done():
	default:
		s.signalExit(errors.New("configuration reply backlog"))
	}
}

func (s *connectionSession) signalExit(cause error) {
	s.requestExit(cause)
	// A worker can remain stuck in a filesystem call after cancellation.
	// Release waiting task bodies without waiting for a worker to return.
	s.resultMu.Lock()
	s.pendingResults = nil
	s.pendingResultBytes = 0
	s.resultMu.Unlock()
}

func (s *connectionSession) waitForDaemons() {
	s.daemons.Wait()
}

func (s *connectionSession) stopAndWait(graceContext context.Context, cause error) {
	s.signalExit(cause)
	s.longLivedStreamTasks.closeRegistration()
	s.cancelLongLivedTasks(cause)
	if s.requestTask != nil {
		result := s.requestTask.prepareShutdown(graceContext)
		if result.Forced {
			printf("RequestTask forced shutdown: cause=%v, send=%v", result.Cause, result.Err)
		}
	}
	// Filesystem calls can outlive cancellation. Do not keep the previous
	// connection alive indefinitely or allocate a waiter for each timeout.
	select {
	case <-s.longLivedStreamTasks.drained:
	case <-graceContext.Done():
	}
	if s.reportState != nil {
		result := s.reportState.shutdown(graceContext, cause)
		terminalErr, terminalForced := s.reportState.waitForTerminal(graceContext)
		if terminalErr != nil && !errors.Is(terminalErr, io.EOF) {
			result.Err = terminalErr
		}
		result.Forced = result.Forced || terminalForced
		if terminalForced && result.Cause == nil {
			result.Cause = context.Cause(graceContext)
		}
		if result.Forced {
			printf("ReportSystemState forced shutdown: cause=%v, send=%v", result.Cause, result.Err)
		} else if result.Err != nil {
			printf("ReportSystemState shutdown failed: %v", result.Err)
		}
	}
	if s.requestTask != nil {
		closeErr := s.requestTask.closeSendOnce()
		if closeErr != nil {
			printf("RequestTask shutdown failed: %v", closeErr)
		}
	}
	s.cancelStream(cause)
	s.waitForDaemons()
}

func reconnectAfterSessionExit(session *connectionSession, shutdown sessionShutdown, reconnect func()) {
	session.stopAndWait(shutdown.graceContext, shutdown.cause)
	reconnect()
}
