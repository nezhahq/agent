package main

import (
	"context"

	"github.com/nezhahq/agent/model"
	pb "github.com/nezhahq/agent/proto"
	"google.golang.org/protobuf/proto"
)

func receiveTasksDaemon(tasks *requestTaskSession, session *connectionSession) {
	execution := agentTaskExecution{
		parent:  session.exitContext,
		session: session,
		send:    tasks.Send,
		cancel:  func() { session.signalExit(context.Canceled) },
	}
	for {
		task, err := tasks.Recv()
		if err != nil {
			printf("receiveTasks exit: %v", err)
			session.signalExit(err)
			return
		}
		if session.exitContext.Err() != nil {
			return
		}
		execution.dispatch(task)
	}
}

func dispatchAgentTask(task *pb.Task, send func(*pb.TaskResult) error, cancel context.CancelFunc) {
	agentTaskExecution{
		parent: context.Background(),
		send:   send,
		cancel: cancel,
	}.dispatch(task)
}

type agentTaskRunner func(context.Context, *model.AgentConfig, *pb.Task) *pb.TaskResult

type agentTaskExecution struct {
	parent     context.Context
	session    *connectionSession
	send       func(*pb.TaskResult) error
	cancel     context.CancelFunc
	runTask    agentTaskRunner
	onTaskExit func()
}

func (e agentTaskExecution) dispatch(task *pb.Task) {
	if e.session != nil && e.session.exitContext.Err() != nil {
		return
	}
	switch task.GetType() {
	case model.TaskTypeApplyConfig, model.TaskTypeServerTransferApply:
		// Apply handlers capture their sole snapshot after acquiring reloadMu.
		// Loading here would either duplicate the snapshot or use a stale baseline
		// after waiting behind applyPendingReload.
		if e.session != nil {
			send := e.send
			e.send = func(result *pb.TaskResult) error {
				e.session.enqueueApplyReply(func() {
					if err := send(result); err != nil {
						e.session.signalExit(err)
					}
				})
				return nil
			}
		}
		e.runAgentTask(e.parent, nil, task)
		return
	case model.TaskTypeTerminalGRPC, model.TaskTypeNAT, model.TaskTypeFM, model.TaskTypeFsTransfer,
		model.TaskTypeUpgradeFromDashboard:
		config := loadRuntimeConfig()
		if e.session != nil {
			slots := e.session.interactiveSlots
			switch task.GetType() {
			case model.TaskTypeNAT:
				slots = e.session.natSlots
			case model.TaskTypeFsTransfer, model.TaskTypeUpgradeFromDashboard:
				slots = e.session.transferSlots
			}
			select {
			case slots <- struct{}{}:
			default:
				return
			}
			if !e.session.startLongLivedStreamTask(func(taskContext context.Context) {
				defer func() { <-slots }()
				e.runAgentTask(taskContext, config, task)
			}) {
				<-slots
			}
			return
		}
		go e.runAgentTask(e.parent, config, task)
		return
	}
	config := loadRuntimeConfig()
	if e.session == nil {
		go e.runAgentTask(e.parent, config, task)
		return
	}
	if e.parent.Err() != nil {
		return
	}
	if !e.session.submitResultTask(pendingResultTask{bytes: proto.Size(task), run: func() {
		if e.parent.Err() == nil {
			e.runAgentTask(e.parent, config, task)
		}
	}}) {
		e.rejectBusyTask(task.GetId(), task.GetType())
	}
}

// Keep overload responses independent of the configuration reply budget.
// If Send itself stalls, never create unbounded waiters or retain task bodies.
func (e agentTaskExecution) rejectBusyTask(id, taskType uint64) {
	s := e.session
	select {
	case <-s.exitContext.Done():
	case s.busyReplies <- struct{}{}:
		go func() {
			defer func() { <-s.busyReplies }()
			if s.exitContext.Err() == nil {
				if err := e.send(&pb.TaskResult{Id: id, Type: taskType, Data: "agent task queue full"}); err != nil {
					s.signalExit(err)
				}
			}
		}()
	default:
		s.busyWarning.Do(func() { println("task queue and overload reply budget exhausted") })
	}
}

func (e agentTaskExecution) runAgentTask(
	taskContext context.Context,
	config *model.AgentConfig,
	task *pb.Task,
) {
	if e.onTaskExit != nil {
		defer e.onTaskExit()
	}
	defer func() {
		if err := recover(); err != nil {
			println("task panic", task.GetId(), task.GetType())
		}
	}()
	runTask := e.runTask
	if runTask == nil {
		runTask = doTaskWithSnapshot
	}
	result := runTask(taskContext, config, task)
	if result == nil {
		return
	}
	if err := e.send(result); err != nil {
		printf("send task result exit: %v", err)
		e.cancel()
	}
}

func doTask(task *pb.Task) *pb.TaskResult {
	return doTaskWithSnapshot(context.Background(), loadRuntimeConfig(), task)
}

func doTaskWithContext(parent context.Context, task *pb.Task) *pb.TaskResult {
	return doTaskWithSnapshot(parent, loadRuntimeConfig(), task)
}

func doTaskWithSnapshot(
	parent context.Context,
	config *model.AgentConfig,
	task *pb.Task,
) *pb.TaskResult {
	result := &pb.TaskResult{Id: task.GetId(), Type: task.GetType()}
	// A task may already be scheduled when its session is superseded.
	if parent.Err() != nil {
		result.Data = "task cancelled"
		return result
	}
	if task.GetType() == model.TaskTypeApplyConfig {
		handleApplyConfigInSession(parent, task, result)
		return result
	}
	if task.GetType() == model.TaskTypeServerTransferApply {
		handleServerTransferInSession(parent, task, result)
		return result
	}
	gates := taskFeatureGatesFrom(config)
	switch task.GetType() {
	case model.TaskTypeHTTPGet:
		handleHTTPProbe(parent, gates, task, result)
	case model.TaskTypeICMPPing:
		handleICMPProbe(parent, gates, task, result)
	case model.TaskTypeTCPPing:
		handleTCPProbe(parent, gates, task, result)
	case model.TaskTypeCommand:
		handleCommandWithContext(parent, gates, task, result)
	case model.TaskTypeUpgrade:
		handleUpgradeTaskWithConfig(updateConfigTupleFrom(config), gates)
	case model.TaskTypeUpgradeFromDashboard:
		if handleDashboardUpgradeTask(parent, config, task) {
			exitAfterUpdate()
		}
		return nil
	case model.TaskTypeTerminalGRPC:
		handleTerminalTaskWithConfig(parent, gates, task)
		return nil
	case model.TaskTypeNAT:
		handleNATTaskWithConfig(parent, gates, task)
		return nil
	case model.TaskTypeFM:
		handleFMTaskWithConfig(parent, gates, task)
		return nil
	case model.TaskTypeReportConfig:
		handleReportConfigTaskWithConfig(config, result)
	case model.TaskTypeExec:
		handleExecWithContext(parent, gates, task, result)
	case model.TaskTypeFsList:
		handleFsListWithContext(parent, gates, task, result)
	case model.TaskTypeFsRead:
		handleFsReadTaskWithConfig(gates, task, result)
	case model.TaskTypeFsWrite:
		handleFsWriteWithContext(parent, gates, task, result)
	case model.TaskTypeFsDelete:
		handleFsDeleteWithContext(parent, gates, task, result)
	case model.TaskTypeFsTransfer:
		handleFsTransferTaskWithConfig(parent, gates, task)
		return nil
	case model.TaskTypeKeepalive:
	default:
		printf("不支持的任务类型: %d", task.GetType())
		return nil
	}
	return result
}
