//go:build windows

package pty

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"github.com/nezhahq/agent/pkg/util"
	"golang.org/x/sys/windows"
)

var _ IPty = (*Pty)(nil)

type Pty struct {
	input, output *os.File
	console, job  windows.Handle
	mu            sync.RWMutex
	cols, rows    uint32
	closed        bool
	once          sync.Once
	closeErr      error
}

func Start() (IPty, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	shell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(shell); err != nil {
		shell = filepath.Join(system, "cmd.exe")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole").Find(); err != nil {
		return nil, err
	}
	inputRead, inputWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer inputRead.Close()
	outputRead, outputWrite, err := os.Pipe()
	if err != nil {
		inputWrite.Close()
		return nil, err
	}
	defer outputWrite.Close()
	p := &Pty{input: inputWrite, output: outputRead, cols: defaultTerminalCols, rows: defaultTerminalRows}
	ready := false
	defer func() {
		if !ready {
			p.Close()
		}
	}()
	size := windows.Coord{X: int16(p.cols), Y: int16(p.rows)}
	if err := windows.CreatePseudoConsole(size, windows.Handle(inputRead.Fd()), windows.Handle(outputWrite.Fd()), 0, &p.console); err != nil {
		return nil, err
	}
	if err := p.startShell(shell, filepath.Dir(executable)); err != nil {
		return nil, err
	}
	ready = true
	return p, nil
}

func (p *Pty) startShell(shell, dir string) error {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	defer attrs.Delete()
	// Unlike other attributes, HPCON itself is the value, not a pointer to it.
	update := windows.NewLazySystemDLL("kernel32.dll").NewProc("UpdateProcThreadAttribute")
	ok, _, err := update.Call(uintptr(unsafe.Pointer(attrs.List())), 0, windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, uintptr(p.console), unsafe.Sizeof(p.console), 0, 0)
	if ok == 0 {
		return err
	}
	var si windows.StartupInfoEx
	si.Cb = uint32(unsafe.Sizeof(si))
	si.ProcThreadAttributeList = attrs.List()
	app, err := windows.UTF16PtrFromString(shell)
	if err != nil {
		return err
	}
	cmd, err := windows.UTF16PtrFromString(windows.EscapeArg(shell))
	if err != nil {
		return err
	}
	cwd, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	env := utf16.Encode([]rune(strings.Join(util.ChildEnvironment(os.Environ()), "\x00") + "\x00\x00"))
	p.job, err = windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(p.job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return err
	}
	var process windows.ProcessInformation
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	if err = windows.CreateProcess(app, cmd, nil, nil, false, flags, &env[0], cwd, &si.StartupInfo, &process); err != nil {
		return err
	}
	runtime.KeepAlive(attrs)
	defer windows.CloseHandle(process.Thread)
	defer windows.CloseHandle(process.Process)
	// GUI descendants need not remain attached to the pseudo console. Assign
	// the suspended shell before its first instruction so they inherit our job.
	if err = windows.AssignProcessToJobObject(p.job, process.Process); err != nil {
		windows.TerminateProcess(process.Process, 1)
		return err
	}
	_, err = windows.ResumeThread(process.Thread)
	return err
}

func (p *Pty) Write(data []byte) (int, error) { return p.input.Write(data) }
func (p *Pty) Read(data []byte) (int, error)  { return p.output.Read(data) }
func (p *Pty) Getsize() (uint16, uint16, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return uint16(p.cols), uint16(p.rows), nil
}
func (p *Pty) Setsize(cols, rows uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return os.ErrClosed
	}
	if cols == 0 || rows == 0 || cols > 32767 || rows > 32767 {
		return os.ErrInvalid
	}
	if err := windows.ResizePseudoConsole(p.console, windows.Coord{X: int16(cols), Y: int16(rows)}); err != nil {
		return err
	}
	p.cols, p.rows = cols, rows
	return nil
}
func (p *Pty) Close() error {
	p.once.Do(func() {
		// ClosePseudoConsole can wait for its output to drain. Disconnect the
		// reader first, even when a resize or input write is waiting on ConHost.
		var jobErr error
		if p.job != 0 {
			jobErr = windows.CloseHandle(p.job)
		}
		p.closeErr = errors.Join(jobErr, p.output.Close(), p.input.Close())
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closed = true
		if p.console != 0 {
			windows.ClosePseudoConsole(p.console)
		}
	})
	return p.closeErr
}
