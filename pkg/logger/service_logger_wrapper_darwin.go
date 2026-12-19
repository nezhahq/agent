//go:build darwin

package logger

import (
	"fmt"
	"github.com/nezhahq/service"
	"strings"
)

type serviceLogger struct {
	service.Logger
}

// darwin will ignore info level logs by default
func (s *serviceLogger) Info(v ...any) error {
	return s.Warning(v...)
}

func (s *serviceLogger) Infof(format string, v ...any) error {
	return s.Warningf(format, v...)
}

// xsyslog passes the final string to native syslog as its format. Escape
// after Go formatting, including percent signs in untrusted arguments.
func syslogLiteral(message string) string {
	if service.Interactive() {
		return message
	}
	return strings.ReplaceAll(message, "%", "%%")
}
func (s *serviceLogger) Warning(v ...any) error {
	return s.Logger.Warning(syslogLiteral(fmt.Sprint(v...)))
}
func (s *serviceLogger) Warningf(format string, v ...any) error {
	return s.Logger.Warning(syslogLiteral(fmt.Sprintf(format, v...)))
}
func (s *serviceLogger) Error(v ...any) error { return s.Logger.Error(syslogLiteral(fmt.Sprint(v...))) }
func (s *serviceLogger) Errorf(format string, v ...any) error {
	return s.Logger.Error(syslogLiteral(fmt.Sprintf(format, v...)))
}

func NewNezhaServiceLogger(s service.Service, errs chan<- error) (service.Logger, error) {
	logger, err := s.Logger(errs)
	if err != nil {
		return nil, err
	}

	return &serviceLogger{logger}, nil
}
