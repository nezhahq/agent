package commands

import (
	"os"
	"sync"

	"github.com/nezhahq/service"
)

type Program struct {
	Exit       chan struct{}
	Service    service.Service
	Run        func()
	BeforeStop func()
	stopOnce   sync.Once
}

func (p *Program) Start(s service.Service) error {
	go p.run()
	return nil
}

func (p *Program) Stop(s service.Service) error {
	p.stopOnce.Do(func() {
		close(p.Exit)
		if p.BeforeStop != nil {
			p.BeforeStop()
		}
	})
	if service.Interactive() {
		os.Exit(0)
	}
	return nil
}

func (p *Program) run() {
	defer func() {
		if service.Interactive() {
			p.Stop(p.Service)
		} else {
			p.Service.Stop()
		}
	}()
	p.Run()
}
