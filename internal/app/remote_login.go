package app

import "sync"

// remoteSession is retained only as the in-process task lease used by the
// managed WebTerminal executor. It is not a browser session and is never
// exposed through HTTP.
type remoteSession struct {
	mu          sync.Mutex
	activeTasks int
}

func (s *remoteSession) acquireTask() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeTasks != 0 {
		return false
	}
	s.activeTasks++
	return true
}

func (s *remoteSession) releaseTask() {
	s.mu.Lock()
	if s.activeTasks > 0 {
		s.activeTasks--
	}
	s.mu.Unlock()
}
