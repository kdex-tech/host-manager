package page

import (
	"sync"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
)

type PageStore struct {
	handlers map[string]PageHandler
	log      logr.Logger
	mu       sync.RWMutex
	// onUpdate is called, with mu released, after a change to what the
	// store holds. immediate: the change can narrow access, so the host
	// must rebuild before the caller returns.
	onUpdate func(immediate bool)
}

func NewPageStore(host string, onUpdate func(immediate bool), log logr.Logger) *PageStore {
	return &PageStore{
		handlers: map[string]PageHandler{},
		onUpdate: onUpdate,
		log:      log,
	}
}

func (s *PageStore) Count() int {
	s.log.V(3).Info("count")
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.handlers)
}

func (s *PageStore) Delete(name string) {
	s.log.V(3).Info("delete", "name", name)
	s.mu.Lock()
	if _, ok := s.handlers[name]; !ok {
		s.mu.Unlock()
		return
	}
	delete(s.handlers, name)
	s.mu.Unlock()
	if s.onUpdate != nil {
		// A removed page must stop serving at once (#325 quad).
		s.onUpdate(true)
	}
}

func (s *PageStore) Get(name string) (PageHandler, bool) {
	s.log.V(3).Info("get", "name", name)
	s.mu.RLock()
	defer s.mu.RUnlock()
	page, ok := s.handlers[name]
	return page, ok
}

func (s *PageStore) List() []PageHandler {
	s.log.V(3).Info("list")
	s.mu.RLock()
	defer s.mu.RUnlock()
	pages := make([]PageHandler, 0, len(s.handlers))
	for _, page := range s.handlers {
		pages = append(pages, page)
	}
	return pages
}

func (s *PageStore) Set(handler PageHandler) {
	s.log.V(3).Info("set", "name", handler.Name)
	s.mu.Lock()
	// A reconcile woken by a KDexInternalHost status write hands back the
	// handler already stored. Keep the stored one (it carries the
	// ParsedRequirements the last rebuild set) and do not ask for a rebuild
	// (#325).
	old, ok := s.handlers[handler.Name]
	if ok && old.SameInput(handler) {
		s.mu.Unlock()
		return
	}
	s.handlers[handler.Name] = handler
	s.mu.Unlock()
	if s.onUpdate != nil {
		// A change that can narrow access asks for an immediate rebuild
		// (#325 quad); an addition or a content change for a debounced one.
		s.onUpdate(ok && old.NarrowsAccess(handler))
	}
}

// UpdateParsedRequirementsBatch writes back the parses a mux rebuild made,
// by page name, in one lock hold. A page the store no longer holds is
// skipped.
func (s *PageStore) UpdateParsedRequirementsBatch(parsed map[string]*entitlements.ParsedRequirements) {
	if len(parsed) == 0 {
		return
	}
	s.log.V(3).Info("update parsed requirements", "pages", len(parsed))
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, p := range parsed {
		if handler, ok := s.handlers[name]; ok {
			handler.ParsedRequirements = p
			s.handlers[name] = handler
		}
	}
}
