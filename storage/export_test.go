package storage

// PendingRefreshCount lets external tests check that refresh reservations are released.
func PendingRefreshCount(s *MemorySessionStore) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.refreshing)
}
